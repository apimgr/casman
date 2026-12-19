package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

const catalogImportBatchSize = 500
const catalogImportMSSQLParameterLimit = 2000

const catalogImportColumns = `
	name, section, title, platform, distro, version, language, source_format,
	source_raw, source_id, source_notice_id, source_publisher, source_url, source_version, source_revision,
	source_license, source_license_url, source_license_basis, source_retrieved_at, source_modifications,
	content_html, content_text, content_markdown,
	synopsis, description, see_also, search_text, updated_at, created_at`

// ImportCatalogFrom merges a bundled catalog in bounded, idempotent batches.
func (db *DB) ImportCatalogFrom(path string) error {
	readerDSN, err := sqliteDataSource(path, false)
	if err != nil {
		return fmt.Errorf("opening bundled catalog: %w", err)
	}
	reader, err := openWithQueryLogger(readerDSN, nil)
	if err != nil {
		return fmt.Errorf("opening bundled catalog: %w", err)
	}
	reader.SetMaxOpenConns(1)
	reader.SetMaxIdleConns(1)
	defer func() { _ = reader.Close() }()
	finishCacheUpdate := db.beginBulkCacheUpdate()
	defer finishCacheUpdate()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	batchSize := catalogImportBatchLimit(db.dialect)
	var lastID int64
	for {
		rows, err := reader.QueryContext(ctx, `SELECT id, `+catalogImportColumns+`
			FROM manpages WHERE id > ? ORDER BY id LIMIT ?`, lastID, batchSize)
		if err != nil {
			return fmt.Errorf("reading bundled catalog: %w", err)
		}
		batch := make([][]any, 0, batchSize)
		for rows.Next() {
			values := make([]any, 30)
			destinations := make([]any, len(values))
			for i := range values {
				destinations[i] = &values[i]
			}
			if err := rows.Scan(destinations...); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scanning bundled catalog: %w", err)
			}
			id, ok := values[0].(int64)
			if !ok {
				_ = rows.Close()
				return fmt.Errorf("bundled catalog row has invalid id %T", values[0])
			}
			for _, index := range []int{28, 29} {
				if timestamp, ok := values[index].(time.Time); ok {
					values[index] = timestamp.UTC().Format(time.RFC3339)
				}
			}
			lastID = id
			batch = append(batch, values[1:])
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("reading bundled catalog rows: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("closing bundled catalog rows: %w", err)
		}
		if len(batch) == 0 {
			break
		}
		if err := db.writeDeferredCacheSync(ctx, func(tx *sql.Tx) error {
			if len(batch) == 0 {
				return nil
			}
			rowPlaceholders := "(" + strings.TrimSuffix(strings.Repeat("?,", len(batch[0])), ",") + ")"
			placeholders := strings.TrimSuffix(strings.Repeat(rowPlaceholders+",", len(batch)), ",")
			values := make([]any, 0, len(batch)*len(batch[0]))
			for _, row := range batch {
				values = append(values, row...)
			}
			_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO manpages (`+catalogImportColumns+`) VALUES `+placeholders, values...)
			return err
		}); err != nil {
			return fmt.Errorf("copying bundled catalog batch ending at id %d: %w", lastID, err)
		}
		if len(batch) == batchSize {
			timer := time.NewTimer(10 * time.Millisecond)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			}
		}
	}
	if db.usesFTS() {
		if err := db.writeDeferredCacheSync(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO manpages_fts(manpages_fts) VALUES('rebuild')")
			return err
		}); err != nil {
			return fmt.Errorf("rebuilding full-text catalog index: %w", err)
		}
	}
	return nil
}

func catalogImportColumnCount() int {
	return strings.Count(catalogImportColumns, ",") + 1
}

func catalogImportBatchLimit(dialect sqlDialect) int {
	batchSize := catalogImportBatchSize
	if dialect == dialectMSSQL {
		parameterBound := catalogImportMSSQLParameterLimit / catalogImportColumnCount()
		if parameterBound < batchSize {
			batchSize = parameterBound
		}
	}
	return batchSize
}
