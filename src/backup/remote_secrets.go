package backup

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/securityreport"
	"github.com/apimgr/casman/src/server/store"
)

const (
	remoteSecretQueryTimeout       = 5 * time.Second
	remoteSecretTransactionTimeout = 30 * time.Second
)

func (m *Manager) ConfigureRemoteDatabase(database config.DatabaseConfig) {
	if m == nil {
		return
	}
	m.setDatabaseSource(database)
	if !m.remoteDatabase {
		return
	}
	m.SetAppSecretsHandlers(
		func(ctx context.Context) ([]byte, error) {
			db, err := store.NewWithDatabaseConfig(remoteStoreConfig(database), nil)
			if err != nil {
				return nil, fmt.Errorf("open remote database for secret export: %w", err)
			}
			defer func() { _ = db.Close() }()
			reports, installationSecret, err := securityreport.OpenOnDatabase(db)
			if err != nil {
				return nil, fmt.Errorf("initialize remote application secrets for backup: %w", err)
			}
			defer func() {
				for index := range installationSecret {
					installationSecret[index] = 0
				}
			}()
			defer func() { _ = reports.Close() }()
			secrets := make([]appSecretRecord, 0)
			err = db.Read(ctx, func(readCtx context.Context, connection *sql.DB) error {
				rows, err := connection.QueryContext(readCtx, "SELECT name, value, updated_at FROM app_secrets ORDER BY name")
				if err != nil {
					return fmt.Errorf("read remote application secrets: %w", err)
				}
				defer func() { _ = rows.Close() }()
				for rows.Next() {
					var secret appSecretRecord
					if err := rows.Scan(&secret.Name, &secret.Value, &secret.UpdatedAt); err != nil {
						return fmt.Errorf("scan remote application secrets: %w", err)
					}
					secrets = append(secrets, secret)
				}
				if err := rows.Err(); err != nil {
					return fmt.Errorf("iterate remote application secrets: %w", err)
				}
				return rows.Close()
			})
			if err != nil {
				return nil, fmt.Errorf("read remote application secrets: %w", err)
			}
			if len(secrets) == 0 {
				return nil, fmt.Errorf("remote application secrets are empty")
			}
			pgpMetadata, err := reports.GetPGPKeyMetadata()
			if err != nil {
				return nil, fmt.Errorf("read remote PGP key metadata for backup: %w", err)
			}
			if pgpMetadata != nil {
				published, err := json.Marshal(pgpMetadata.KeyserversPublished)
				if err != nil {
					return nil, fmt.Errorf("encode remote PGP keyserver metadata: %w", err)
				}
				values := map[string]string{
					"pgp_fingerprint":          pgpMetadata.Fingerprint,
					"pgp_created_at":           pgpMetadata.CreatedAt.UTC().Format(time.RFC3339Nano),
					"pgp_expires_at":           backupOptionalTime(pgpMetadata.ExpiresAt),
					"pgp_last_rotated_at":      backupOptionalTime(pgpMetadata.LastRotatedAt),
					"pgp_keyservers_published": string(published),
					"pgp_revoked":              fmt.Sprint(pgpMetadata.Revoked),
				}
				secrets = mergePGPMetadataSnapshot(secrets, values, pgpMetadata.CreatedAt.UTC().Format(time.RFC3339Nano))
			}
			contents, err := json.Marshal(secrets)
			if err != nil {
				return nil, fmt.Errorf("encode remote application secrets: %w", err)
			}
			return contents, nil
		},
		func(ctx context.Context, contents []byte) error {
			db, err := store.NewWithDatabaseConfig(remoteStoreConfig(database), nil)
			if err != nil {
				return fmt.Errorf("open remote database for secret restore: %w", err)
			}
			defer func() { _ = db.Close() }()
			return restoreRemoteAppSecrets(ctx, db, contents)
		},
	)
	m.inspectRemoteSecrets = func(ctx context.Context) (map[string]string, error) {
		connection, dialect, err := store.OpenRemoteConnection(remoteStoreConfig(database))
		if err != nil {
			return nil, fmt.Errorf("open remote database for key comparison: %w", err)
		}
		defer func() { _ = connection.Close() }()
		return inspectRemoteAppSecrets(ctx, connection, dialect)
	}
	m.seedRemoteDatabase = func(ctx context.Context, sourcePath string) error {
		db, err := store.NewWithDatabaseConfig(remoteStoreConfig(database), nil)
		if err != nil {
			return fmt.Errorf("open remote database for SQLite restore: %w", err)
		}
		defer func() { _ = db.Close() }()
		seeded, err := db.SeedFromSQLite(ctx, sourcePath)
		if err != nil {
			return err
		}
		if !seeded {
			log.Printf("INFO: remote database contains application data; SQLite backup database was left unapplied")
		}
		return nil
	}
	m.restoreRemoteDatabase = func(ctx context.Context, sourcePath string, contents []byte) error {
		if len(contents) > 0 {
			if err := validateAppSecretsData(contents); err != nil {
				return err
			}
		}
		if sourcePath != "" {
			seeded, err := store.SeedRemoteDatabaseFromSQLite(ctx, remoteStoreConfig(database), sourcePath, contents)
			if err != nil {
				return err
			}
			if seeded {
				return nil
			}
			log.Printf("INFO: remote database contains application data; SQLite backup database was left unapplied")
		}
		db, err := store.NewWithDatabaseConfig(remoteStoreConfig(database), nil)
		if err != nil {
			return fmt.Errorf("open remote database for restore: %w", err)
		}
		defer func() { _ = db.Close() }()
		return restoreRemoteAppSecrets(ctx, db, contents)
	}
}

func backupOptionalTime(value *time.Time) string {
	if value == nil {
		return ""
	}
	return value.UTC().Format(time.RFC3339Nano)
}

func inspectRemoteAppSecrets(ctx context.Context, connection *sql.DB, dialect string) (map[string]string, error) {
	if connection == nil {
		return nil, fmt.Errorf("remote database is unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	queryCtx, cancel := context.WithTimeout(ctx, remoteSecretQueryTimeout)
	defer cancel()
	metadataQuery := ""
	physicalTable := "app_secrets"
	switch dialect {
	case "sqlite", "libsql":
		metadataQuery = `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`
		if dialect == "libsql" {
			physicalTable = "srv_app_secrets"
		}
	case "pgx":
		metadataQuery = `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=current_schema() AND table_name=? AND table_type='BASE TABLE'`
		physicalTable = "srv_app_secrets"
	case "mysql":
		metadataQuery = `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=? AND table_type='BASE TABLE'`
		physicalTable = "srv_app_secrets"
	case "sqlserver":
		metadataQuery = `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=N'dbo' AND table_name=? AND table_type='BASE TABLE'`
		physicalTable = "srv_app_secrets"
	default:
		return nil, fmt.Errorf("unsupported remote database dialect %q", dialect)
	}
	quotedTable := `"` + physicalTable + `"`
	switch dialect {
	case "mysql":
		quotedTable = "`" + physicalTable + "`"
	case "sqlserver":
		quotedTable = "[" + physicalTable + "]"
	}
	secrets := make(map[string]string)
	var tableCount int
	if err := connection.QueryRowContext(queryCtx, metadataQuery, physicalTable).Scan(&tableCount); err != nil {
		return nil, fmt.Errorf("inspect remote application-secret table: %w", err)
	}
	if tableCount == 0 {
		return secrets, nil
	}
	rows, err := connection.QueryContext(queryCtx, `SELECT name, value FROM `+quotedTable+` ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("read remote key material: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var name, value string
		if err := rows.Scan(&name, &value); err != nil {
			return nil, fmt.Errorf("scan remote key material: %w", err)
		}
		secrets[name] = value
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate remote key material: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close remote key material rows: %w", err)
	}
	metadataTable := "security_pgp_key_metadata"
	if dialect != "sqlite" {
		metadataTable = "srv_security_pgp_key_metadata"
	}
	var metadataTableCount int
	if err := connection.QueryRowContext(queryCtx, metadataQuery, metadataTable).Scan(&metadataTableCount); err != nil {
		return nil, fmt.Errorf("inspect remote PGP metadata table: %w", err)
	}
	if metadataTableCount > 0 {
		quotedMetadataTable := `"` + metadataTable + `"`
		switch dialect {
		case "mysql":
			quotedMetadataTable = "`" + metadataTable + "`"
		case "sqlserver":
			quotedMetadataTable = "[" + metadataTable + "]"
		}
		var fingerprint string
		err := connection.QueryRowContext(queryCtx, `SELECT fingerprint FROM `+quotedMetadataTable+` WHERE id=1`).Scan(&fingerprint)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("read remote PGP fingerprint: %w", err)
		}
		if err == nil {
			secrets["pgp_fingerprint"] = fingerprint
		}
	}
	return secrets, nil
}

func (m *Manager) setDatabaseSource(database config.DatabaseConfig) {
	if m == nil {
		return
	}
	driver := normalizedBackupDriver(database.Driver)
	m.sourceDriver = driver
	m.remoteDatabase = isRemoteDatabaseDriver(database.Driver)
	if database.Cache.Path != "" {
		m.remoteCachePath = database.Cache.Path
	} else {
		m.remoteCachePath = filepath.Join(m.dataDir, "db", "cache.db")
	}
	if absolute, err := filepath.Abs(m.remoteCachePath); err == nil {
		m.remoteCachePath = filepath.Clean(absolute)
	}
}

func (m *Manager) backupSourceDriver() string {
	if m == nil || strings.TrimSpace(m.sourceDriver) == "" {
		return "sqlite"
	}
	return m.sourceDriver
}

func normalizedBackupDriver(driver string) string {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "", "sqlite", "sqlite3":
		return "sqlite"
	case "libsql", "turso":
		return "libsql"
	case "postgres", "pgsql", "postgresql", "pgx":
		return "postgres"
	case "mysql", "mariadb":
		return "mysql"
	case "mssql", "sqlserver":
		return "mssql"
	default:
		return "unknown"
	}
}

func isRemoteDatabaseDriver(driver string) bool {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "libsql", "turso", "postgres", "pgsql", "postgresql", "pgx", "mysql", "mariadb", "mssql", "sqlserver":
		return true
	default:
		return false
	}
}

func restoreRemoteAppSecrets(ctx context.Context, db *store.DB, contents []byte) error {
	if len(contents) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateAppSecretsData(contents); err != nil {
		return err
	}
	secrets := make([]appSecretRecord, 0)
	if err := json.Unmarshal(contents, &secrets); err != nil {
		return fmt.Errorf("decode application secrets: %w", err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		return fmt.Errorf("prepare remote application secrets: %w", err)
	}
	var count int
	if err := db.Read(ctx, func(readCtx context.Context, connection *sql.DB) error {
		return connection.QueryRowContext(readCtx, `SELECT COUNT(*) FROM app_secrets`).Scan(&count)
	}); err != nil {
		return fmt.Errorf("check remote application secrets: %w", err)
	}
	if count > 0 {
		return nil
	}
	writeCtx, cancel := context.WithTimeout(ctx, remoteSecretTransactionTimeout)
	defer cancel()
	return db.Write(writeCtx, func(tx *sql.Tx) error {
		statement, err := tx.PrepareContext(writeCtx, `INSERT INTO app_secrets(name, value, updated_at) VALUES(?, ?, ?) ON CONFLICT(name) DO NOTHING`)
		if err != nil {
			return err
		}
		defer func() { _ = statement.Close() }()
		for _, secret := range secrets {
			if strings.TrimSpace(secret.Name) == "" {
				return fmt.Errorf("application secret export contains an invalid row")
			}
			if _, err := statement.ExecContext(writeCtx, secret.Name, secret.Value, secret.UpdatedAt); err != nil {
				return err
			}
		}
		return nil
	})
}

func remoteStoreConfig(database config.DatabaseConfig) store.DatabaseConfig {
	return store.DatabaseConfig{
		Driver: database.Driver, URL: database.URL, Token: database.Token, Path: database.Path,
		Host: database.Host, Port: database.Port, Name: database.Name,
		Username: database.Username, Password: database.Password,
		SSLMode: database.SSLMode, SSLCA: database.SSLCA,
		SSLCert: database.SSLCert, SSLKey: database.SSLKey, TLSInvalid: database.TLSInvalid,
		Pool:  store.DatabasePoolConfig{MaxOpen: database.Pool.MaxOpen, MaxIdle: database.Pool.MaxIdle, MaxLifetime: database.Pool.MaxLifetime, MaxIdleTime: database.Pool.MaxIdleTime},
		Cache: store.DatabaseCacheConfig{Path: database.Cache.Path, SyncInterval: database.Cache.SyncInterval, MaxAge: database.Cache.MaxAge},
	}
}
