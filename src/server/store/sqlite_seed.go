package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
)

type sqliteSeedTable struct {
	name          string
	ddl           string
	dependencies  []string
	autoIncrement bool
}

// SeedFromSQLite copies an SQLite backup into an empty remote SQL database.
// The app_secrets table is managed separately by the backup restore contract.
func (db *DB) SeedFromSQLite(ctx context.Context, sourcePath string) (bool, error) {
	return db.SeedFromSQLiteWithAppSecrets(ctx, sourcePath, nil)
}

// SeedFromSQLiteWithAppSecrets copies an SQLite backup and its application
// secrets into an empty remote database in one transaction.
func (db *DB) SeedFromSQLiteWithAppSecrets(ctx context.Context, sourcePath string, appSecrets []byte) (bool, error) {
	if db == nil || !db.remote {
		return false, fmt.Errorf("SQLite backup seeding requires a remote database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	secrets, err := decodeSeedAppSecrets(appSecrets)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	sourceDSN, err := sqliteDataSource(sourcePath, false)
	if err != nil {
		return false, fmt.Errorf("resolve SQLite backup path: %w", err)
	}
	sourceURL, err := url.Parse(sourceDSN)
	if err != nil {
		return false, fmt.Errorf("parse SQLite backup path: %w", err)
	}
	query := sourceURL.Query()
	query.Set("mode", "ro")
	sourceURL.RawQuery = query.Encode()
	source, err := sql.Open("sqlite", sourceURL.String())
	if err != nil {
		return false, fmt.Errorf("open SQLite backup: %w", err)
	}
	defer func() { _ = source.Close() }()
	rows, err := source.QueryContext(ctx, `SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return false, fmt.Errorf("list SQLite backup tables: %w", err)
	}
	tables := make([]sqliteSeedTable, 0)
	for rows.Next() {
		var table sqliteSeedTable
		if err := rows.Scan(&table.name, &table.ddl); err != nil {
			_ = rows.Close()
			return false, fmt.Errorf("read SQLite backup table: %w", err)
		}
		if table.name != "app_secrets" && !strings.HasPrefix(table.name, "manpages_fts") && table.ddl != "" && !strings.Contains(strings.ToUpper(table.ddl), "CREATE VIRTUAL TABLE") {
			table.autoIncrement = sqliteTableHasAutoincrement(table.ddl)
			tables = append(tables, table)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return false, fmt.Errorf("iterate SQLite backup tables: %w", err)
	}
	if err := rows.Close(); err != nil {
		return false, fmt.Errorf("close SQLite backup table list: %w", err)
	}
	hasData, err := db.remoteDatabaseHasData(ctx)
	if err != nil {
		return false, fmt.Errorf("inspect remote database before seeding: %w", err)
	}
	if hasData {
		return false, nil
	}
	if len(secrets) > 0 {
		remoteTables, err := db.remoteTableNames(ctx)
		if err != nil {
			return false, fmt.Errorf("inspect remote application secrets before seeding: %w", err)
		}
		if containsString(remoteTables, databaseObjectName("app_secrets", true)) {
			var count int
			if err := db.readConn.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets`).Scan(&count); err != nil {
				return false, fmt.Errorf("inspect remote application secrets before seeding: %w", redactLibSQLError(err, ""))
			}
			if count > 0 {
				secrets = nil
			}
		}
	}
	tx, err := db.writeConn.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin remote SQLite seed transaction: %w", redactLibSQLError(err, ""))
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	copyOrder, err := sqliteSeedOrder(ctx, source, tables)
	if err != nil {
		return false, fmt.Errorf("order SQLite backup tables: %w", err)
	}
	for _, table := range copyOrder {
		if _, err := tx.ExecContext(ctx, withIfNotExists(table.ddl, "TABLE")); err != nil {
			return false, fmt.Errorf("create remote table %q: %w", table.name, redactLibSQLError(err, ""))
		}
	}
	for _, table := range copyOrder {
		if err := copySQLiteTable(ctx, tx, source, table.name, db.dialect, table.autoIncrement); err != nil {
			return false, err
		}
		if table.autoIncrement && db.dialect == dialectPostgres {
			remoteTable := databaseObjectName(table.name, true)
			quotedTable := quoteOwnerResourceIdentifier(remoteTable, db.dialect)
			var sequenceValue int64
			query := `SELECT setval(pg_get_serial_sequence(?, 'id'), COALESCE(MAX(id),1), MAX(id) IS NOT NULL) FROM ` + quotedTable
			if err := tx.QueryRowContext(ctx, query, remoteTable).Scan(&sequenceValue); err != nil {
				return false, fmt.Errorf("reset remote sequence for table %q: %w", table.name, err)
			}
		}
	}
	indexRows, err := source.QueryContext(ctx, `SELECT sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL ORDER BY name`)
	if err != nil {
		return false, fmt.Errorf("list SQLite backup indexes: %w", err)
	}
	defer func() { _ = indexRows.Close() }()
	for indexRows.Next() {
		var statement string
		if err := indexRows.Scan(&statement); err != nil {
			return false, fmt.Errorf("read SQLite backup index: %w", err)
		}
		if db.dialect == dialectMySQL && isMySQLPrimaryTokenPartialIndex(statement) {
			continue
		}
		if _, err := tx.ExecContext(ctx, withIfNotExists(statement, "INDEX")); err != nil {
			return false, fmt.Errorf("create remote index: %w", redactLibSQLError(err, ""))
		}
	}
	if err := indexRows.Err(); err != nil {
		return false, fmt.Errorf("iterate SQLite backup indexes: %w", err)
	}
	if len(secrets) > 0 {
		if _, err := tx.ExecContext(ctx, withIfNotExists(`CREATE TABLE IF NOT EXISTS app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`, "TABLE")); err != nil {
			return false, fmt.Errorf("create remote application secrets table: %w", redactLibSQLError(err, ""))
		}
		statement, err := tx.PrepareContext(ctx, `INSERT INTO app_secrets(name, value, updated_at) VALUES(?, ?, ?) ON CONFLICT(name) DO NOTHING`)
		if err != nil {
			return false, fmt.Errorf("prepare remote application secrets: %w", redactLibSQLError(err, ""))
		}
		for _, secret := range secrets {
			if _, err := statement.ExecContext(ctx, secret.Name, secret.Value, secret.UpdatedAt); err != nil {
				_ = statement.Close()
				return false, fmt.Errorf("restore remote application secret: %w", redactLibSQLError(err, ""))
			}
		}
		if err := statement.Close(); err != nil {
			return false, fmt.Errorf("close remote application secret statement: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit remote SQLite seed: %w", redactLibSQLError(err, ""))
	}
	committed = true
	return true, nil
}

func isMySQLPrimaryTokenPartialIndex(statement string) bool {
	tokens := lexSQL(statement)
	if len(tokens) < 6 || !tokenIs(tokens[0], "CREATE") || !tokenIs(tokens[1], "UNIQUE") {
		return false
	}
	indexKeyword := -1
	for index := 2; index < len(tokens); index++ {
		if tokenIs(tokens[index], "INDEX") {
			indexKeyword = index
			break
		}
	}
	if indexKeyword < 0 {
		return false
	}
	nameIndex := indexKeyword + 1
	if nameIndex+2 < len(tokens) && tokenIs(tokens[nameIndex], "IF") && tokenIs(tokens[nameIndex+1], "NOT") && tokenIs(tokens[nameIndex+2], "EXISTS") {
		nameIndex += 3
	}
	if nameIndex >= len(tokens) || !strings.EqualFold(unquoteSQLIdentifier(tokens[nameIndex].text), "idx_api_tokens_primary") {
		return false
	}
	for index := nameIndex + 1; index < len(tokens); index++ {
		if tokenIs(tokens[index], "WHERE") {
			return true
		}
	}
	return false
}

type seedAppSecret struct {
	Name      string `json:"name"`
	Value     string `json:"value"`
	UpdatedAt string `json:"updated_at"`
}

func decodeSeedAppSecrets(contents []byte) ([]seedAppSecret, error) {
	if len(contents) == 0 {
		return nil, nil
	}
	var secrets []seedAppSecret
	if err := json.Unmarshal(contents, &secrets); err != nil {
		return nil, fmt.Errorf("decode application secrets for remote seed: %w", err)
	}
	if len(secrets) == 0 {
		return nil, fmt.Errorf("remote seed application secrets are empty")
	}
	for _, secret := range secrets {
		if strings.TrimSpace(secret.Name) == "" || secret.UpdatedAt == "" {
			return nil, fmt.Errorf("remote seed application secrets contain an invalid row")
		}
		if _, err := time.Parse(time.RFC3339, secret.UpdatedAt); err != nil {
			return nil, fmt.Errorf("remote seed application secret has an invalid timestamp")
		}
	}
	return secrets, nil
}

func sqliteSeedOrder(ctx context.Context, source *sql.DB, tables []sqliteSeedTable) ([]sqliteSeedTable, error) {
	byName := make(map[string]sqliteSeedTable, len(tables))
	for _, table := range tables {
		byName[strings.ToLower(table.name)] = table
	}
	for index := range tables {
		rows, err := source.QueryContext(ctx, "PRAGMA foreign_key_list("+quoteSQLiteIdentifier(tables[index].name)+")")
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id, sequence int
			var referenced, updateRule, deleteRule, match string
			var from, to sql.NullString
			if err := rows.Scan(&id, &sequence, &referenced, &from, &to, &updateRule, &deleteRule, &match); err != nil {
				_ = rows.Close()
				return nil, err
			}
			if _, included := byName[strings.ToLower(referenced)]; included {
				tables[index].dependencies = append(tables[index].dependencies, strings.ToLower(referenced))
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
	}
	ordered := make([]sqliteSeedTable, 0, len(tables))
	added := make(map[string]bool, len(tables))
	for len(ordered) < len(tables) {
		progress := false
		for _, table := range tables {
			key := strings.ToLower(table.name)
			if added[key] {
				continue
			}
			ready := true
			for _, dependency := range table.dependencies {
				if !added[dependency] {
					ready = false
					break
				}
			}
			if ready {
				ordered = append(ordered, table)
				added[key] = true
				progress = true
			}
		}
		if !progress {
			return nil, fmt.Errorf("cyclic foreign-key dependencies among SQLite backup tables")
		}
	}
	return ordered, nil
}

func (db *DB) remoteTableCount(ctx context.Context, table string) (int64, error) {
	var count int64
	identifier := quoteSQLiteIdentifier(table)
	switch db.dialect {
	case dialectMySQL:
		identifier = "`" + strings.ReplaceAll(table, "`", "``") + "`"
	case dialectMSSQL:
		identifier = "[" + strings.ReplaceAll(table, "]", "]]") + "]"
	}
	query := "SELECT COUNT(*) FROM " + identifier
	err := db.readConn.QueryRowContext(ctx, query).Scan(&count)
	if err == nil {
		return count, nil
	}
	if strings.Contains(strings.ToLower(err.Error()), "no such table") {
		return 0, nil
	}
	return 0, err
}

func withIfNotExists(statement, object string) string {
	trimmed := strings.TrimLeft(statement, " \t\r\n")
	leading := statement[:len(statement)-len(trimmed)]
	upper := strings.ToUpper(trimmed)
	keyword := "CREATE " + object + " "
	if object == "TABLE" && strings.HasPrefix(upper, "CREATE VIRTUAL TABLE ") {
		keyword = "CREATE VIRTUAL TABLE "
	} else if object == "INDEX" && strings.HasPrefix(upper, "CREATE UNIQUE INDEX ") {
		keyword = "CREATE UNIQUE INDEX "
	}
	if !strings.HasPrefix(upper, keyword) {
		return statement
	}
	rest := trimmed[len(keyword):]
	if strings.HasPrefix(strings.ToUpper(rest), "IF NOT EXISTS ") {
		return statement
	}
	return leading + trimmed[:len(keyword)] + "IF NOT EXISTS " + rest
}

func (db *DB) remoteDatabaseHasData(ctx context.Context) (bool, error) {
	tables, err := db.remoteTableNames(ctx)
	if err != nil {
		return false, err
	}
	for _, table := range tables {
		lowerTable := strings.ToLower(table)
		if (!strings.HasPrefix(lowerTable, "srv_") && !strings.HasPrefix(lowerTable, "usr_")) || strings.EqualFold(table, "srv_app_secrets") {
			continue
		}
		count, err := db.remoteTableCount(ctx, table)
		if err != nil {
			return false, err
		}
		if count > 0 {
			return true, nil
		}
	}
	return false, nil
}

func (db *DB) remoteTableNames(ctx context.Context) ([]string, error) {
	query := `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`
	if db.dialect != dialectSQLite && db.dialect != dialectLibSQL && db.dialect != "" {
		query = ownerResourceTableNamesQuery(db.dialect)
	}
	rows, err := db.readConn.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var tables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			return nil, err
		}
		tables = append(tables, table)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return tables, nil
}

func copySQLiteTable(ctx context.Context, tx *sql.Tx, source *sql.DB, table string, dialect sqlDialect, autoIncrement bool) (resultErr error) {
	identityTable := ""
	if dialect == dialectMSSQL && autoIncrement {
		identityTable = mssqlQualified(databaseObjectName(table, true))
		if _, err := tx.ExecContext(ctx, "SET IDENTITY_INSERT "+identityTable+" ON"); err != nil {
			return fmt.Errorf("enable identity insertion for table %q: %w", table, err)
		}
		defer func() {
			if _, err := tx.ExecContext(ctx, "SET IDENTITY_INSERT "+identityTable+" OFF"); err != nil {
				if resultErr == nil {
					resultErr = fmt.Errorf("disable identity insertion for table %q: %w", table, err)
				} else {
					resultErr = fmt.Errorf("%w; disable identity insertion for table %q: %v", resultErr, table, err)
				}
			}
		}()
	}
	columns, err := sqliteTableColumnNames(ctx, source, table)
	if err != nil {
		return fmt.Errorf("read SQLite backup columns for %q: %w", table, err)
	}
	if len(columns) == 0 {
		return nil
	}
	rows, err := source.QueryContext(ctx, sqliteSeedSelectQuery(table, columns))
	if err != nil {
		return fmt.Errorf("read SQLite backup table %q: %w", table, err)
	}
	defer func() { _ = rows.Close() }()
	columnNames := make([]string, len(columns))
	placeholders := make([]string, len(columns))
	for index, column := range columns {
		columnNames[index] = quoteOwnerResourceIdentifier(column, dialect)
		placeholders[index] = "?"
	}
	statement := "INSERT INTO " + quoteOwnerResourceIdentifier(databaseObjectName(table, true), dialect) + " (" + strings.Join(columnNames, ",") + ") VALUES (" + strings.Join(placeholders, ",") + ")"
	prepared, err := tx.PrepareContext(ctx, statement)
	if err != nil {
		return fmt.Errorf("prepare remote seed for %q: %w", table, redactLibSQLError(err, ""))
	}
	defer func() { _ = prepared.Close() }()
	values := make([]any, len(columns))
	destinations := make([]any, len(columns))
	for index := range values {
		destinations[index] = &values[index]
	}
	for rows.Next() {
		if err := rows.Scan(destinations...); err != nil {
			return fmt.Errorf("scan SQLite backup table %q: %w", table, err)
		}
		if _, err := prepared.ExecContext(ctx, values...); err != nil {
			return fmt.Errorf("seed remote table %q: %w", table, redactLibSQLError(err, ""))
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate SQLite backup table %q: %w", table, err)
	}
	if err := prepared.Close(); err != nil {
		return fmt.Errorf("close remote seed statement for %q: %w", table, err)
	}
	return nil
}

func sqliteTableColumnNames(ctx context.Context, source *sql.DB, table string) ([]string, error) {
	rows, err := source.QueryContext(ctx, "PRAGMA table_info("+quoteSQLiteIdentifier(table)+")")
	if err != nil {
		return nil, err
	}
	columns := make([]string, 0)
	for rows.Next() {
		var ordinal, notNull, primaryKey int
		var name, dataType string
		var defaultValue sql.NullString
		if err := rows.Scan(&ordinal, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return nil, err
		}
		columns = append(columns, name)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return columns, nil
}

func sqliteSeedSelectQuery(table string, columns []string) string {
	quotedColumns := make([]string, len(columns))
	for index, column := range columns {
		quotedColumns[index] = quoteSQLiteIdentifier(column)
	}
	return "SELECT " + strings.Join(quotedColumns, ",") + " FROM " + quoteSQLiteIdentifier(table)
}

func sqliteTableHasAutoincrement(statement string) bool {
	for _, token := range lexSQL(statement) {
		if tokenIs(token, "AUTOINCREMENT") {
			return true
		}
	}
	return false
}

func quoteSQLiteIdentifier(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}
