package store

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/microsoft/go-mssqldb"
)

var mysqlTLSConfigs = struct {
	sync.Mutex
	registered map[string]struct{}
}{registered: make(map[string]struct{})}

func sqlTableColumns(tx *sql.Tx, table string, dialect sqlDialect, remote bool) (map[string]struct{}, error) {
	types, err := sqlTableColumnTypes(tx, table, dialect, remote)
	if err != nil {
		return nil, err
	}
	columns := make(map[string]struct{}, len(types))
	for name := range types {
		columns[name] = struct{}{}
	}
	return columns, nil
}

func sqlTableColumnTypes(tx *sql.Tx, table string, dialect sqlDialect, remote bool) (map[string]string, error) {
	if dialect == "" {
		dialect = dialectSQLite
	}
	physicalTable := databaseObjectName(table, remote)
	query := sqlTableColumnTypesQuery(physicalTable, dialect)
	var rows *sql.Rows
	var err error
	if dialect == dialectSQLite || dialect == dialectLibSQL {
		rows, err = tx.Query(query)
	} else {
		rows, err = tx.Query(query, physicalTable)
	}
	if err != nil {
		return nil, err
	}
	columns := make(map[string]string)
	for rows.Next() {
		var name string
		var columnType string
		if dialect == dialectSQLite || dialect == dialectLibSQL {
			var cid, notNull, primaryKey int
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
				_ = rows.Close()
				return nil, err
			}
		} else if err := rows.Scan(&name, &columnType); err != nil {
			_ = rows.Close()
			return nil, err
		}
		columns[strings.ToLower(name)] = columnType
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

func sqlTableColumnTypesQuery(table string, dialect sqlDialect) string {
	if dialect == dialectSQLite || dialect == dialectLibSQL || dialect == "" {
		return "PRAGMA table_info(" + quoteSQLiteIdentifier(table) + ")"
	}
	schema := "current_schema()"
	switch dialect {
	case dialectMySQL:
		schema = "DATABASE()"
	case dialectMSSQL:
		schema = "N'dbo'"
	}
	query := "SELECT column_name, data_type FROM information_schema.columns WHERE table_schema = " + schema + " AND table_name = ? ORDER BY ordinal_position"
	return rebindSQLPlaceholders(query, dialect)
}

func tableHasColumn(tx *sql.Tx, table, column string, dialect sqlDialect, remote bool) (bool, error) {
	columns, err := sqlTableColumns(tx, table, dialect, remote)
	if err != nil {
		return false, err
	}
	_, exists := columns[strings.ToLower(column)]
	return exists, nil
}

func ensureMySQLPrimaryTokenOwnerColumn(tx *sql.Tx, remote bool) error {
	hasColumn, err := tableHasColumn(tx, "api_tokens", "primary_owner_id", dialectMySQL, remote)
	if err != nil {
		return err
	}
	if !hasColumn {
		if _, err := tx.Exec(`ALTER TABLE api_tokens ADD COLUMN primary_owner_id VARCHAR(191) GENERATED ALWAYS AS (CASE WHEN kind = 'primary' AND revoked_at IS NULL THEN owner_id ELSE NULL END) STORED`); err != nil {
			return fmt.Errorf("adding api_tokens.primary_owner_id: %w", err)
		}
	}
	return nil
}

func ensureMySQLPrimaryTokenUniqueIndex(tx *sql.Tx, remote bool) error {
	indexName := databaseObjectName("idx_api_tokens_primary_owner", remote)
	tableName := databaseObjectName("api_tokens", remote)
	var indexCount int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema=DATABASE() AND table_name=? AND index_name=? AND non_unique=0`, tableName, indexName).Scan(&indexCount); err != nil {
		return fmt.Errorf("checking unique primary-token index: %w", err)
	}
	if indexCount == 0 {
		if _, err := tx.Exec(`CREATE UNIQUE INDEX idx_api_tokens_primary_owner ON api_tokens(primary_owner_id)`); err != nil {
			return fmt.Errorf("creating unique primary-token index: %w", err)
		}
	}
	return nil
}

func openRemoteSQLConnection(cfg DatabaseConfig, logger QueryLogger, pool connectionPoolConfig) (*sql.DB, string, error) {
	driverName, err := sqlDriverName(cfg.Driver)
	if err != nil {
		return nil, "", err
	}
	dsn, err := sqlDataSource(cfg, driverName)
	if err != nil {
		return nil, "", err
	}
	probe, err := sql.Open(driverName, dsn)
	if err != nil {
		return nil, "", fmt.Errorf("opening %s database driver", driverName)
	}
	driver := probe.Driver()
	_ = probe.Close()
	dialect, err := normalizeSQLDialect(cfg.Driver)
	if err != nil {
		return nil, "", err
	}
	connection := openWithDriverDialect(driver, dsn, logger, true, dialect)
	connection.SetMaxOpenConns(pool.maxOpen)
	connection.SetMaxIdleConns(pool.maxIdle)
	connection.SetConnMaxLifetime(pool.maxLifetime)
	connection.SetConnMaxIdleTime(pool.maxIdleTime)
	return connection, redactSQLDataSource(dsn), nil
}

// OpenRemoteConnection opens a remote database connection without initializing
// application schema. The caller owns and must close the returned connection.
func OpenRemoteConnection(cfg DatabaseConfig) (*sql.DB, string, error) {
	dialect, err := normalizeSQLDialect(cfg.Driver)
	if err != nil || dialect == dialectSQLite {
		if err != nil {
			return nil, "", err
		}
		return nil, "", fmt.Errorf("remote database connection requires a remote SQL driver")
	}
	pool := configuredConnectionPool(cfg.Pool.MaxOpen, cfg.Pool.MaxIdle, cfg.Pool.MaxLifetime, cfg.Pool.MaxIdleTime)
	if dialect == dialectLibSQL {
		connection, err := openLibSQLDataSource(cfg.URL, cfg.Token, nil)
		if err != nil {
			return nil, "", err
		}
		connection.SetMaxOpenConns(pool.maxOpen)
		connection.SetMaxIdleConns(pool.maxIdle)
		connection.SetConnMaxLifetime(libSQLConnMaxLifetime(pool.maxLifetime))
		connection.SetConnMaxIdleTime(libSQLConnMaxIdleTime(pool.maxIdleTime))
		return connection, string(dialect), nil
	}
	connection, _, err := openRemoteSQLConnection(cfg, nil, pool)
	if err != nil {
		return nil, "", err
	}
	return connection, string(dialect), nil
}

func sqlDataSource(cfg DatabaseConfig, driverName string) (string, error) {
	if raw := strings.TrimSpace(cfg.URL); raw != "" {
		return normalizeSQLDataSource(raw, driverName)
	}
	switch driverName {
	case "pgx":
		return postgresDataSource(cfg)
	case "mysql":
		return mysqlDataSource(cfg, nil)
	case "sqlserver":
		return mssqlDataSource(cfg)
	default:
		return "", fmt.Errorf("unsupported SQL driver")
	}
}

func normalizeSQLDataSource(raw, driverName string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("database URL is empty")
	}
	if !strings.Contains(raw, "://") {
		if driverName == "pgx" && strings.Contains(raw, "=") {
			return raw, nil
		}
		if driverName == "sqlserver" && strings.Contains(raw, "=") {
			return raw, nil
		}
		return "", fmt.Errorf("database URL must use the selected driver's accepted URL or native format")
	}
	parsed, err := parseSQLURL(raw)
	if err != nil || (parsed.Host == "" && (driverName != "pgx" || !strings.HasPrefix(parsed.Query().Get("host"), "/"))) {
		return "", fmt.Errorf("database URL is invalid")
	}
	switch driverName {
	case "pgx":
		if parsed.Scheme != "postgres" && parsed.Scheme != "postgresql" {
			return "", fmt.Errorf("PostgreSQL database URL has an unsupported scheme")
		}
	case "sqlserver":
		if parsed.Scheme != "sqlserver" && parsed.Scheme != "mssql" {
			return "", fmt.Errorf("SQL Server database URL has an unsupported scheme")
		}
		if parsed.Scheme == "mssql" {
			parsed.Scheme = "sqlserver"
		}
	case "mysql":
		if parsed.Scheme != "mysql" && parsed.Scheme != "mariadb" {
			return "", fmt.Errorf("MySQL database URL has an unsupported scheme")
		}
		return mysqlDataSource(DatabaseConfig{}, parsed)
	default:
		return "", fmt.Errorf("unsupported SQL driver")
	}
	return parsed.String(), nil
}

func parseSQLURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	separator := strings.Index(raw, "://")
	if separator <= 0 {
		return url.Parse(raw)
	}
	if parsed, err := url.Parse(raw); err == nil && parsed.Host != "" && parsed.User != nil && !strings.HasSuffix(parsed.Host, ":") && !strings.Contains(parsed.Fragment, "@") {
		return parsed, nil
	}
	scheme := raw[:separator]
	remainder := raw[separator+3:]
	lastAt := strings.LastIndex(remainder, "@")
	if lastAt < 0 {
		return url.Parse(raw)
	}
	userinfo := remainder[:lastAt]
	username, password, hasPassword := userinfo, "", false
	if separator := strings.IndexByte(userinfo, ':'); separator >= 0 {
		username, password, hasPassword = userinfo[:separator], userinfo[separator+1:], true
	}
	parsed, err := url.Parse(scheme + "://" + remainder[lastAt+1:])
	if err != nil {
		return nil, err
	}
	username = decodeURLUserInfo(username)
	if hasPassword {
		parsed.User = url.UserPassword(username, decodeURLUserInfo(password))
	} else {
		parsed.User = url.User(username)
	}
	return parsed, nil
}

func decodeURLUserInfo(value string) string {
	var decoded strings.Builder
	decoded.Grow(len(value))
	for index := 0; index < len(value); index++ {
		if value[index] == '%' && index+2 < len(value) {
			first, firstOK := fromHex(value[index+1])
			second, secondOK := fromHex(value[index+2])
			if firstOK && secondOK {
				decoded.WriteByte(first<<4 | second)
				index += 2
				continue
			}
		}
		decoded.WriteByte(value[index])
	}
	return decoded.String()
}

func fromHex(value byte) (byte, bool) {
	switch {
	case value >= '0' && value <= '9':
		return value - '0', true
	case value >= 'a' && value <= 'f':
		return value - 'a' + 10, true
	case value >= 'A' && value <= 'F':
		return value - 'A' + 10, true
	default:
		return 0, false
	}
}

func postgresDataSource(cfg DatabaseConfig) (string, error) {
	if strings.Contains(cfg.Host, "=") && !strings.Contains(cfg.Host, "://") {
		return "", fmt.Errorf("database host is invalid")
	}
	parsed := url.URL{Scheme: "postgres"}
	if cfg.Username != "" {
		if cfg.Password != "" {
			parsed.User = url.UserPassword(cfg.Username, cfg.Password)
		} else {
			parsed.User = url.User(cfg.Username)
		}
	}
	query := parsed.Query()
	if strings.HasPrefix(cfg.Host, "unix://") {
		query.Set("host", filepath.Clean(strings.TrimPrefix(cfg.Host, "unix://")))
		if cfg.Port != "" {
			query.Set("port", cfg.Port)
		}
	} else {
		parsed.Host = sqlHostPort(cfg.Host, cfg.Port, "5432")
	}
	parsed.Path = "/" + strings.TrimPrefix(cfg.Name, "/")
	sslMode := strings.TrimSpace(cfg.SSLMode)
	if sslMode == "" {
		sslMode = "disable"
	} else if strings.EqualFold(sslMode, "allow") {
		sslMode = "prefer"
	}
	query.Set("sslmode", sslMode)
	if cfg.SSLCA != "" {
		query.Set("sslrootcert", cfg.SSLCA)
	}
	if cfg.SSLCert != "" {
		query.Set("sslcert", cfg.SSLCert)
	}
	if cfg.SSLKey != "" {
		query.Set("sslkey", cfg.SSLKey)
	}
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

func mysqlDataSource(cfg DatabaseConfig, parsed *url.URL) (string, error) {
	connection := mysql.NewConfig()
	connection.ParseTime = true
	if parsed != nil {
		if parsed.User != nil {
			connection.User = parsed.User.Username()
			connection.Passwd, _ = parsed.User.Password()
		}
		connection.DBName = strings.TrimPrefix(parsed.Path, "/")
		if parsed.Hostname() != "" {
			connection.Net = "tcp"
			connection.Addr = sqlHostPort(parsed.Hostname(), parsed.Port(), "3306")
		} else if parsed.Path != "" {
			connection.Net = "unix"
			connection.Addr = filepath.Clean(parsed.Path)
		}
		if connection.Params == nil {
			connection.Params = make(map[string]string)
		}
		for key, values := range parsed.Query() {
			if strings.EqualFold(key, "ssl") || strings.EqualFold(key, "tls") || strings.EqualFold(key, "sslmode") {
				if len(values) > 0 {
					mode, err := mysqlURLTLSMode(key, values[len(values)-1])
					if err != nil {
						return "", fmt.Errorf("MySQL TLS configuration is invalid")
					}
					connection.TLSConfig = mode
				}
				continue
			}
			if len(values) > 0 {
				connection.Params[key] = values[len(values)-1]
			}
		}
	} else {
		connection.User = cfg.Username
		connection.Passwd = cfg.Password
		connection.DBName = cfg.Name
		if strings.HasPrefix(cfg.Host, "unix://") {
			connection.Net = "unix"
			connection.Addr = filepath.Clean(strings.TrimPrefix(cfg.Host, "unix://"))
		} else {
			connection.Net = "tcp"
			connection.Addr = sqlHostPort(cfg.Host, cfg.Port, "3306")
		}
		var err error
		connection.TLSConfig, err = mysqlTLSMode(cfg.SSLMode, cfg)
		if err != nil {
			return "", fmt.Errorf("MySQL TLS configuration is invalid")
		}
	}
	if connection.Net == "" {
		connection.Net = "tcp"
		connection.Addr = "127.0.0.1:3306"
	}
	return connection.FormatDSN(), nil
}

func mysqlURLTLSMode(option, value string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(value))
	switch strings.ToLower(strings.TrimSpace(option)) {
	case "sslmode":
		switch mode {
		case "allow", "prefer":
			mode = "prefer"
		case "disable", "require", "verify-ca", "verify-full":
		case "":
			return "", fmt.Errorf("empty SSL mode")
		default:
			return "", fmt.Errorf("unsupported SSL mode")
		}
	case "tls":
		switch mode {
		case "1", "yes", "on":
			mode = "require"
		case "0", "no", "off":
			mode = "disable"
		case "true":
			mode = "require"
		case "false":
			mode = "disable"
		case "preferred":
			mode = "prefer"
		}
	}
	return mysqlTLSMode(mode, DatabaseConfig{})
}

func mysqlTLSMode(mode string, cfg DatabaseConfig) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "disable", "disabled", "false", "none":
		return "false", nil
	case "prefer", "optional", "preferred":
		return "preferred", nil
	case "require", "required", "true", "skip-verify":
		return "skip-verify", nil
	case "verify-ca", "verify-full":
		return registerMySQLTLSConfig(mode, cfg)
	default:
		return "", fmt.Errorf("unsupported TLS mode")
	}
}

func registerMySQLTLSConfig(mode string, cfg DatabaseConfig) (string, error) {
	seed := strings.Join([]string{mode, cfg.SSLCA, cfg.SSLCert, cfg.SSLKey}, "\x00")
	hash := sha256.Sum256([]byte(seed))
	name := "casman-" + hex.EncodeToString(hash[:8])
	mysqlTLSConfigs.Lock()
	defer mysqlTLSConfigs.Unlock()
	if _, loaded := mysqlTLSConfigs.registered[name]; loaded {
		return name, nil
	}
	configuration := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.SSLCA != "" {
		pem, err := os.ReadFile(cfg.SSLCA)
		if err != nil {
			return "", fmt.Errorf("cannot read configured CA certificate")
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return "", fmt.Errorf("configured CA certificate is invalid")
		}
		configuration.RootCAs = roots
	}
	if cfg.SSLCert != "" || cfg.SSLKey != "" {
		certificate, err := tls.LoadX509KeyPair(cfg.SSLCert, cfg.SSLKey)
		if err != nil {
			return "", fmt.Errorf("configured client certificate or key is invalid")
		}
		configuration.Certificates = []tls.Certificate{certificate}
	}
	if strings.EqualFold(mode, "verify-ca") {
		configuration.InsecureSkipVerify = true
		configuration.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return fmt.Errorf("database server did not present a certificate")
			}
			intermediates := x509.NewCertPool()
			for _, certificate := range state.PeerCertificates[1:] {
				intermediates.AddCert(certificate)
			}
			_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: configuration.RootCAs, Intermediates: intermediates})
			return err
		}
	}
	if err := mysql.RegisterTLSConfig(name, configuration); err != nil {
		return "", fmt.Errorf("registering database TLS configuration")
	}
	mysqlTLSConfigs.registered[name] = struct{}{}
	return name, nil
}

func mssqlDataSource(cfg DatabaseConfig) (string, error) {
	parsed := url.URL{Scheme: "sqlserver"}
	if cfg.Username != "" {
		if cfg.Password != "" {
			parsed.User = url.UserPassword(cfg.Username, cfg.Password)
		} else {
			parsed.User = url.User(cfg.Username)
		}
	}
	parsed.Host = sqlHostPort(cfg.Host, cfg.Port, "1433")
	query := parsed.Query()
	if cfg.Name != "" {
		query.Set("database", cfg.Name)
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.SSLMode))
	switch mode {
	case "", "disable":
		query.Set("encrypt", "false")
	case "prefer", "require":
		query.Set("encrypt", "true")
		query.Set("TrustServerCertificate", "true")
	case "verify-ca", "verify-full":
		query.Set("encrypt", "true")
		query.Set("TrustServerCertificate", "false")
	}
	if cfg.SSLCA != "" {
		query.Set("certificate", cfg.SSLCA)
	}
	if cfg.SSLCert != "" {
		query.Set("cert", cfg.SSLCert)
	}
	if cfg.SSLKey != "" {
		query.Set("key", cfg.SSLKey)
	}
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

func sqlHostPort(host, port, defaultPort string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		host = "localhost"
	}
	if strings.Contains(host, "://") {
		return host
	}
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	if address := net.ParseIP(strings.Trim(host, "[]")); address != nil {
		host = strings.Trim(host, "[]")
	}
	if port == "" {
		port = defaultPort
	}
	return net.JoinHostPort(host, port)
}

func redactSQLDataSource(raw string) string {
	if parsed, err := parseSQLURL(raw); err == nil && parsed.User != nil {
		username := parsed.User.Username()
		if _, hasPassword := parsed.User.Password(); hasPassword {
			parsed.User = url.UserPassword(username, "********")
		}
		query := parsed.Query()
		for key := range query {
			switch strings.ToLower(key) {
			case "password", "pwd", "token", "authtoken", "auth_token", "jwt", "access_token":
				query.Set(key, "********")
			}
		}
		parsed.RawQuery = query.Encode()
		return parsed.String()
	}
	return "[database connection string]"
}
