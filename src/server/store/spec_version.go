package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/casman/src/common/specversion"
)

var resetTableOrder = []string{
	"security_thanks",
	"captcha_challenges",
	"security_reports",
	"security_pgp_key_metadata",
	"app_secrets",
	"ssl_credentials",
	"webhook_outbox",
	"backups",
	"token_view_nonces",
	"api_tokens",
	"owners",
	"maintenance_probe",
	"update_check_state",
	"scheduler_history",
	"scheduler_tasks",
	"audit_log",
	"ip_blocks",
	"rate_limits",
	"page_views",
	"manpages",
	"server_state",
}

func initializeVersionedSQLite(path string, logger queryLogFunc, pool connectionPoolConfig, cfg DatabaseConfig) (*DB, error) {
	db, err := openSQLiteFileWithPool(path, logger, pool)
	if err != nil {
		return nil, fmt.Errorf("opening database: %w", err)
	}
	configureSelfHealing(db, cfg)
	if resetPolicyEnabled(cfg) {
		if _, err := resetDatabaseIfOutdated(db.conn, false, cfg); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	initialized, err := initializeDB(db)
	if err != nil {
		return nil, err
	}
	if cfg.AppReset && !memoryDatabasePath(path) && !cfg.AppOwnedPath {
		return initialized, nil
	}
	if err := ensureSpecVersion(initialized, cfg); err != nil {
		_ = initialized.Close()
		return nil, err
	}
	return initialized, nil
}

func initializeVersionedRemoteDatabase(db *DB, cfg DatabaseConfig) (*DB, error) {
	if resetPolicyEnabled(cfg) && db != nil && !db.RemoteOffline() {
		if _, err := resetDatabaseIfOutdated(db.conn, true, cfg); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	initialized, err := initializeRemoteDatabase(db)
	if err != nil {
		return nil, err
	}
	if !initialized.RemoteOffline() {
		if err := ensureSpecVersion(initialized, cfg); err != nil {
			_ = initialized.Close()
			return nil, err
		}
	}
	return initialized, nil
}

func ReadRecordedSpecVersion(cfg DatabaseConfig) (string, bool, bool) {
	driver := strings.ToLower(strings.TrimSpace(cfg.Driver))
	if driver == "" || driver == "sqlite" || driver == "sqlite2" || driver == "sqlite3" {
		path := strings.TrimSpace(cfg.Path)
		if path == "" {
			path = strings.TrimSpace(cfg.URL)
		}
		if memoryDatabasePath(path) {
			return "", false, true
		}
		resolvedPath := sqliteDatabasePath(path)
		info, err := os.Lstat(resolvedPath)
		if os.IsNotExist(err) {
			return "", false, true
		}
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return "", true, false
		}
		readOnlyPath, err := sqliteReadOnlyDataSource(path)
		if err != nil {
			return "", true, false
		}
		connection, err := sql.Open("sqlite", readOnlyPath)
		if err != nil {
			return "", true, false
		}
		defer func() { _ = connection.Close() }()
		version, err := readSpecVersion(connection, "server_state")
		if isMissingSpecVersionTable(err) || errors.Is(err, sql.ErrNoRows) {
			exists, tableErr := hasApplicationTables(connection, false)
			return "", exists, tableErr == nil
		}
		if err != nil {
			return "", true, false
		}
		return version, true, true
	}
	connection, _, err := OpenRemoteConnection(cfg)
	if err != nil {
		return "", false, false
	}
	defer func() { _ = connection.Close() }()
	version, err := readSpecVersion(connection, databaseObjectName("server_state", true))
	if isMissingSpecVersionTable(err) || errors.Is(err, sql.ErrNoRows) {
		exists, tableErr := hasApplicationTables(connection, true)
		return "", exists, tableErr == nil
	}
	if err != nil {
		return "", true, false
	}
	return version, true, true
}

func ResetRemoteApplicationDatabase(cfg DatabaseConfig) error {
	connection, _, err := OpenRemoteConnection(cfg)
	if err != nil {
		return err
	}
	defer func() { _ = connection.Close() }()
	clearApplicationCacheForReset(cfg)
	return resetApplicationTables(connection, true)
}

func ResetLocalApplicationDatabase(path string, cfg DatabaseConfig) error {
	if memoryDatabasePath(path) {
		return nil
	}
	connection, err := sql.Open("sqlite", path)
	if err != nil {
		return err
	}
	defer func() { _ = connection.Close() }()
	clearApplicationCacheForReset(cfg)
	return resetApplicationTables(connection, false)
}

func resetDatabaseIfOutdated(connection *sql.DB, remote bool, cfg DatabaseConfig) (bool, error) {
	if !remote {
		path := strings.TrimSpace(cfg.Path)
		if path == "" {
			path = strings.TrimSpace(cfg.URL)
		}
		if !memoryDatabasePath(path) && !cfg.AppOwnedPath {
			log.Printf("WARN: stale database at %q is outside the app-owned tree; reset was skipped", path)
			return false, nil
		}
	}
	version, err := readSpecVersion(connection, databaseObjectName("server_state", remote))
	stale := versionIsStale(version, requiredResetVersion(cfg))
	if isMissingSpecVersionTable(err) || errors.Is(err, sql.ErrNoRows) {
		exists, existsErr := hasApplicationTables(connection, remote)
		if existsErr != nil {
			return false, fmt.Errorf("checking application database tables: %w", existsErr)
		}
		stale = exists
	} else if err != nil {
		return false, fmt.Errorf("reading database specification version: %w", err)
	}
	if !stale {
		return false, nil
	}
	log.Printf("WARN: resetting database with specification version %q; required version is %q", version, requiredResetVersion(cfg))
	clearApplicationCacheForReset(cfg)
	if err := resetApplicationTables(connection, remote); err != nil {
		return false, err
	}
	return true, nil
}

func clearApplicationCacheForReset(cfg DatabaseConfig) {
	if cfg.CacheClearer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := cfg.CacheClearer(ctx)
		cancel()
		if err != nil {
			log.Printf("WARN: application cache is unavailable during database reset; cache keys were not cleared")
		}
		return
	}
}

func resetApplicationTables(connection *sql.DB, remote bool) error {
	for _, name := range resetTableOrder {
		if _, err := connection.Exec("DROP TABLE IF EXISTS " + databaseObjectName(name, remote)); err != nil {
			return fmt.Errorf("resetting application table %s: %w", name, err)
		}
	}
	return nil
}

func hasApplicationTables(connection *sql.DB, remote bool) (bool, error) {
	for _, name := range resetTableOrder {
		if name == "server_state" {
			continue
		}
		rows, err := connection.Query("SELECT * FROM " + databaseObjectName(name, remote) + " WHERE 1=0")
		if err == nil {
			_ = rows.Close()
			return true, nil
		}
		if isMissingSpecVersionTable(err) {
			continue
		}
		return false, err
	}
	return false, nil
}

func readSpecVersion(connection *sql.DB, table string) (string, error) {
	var version string
	err := connection.QueryRow(`SELECT value FROM ` + table + ` WHERE key='server.spec_version'`).Scan(&version)
	return version, err
}

func ensureSpecVersion(db *DB, cfg DatabaseConfig) error {
	version := firstRunSpecVersion(cfg)
	recorded, err := db.GetSpecVersion(context.Background())
	if err != nil {
		return fmt.Errorf("reading database specification version: %w", err)
	}
	if strings.TrimSpace(recorded) != "" {
		return nil
	}
	if err := db.SetSpecVersion(context.Background(), version); err != nil {
		return fmt.Errorf("recording database specification version: %w", err)
	}
	return nil
}

func SpecVersionAtOrAfterResetCutoff(version string) bool {
	return versionIsAtOrAfter(version, specversion.ResetCutoff)
}

func SpecVersionAtOrAfter(version, cutoff string) bool {
	return versionIsAtOrAfter(version, cutoff)
}

func versionIsAtOrAfter(version, cutoff string) bool {
	version = strings.TrimSpace(version)
	cutoff = strings.TrimSpace(cutoff)
	if !validSpecVersion(version) || !validSpecVersion(cutoff) {
		return false
	}
	return version >= cutoff
}

func versionIsStale(version, cutoff string) bool {
	return strings.TrimSpace(cutoff) != "" && !versionIsAtOrAfter(version, cutoff)
}

func resetPolicyEnabled(cfg DatabaseConfig) bool {
	return cfg.AppReset || strings.TrimSpace(cfg.AppResetFloor) != ""
}

func requiredResetVersion(cfg DatabaseConfig) string {
	return RequiredResetVersion(cfg.AppReset, cfg.AppResetCutoff, cfg.AppResetFloor)
}

func RequiredResetVersion(appReset bool, cutoff, floor string) string {
	required := strings.TrimSpace(floor)
	if appReset {
		activeCutoff := resetCutoff(cutoff)
		if activeCutoff > required {
			required = activeCutoff
		}
	}
	return required
}

func firstRunSpecVersion(cfg DatabaseConfig) string {
	version := specVersion(cfg.SpecVersion)
	if cfg.AppReset {
		cutoff := resetCutoff(cfg.AppResetCutoff)
		if cutoff > version {
			version = cutoff
		}
	}
	if floor := strings.TrimSpace(cfg.AppResetFloor); floor > version {
		version = floor
	}
	return version
}

func resetCutoff(value string) string {
	cutoff := specversion.ResetCutoff
	value = strings.TrimSpace(value)
	if validSpecVersion(value) && value <= time.Now().UTC().Format("200601021504") && value > cutoff {
		cutoff = value
	}
	return cutoff
}

func validSpecVersion(value string) bool {
	if len(value) != 12 {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func specVersion(value string) string {
	if strings.TrimSpace(value) == "" {
		return specversion.CASMAN_SPEC_VERSION
	}
	return strings.TrimSpace(value)
}

func isMissingSpecVersionTable(err error) bool {
	if err == nil || errors.Is(err, sql.ErrNoRows) {
		return false
	}
	message := strings.ToLower(err.Error())
	for _, fragment := range []string{"no such table", "does not exist", "undefined table", "invalid object name"} {
		if strings.Contains(message, fragment) {
			return true
		}
	}
	return false
}

func memoryDatabasePath(path string) bool {
	clean := strings.ToLower(strings.TrimSpace(path))
	return clean == "" || clean == ":memory:" || strings.Contains(clean, "mode=memory")
}

func sqliteDatabasePath(path string) string {
	if strings.HasPrefix(path, "file:") {
		path = strings.TrimPrefix(path, "file:")
		if query := strings.IndexByte(path, '?'); query >= 0 {
			path = path[:query]
		}
	}
	return path
}

func sqliteReadOnlyDataSource(path string) (string, error) {
	var parsed *url.URL
	if strings.HasPrefix(path, "file:") {
		var err error
		parsed, err = url.Parse(path)
		if err != nil {
			return "", err
		}
	} else {
		absolute, err := filepath.Abs(path)
		if err != nil {
			return "", err
		}
		parsed = &url.URL{Scheme: "file", Path: filepath.ToSlash(absolute)}
	}
	query := parsed.Query()
	query.Set("mode", "ro")
	query.Add("_pragma", "query_only(1)")
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}
