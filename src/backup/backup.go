// Package backup implements backup and restore functionality.
// See AI.md PART 21 for details.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/secret"
	"github.com/shirou/gopsutil/v4/disk"
	"golang.org/x/crypto/argon2"
	"gopkg.in/yaml.v3"
	_ "modernc.org/sqlite"
)

const (
	backupArgon2MinMemoryKiB  uint32 = 8192
	backupArgon2MaxMemoryKiB  uint32 = 65536
	backupArgon2MinIterations uint32 = 1
	backupArgon2MaxIterations uint32 = 3
	backupArgon2MinLanes      uint32 = 1
	backupArgon2MaxLanes      uint32 = 4
)

// Config holds backup configuration.
type Config struct {
	Dir                string
	CacheDir           string
	DiskThreshold      float64
	Restore            RestoreLimits
	EncryptionPassword string
	Retention          RetentionConfig
	Encryption         EncryptionConfig
	Compliance         bool
}

type RestoreLimits struct {
	MaxArchiveSize  int64
	MaxExpandedSize int64
	MaxFiles        int64
	MaxPathLength   int
}

// RetentionConfig holds retention settings.
type RetentionConfig struct {
	MaxBackups   int
	KeepWeekly   int
	KeepMonthly  int
	KeepYearly   int
	MaxTotalSize string
}

// EncryptionConfig holds encryption settings.
type EncryptionConfig struct {
	Enabled      bool
	PasswordHint string
}

// DefaultConfig returns default backup configuration.
func DefaultConfig() Config {
	return Config{
		DiskThreshold: defaultDiskUsageThreshold,
		Retention: RetentionConfig{
			MaxBackups:   1,
			KeepWeekly:   0,
			KeepMonthly:  0,
			KeepYearly:   0,
			MaxTotalSize: "10%",
		},
		Encryption: EncryptionConfig{
			Enabled: false,
		},
		Compliance: false,
	}
}

func createProjectTempDir(purpose string) (string, error) {
	if strings.TrimSpace(purpose) == "" {
		return "", fmt.Errorf("temporary directory purpose is required")
	}
	projectRoot := strings.TrimSpace(os.Getenv("PROJECT_TMP_DIR"))
	if projectRoot == "" {
		tempRoot := strings.TrimSpace(os.Getenv("TMPDIR"))
		if tempRoot == "" {
			tempRoot = strings.TrimSpace(os.Getenv("TEMP"))
		}
		if tempRoot == "" {
			tempRoot = strings.TrimSpace(os.Getenv("TMP"))
		}
		if tempRoot == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", fmt.Errorf("resolve user home for temporary storage: %w", err)
			}
			tempRoot = filepath.Join(home, ".local", "tmp")
		}
		projectRoot = filepath.Join(tempRoot, config.ProjectOrg, config.ProjectName)
	}
	projectRoot, err := filepath.Abs(projectRoot)
	if err != nil {
		return "", fmt.Errorf("resolve project temporary root: %w", err)
	}
	projectRoot, err = resolveProjectTempRoot(projectRoot)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(projectRoot, 0o700); err != nil {
		return "", fmt.Errorf("create project temporary root: %w", err)
	}
	projectRoot, err = filepath.EvalSymlinks(projectRoot)
	if err != nil {
		return "", fmt.Errorf("resolve project temporary root symlinks: %w", err)
	}
	if err := validateProjectTempRoot(projectRoot); err != nil {
		return "", err
	}
	runsDir := filepath.Join(projectRoot, "runs")
	if err := os.Mkdir(runsDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", fmt.Errorf("create project temporary runs directory: %w", err)
	}
	runsInfo, err := os.Lstat(runsDir)
	if err != nil {
		return "", fmt.Errorf("inspect project temporary runs directory: %w", err)
	}
	if runsInfo.Mode()&os.ModeSymlink != 0 || !runsInfo.IsDir() {
		return "", fmt.Errorf("project temporary runs path is not a directory")
	}
	if err := os.Chmod(runsDir, 0o700); err != nil {
		return "", fmt.Errorf("secure project temporary runs directory: %w", err)
	}
	directory, err := os.MkdirTemp(runsDir, config.ProjectName+"-"+purpose+"-")
	if err != nil {
		return "", err
	}
	return directory, nil
}

func validateProjectTempRoot(projectRoot string) error {
	projectRoot = filepath.Clean(projectRoot)
	if filepath.Base(filepath.Dir(projectRoot)) != config.ProjectOrg || filepath.Base(projectRoot) != config.ProjectName {
		return fmt.Errorf("project temporary root must end in %s/%s", config.ProjectOrg, config.ProjectName)
	}
	return nil
}

func resolveProjectTempRoot(projectRoot string) (string, error) {
	projectRoot = filepath.Clean(projectRoot)
	if err := validateProjectTempRoot(projectRoot); err != nil {
		return "", err
	}

	cursor := projectRoot
	var missing []string
	for {
		resolved, err := filepath.EvalSymlinks(cursor)
		if err == nil {
			for index := len(missing) - 1; index >= 0; index-- {
				resolved = filepath.Join(resolved, missing[index])
			}
			resolved, err = filepath.Abs(resolved)
			if err != nil {
				return "", fmt.Errorf("resolve project temporary root: %w", err)
			}
			if err := validateProjectTempRoot(resolved); err != nil {
				return "", err
			}
			return resolved, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("resolve project temporary root symlinks: %w", err)
		}
		parent := filepath.Dir(cursor)
		if parent == cursor {
			return "", fmt.Errorf("resolve project temporary root symlinks: %w", err)
		}
		missing = append(missing, filepath.Base(cursor))
		cursor = parent
	}
}

func RetentionConfigFromConfig(input config.BackupRetentionConfig) RetentionConfig {
	retention := RetentionConfig{MaxBackups: input.MaxBackups, KeepWeekly: input.KeepWeekly, KeepMonthly: input.KeepMonthly, KeepYearly: input.KeepYearly, MaxTotalSize: strings.TrimSpace(input.MaxTotalSize)}
	if retention.MaxBackups < 1 {
		log.Printf("WARN: max_backups: %d invalid, using default 1", retention.MaxBackups)
		retention.MaxBackups = 1
	}
	for _, value := range []struct {
		name   string
		target *int
	}{{"keep_weekly", &retention.KeepWeekly}, {"keep_monthly", &retention.KeepMonthly}, {"keep_yearly", &retention.KeepYearly}} {
		if *value.target < 0 {
			log.Printf("WARN: %s: %d invalid, using default 0", value.name, *value.target)
			*value.target = 0
		}
	}
	if retention.MaxBackups > 7 {
		log.Printf("WARN: max_backups: %d exceeds recommended 7", retention.MaxBackups)
	}
	if retention.KeepWeekly > 8 {
		log.Printf("WARN: keep_weekly: %d exceeds recommended 8", retention.KeepWeekly)
	}
	if retention.KeepMonthly > 12 {
		log.Printf("WARN: keep_monthly: %d exceeds recommended 12", retention.KeepMonthly)
	}
	if retention.KeepYearly > 2 {
		log.Printf("WARN: keep_yearly: %d exceeds recommended 2", retention.KeepYearly)
	}
	if retention.MaxTotalSize == "" {
		retention.MaxTotalSize = "10%"
	}
	validSize := isDisabledRetentionValue(retention.MaxTotalSize)
	if strings.HasSuffix(retention.MaxTotalSize, "%") {
		percent, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(retention.MaxTotalSize, "%")), 64)
		validSize = err == nil && !math.IsNaN(percent) && !math.IsInf(percent, 0) && percent >= 0
	} else if !validSize {
		_, err := parseBackupByteSize(retention.MaxTotalSize)
		validSize = err == nil
	}
	if !validSize {
		log.Printf("WARN: max_total_size %q invalid, using default 10%%", retention.MaxTotalSize)
		retention.MaxTotalSize = "10%"
	}
	return retention
}

func isDisabledRetentionValue(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "0", "false", "no", "none", "disable", "disabled", "off":
		return true
	default:
		return false
	}
}

func RestoreLimitsFromConfig(input config.RestoreConfig) RestoreLimits {
	limits := RestoreLimits{MaxArchiveSize: 20 << 30, MaxExpandedSize: 50 << 30, MaxFiles: 1_000_000, MaxPathLength: 4096}
	if value := strings.TrimSpace(input.MaxArchiveSize); value != "" {
		if parsed, err := parseBackupByteSize(value); err == nil && parsed > 0 {
			limits.MaxArchiveSize = parsed
		} else {
			log.Printf("WARN: invalid restore.max_archive_size %q; using default", value)
		}
	}
	if value := strings.TrimSpace(input.MaxExpandedSize); value != "" {
		if parsed, err := parseBackupByteSize(value); err == nil && parsed > 0 {
			limits.MaxExpandedSize = parsed
		} else {
			log.Printf("WARN: invalid restore.max_expanded_size %q; using default", value)
		}
	}
	if input.MaxFiles > 0 {
		limits.MaxFiles = input.MaxFiles
	} else if input.MaxFiles < 0 {
		log.Printf("WARN: invalid restore.max_files %d; using default", input.MaxFiles)
	}
	if input.MaxPathLength > 0 {
		limits.MaxPathLength = input.MaxPathLength
	} else if input.MaxPathLength < 0 {
		log.Printf("WARN: invalid restore.max_path_length %d; using default", input.MaxPathLength)
	}
	return limits
}

// Manifest holds backup metadata.
type Manifest struct {
	Version          string         `json:"version"`
	CreatedAt        time.Time      `json:"created_at"`
	CreatedBy        string         `json:"created_by"`
	AppVersion       string         `json:"app_version"`
	SourceDriver     string         `json:"source_driver"`
	Contents         []string       `json:"contents"`
	Encrypted        bool           `json:"encrypted"`
	EncryptionMethod string         `json:"encryption_method,omitempty"`
	Type             string         `json:"type"`
	SnapshotAt       time.Time      `json:"snapshot_at"`
	SHA256           string         `json:"sha256"`
	Files            []ManifestFile `json:"files,omitempty"`
	BaseBackup       string         `json:"base_backup,omitempty"`
	BaseSHA256       string         `json:"base_sha256,omitempty"`
	Deleted          []string       `json:"deleted,omitempty"`
}

type ManifestFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	MTime  int64  `json:"mtime"`
	SHA256 string `json:"sha256"`
}

type appSecretRecord struct {
	Name      string `json:"name"`
	Value     string `json:"value"`
	UpdatedAt string `json:"updated_at"`
}

// Manager handles backup operations.
type Manager struct {
	config                   Config
	complianceEnabled        atomic.Bool
	diskThreshold            atomic.Uint64
	backupDir                string
	cacheDir                 string
	appVersion               string
	configDir                string
	dataDir                  string
	snapshotters             map[string]sqliteSnapshotter
	audit                    func(action string, details map[string]string, success bool)
	diskUsage                func(string) (*disk.UsageStat, error)
	verifyArchiveFn          func(string, string) error
	requiredFiles            map[string]string
	configuredTLSFiles       map[string]struct{}
	includeSSL               bool
	includeData              bool
	remoteDatabase           bool
	sourceDriver             string
	remoteCachePath          string
	exportAppSecrets         func(context.Context) ([]byte, error)
	restoreAppSecretsHandler func(context.Context, []byte) error
	inspectRemoteSecrets     func(context.Context) (map[string]string, error)
	seedRemoteDatabase       func(context.Context, string) error
	restoreRemoteDatabase    func(context.Context, string, []byte) error
	pendingRemoteSecrets     []byte
	restoreBackupPassword    string
}

const defaultDiskUsageThreshold = 90.0

type sqliteSnapshotter struct {
	archiveName string
	snapshot    func(context.Context, string) error
}

type archiveFile struct {
	sourcePath  string
	archiveName string
	sourceMTime int64
	sourceMode  int64
}

// New creates a new backup Manager.
func New(cfg Config, appVersion, configDir, dataDir string) *Manager {
	backupDir := ""
	if cfg.Dir != "" {
		backupDir = cfg.Dir
	}
	if cfg.Dir != "" {
		if absolute, err := filepath.Abs(cfg.Dir); err == nil {
			backupDir = filepath.Clean(absolute)
		}
	}
	if cfg.Restore.MaxArchiveSize <= 0 {
		cfg.Restore.MaxArchiveSize = 20 << 30
	}
	if cfg.Restore.MaxExpandedSize <= 0 {
		cfg.Restore.MaxExpandedSize = 50 << 30
	}
	if cfg.Restore.MaxFiles <= 0 {
		cfg.Restore.MaxFiles = 1_000_000
	}
	if cfg.Restore.MaxPathLength <= 0 {
		cfg.Restore.MaxPathLength = 4096
	}
	if strings.TrimSpace(cfg.CacheDir) == "" {
		cfg.CacheDir = filepath.Join(dataDir, "cache")
	}
	if absolute, err := filepath.Abs(cfg.CacheDir); err == nil {
		cfg.CacheDir = filepath.Clean(absolute)
	}
	if math.IsNaN(cfg.DiskThreshold) || math.IsInf(cfg.DiskThreshold, 0) || cfg.DiskThreshold <= 0 || cfg.DiskThreshold > 100 {
		cfg.DiskThreshold = defaultDiskUsageThreshold
	}
	manager := &Manager{
		config:             cfg,
		backupDir:          backupDir,
		cacheDir:           cfg.CacheDir,
		appVersion:         appVersion,
		configDir:          configDir,
		dataDir:            dataDir,
		snapshotters:       make(map[string]sqliteSnapshotter),
		configuredTLSFiles: make(map[string]struct{}),
		requiredFiles:      make(map[string]string),
		sourceDriver:       "sqlite",
	}
	manager.complianceEnabled.Store(cfg.Compliance)
	manager.SetDiskThreshold(cfg.DiskThreshold)
	return manager
}

func (m *Manager) cacheTempDir() (string, error) {
	if m == nil || strings.TrimSpace(m.cacheDir) == "" {
		return "", fmt.Errorf("application cache directory is not configured")
	}
	dir := filepath.Join(m.cacheDir, "tmp")
	info, err := os.Stat(dir)
	if err != nil {
		return "", fmt.Errorf("application temporary directory %s is unavailable: %w", dir, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("application temporary path %s is not a directory", dir)
	}
	return dir, nil
}

// SetCompliance updates the compliance backup requirement safely during reload.
func (m *Manager) SetCompliance(enabled bool) {
	if m != nil {
		m.complianceEnabled.Store(enabled)
	}
}

// SetDiskThreshold updates the backup preflight threshold during config reload.
func (m *Manager) SetDiskThreshold(threshold float64) {
	if m == nil {
		return
	}
	if math.IsNaN(threshold) || math.IsInf(threshold, 0) || threshold <= 0 || threshold > 100 {
		threshold = defaultDiskUsageThreshold
	}
	m.diskThreshold.Store(math.Float64bits(threshold))
}

// SetRestoreBackupPassword sets the encrypted password for future scheduled backups.
func (m *Manager) SetRestoreBackupPassword(password string) error {
	if m == nil || password == "" {
		return fmt.Errorf("scheduled backup password is required")
	}
	m.restoreBackupPassword = password
	return nil
}

// ConfigureTLSFiles registers configured TLS inputs that every backup must preserve.
func (m *Manager) ConfigureTLSFiles(cfg *config.Config) {
	if m == nil || cfg == nil {
		return
	}
	for path := range m.configuredTLSFiles {
		delete(m.requiredFiles, path)
	}
	m.configuredTLSFiles = make(map[string]struct{})
	register := func(path, archiveName string) {
		m.requiredFiles[path] = archiveName
		m.configuredTLSFiles[path] = struct{}{}
	}
	m.setDatabaseSource(cfg.Server.Database)
	for _, name := range []string{
		cfg.Database.TLS.CA, cfg.Database.TLS.Cert, cfg.Database.TLS.Key,
		cfg.Database.CacheServer.TLSCA, cfg.Database.CacheServer.TLSCert, cfg.Database.CacheServer.TLSKey,
	} {
		if name == "" {
			continue
		}
		path := filepath.Join(m.configDir, "ssl", filepath.Base(name))
		register(path, m.archiveName(path))
	}
	for _, name := range []string{
		cfg.Server.Logs.Remote.Syslog.TLS.CAFile,
		cfg.Server.Logs.Remote.Syslog.TLS.ClientCertFile,
		cfg.Server.Logs.Remote.Syslog.TLS.ClientKeyFile,
	} {
		if name == "" {
			continue
		}
		path := filepath.Join(m.configDir, "ssl", filepath.FromSlash(name))
		register(path, m.archiveName(path))
	}
	cert, key := strings.TrimSpace(cfg.Server.SSL.Cert), strings.TrimSpace(cfg.Server.SSL.Key)
	if cert == "" || key == "" {
		return
	}
	sslRoot, _ := filepath.Abs(filepath.Join(m.configDir, "ssl"))
	for _, pair := range []struct{ value, role string }{{cert, "cert"}, {key, "key"}} {
		path := pair.value
		if !filepath.IsAbs(path) {
			path = filepath.Join(m.configDir, path)
		}
		path, _ = filepath.Abs(path)
		if path == sslRoot || strings.HasPrefix(path, sslRoot+string(filepath.Separator)) {
			continue
		}
		register(path, filepath.ToSlash(filepath.Join("ssl-external", pair.role, filepath.Base(path))))
	}
}

// SetAppSecretsHandlers supplies remote database secret export and restore operations.
func (m *Manager) SetAppSecretsHandlers(export func(context.Context) ([]byte, error), restore func(context.Context, []byte) error) {
	if m == nil {
		return
	}
	m.exportAppSecrets = export
	m.restoreAppSecretsHandler = restore
}

// SetOptionalContents controls inclusion of the full SSL and data directories.
func (m *Manager) SetOptionalContents(includeSSL, includeData bool) {
	if m == nil {
		return
	}
	m.includeSSL = includeSSL
	m.includeData = includeData
}

// SetSQLiteSnapshotter registers a database snapshot source and its canonical archive path.
func (m *Manager) SetSQLiteSnapshotter(path, archiveName string, snapshot func(context.Context, string) error) {
	if path == "" || archiveName == "" || snapshot == nil {
		return
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return
	}
	m.snapshotters[filepath.Clean(abs)] = sqliteSnapshotter{archiveName: filepath.ToSlash(archiveName), snapshot: snapshot}
}

// SetAuditLogger installs a callback for backup lifecycle events.
func (m *Manager) SetAuditLogger(audit func(action string, details map[string]string, success bool)) {
	m.audit = audit
}

// EnsureBackupDir creates the cached backup directory, verifies it is writable,
// and removes only temporary artifacts from interrupted archive writes.
func (m *Manager) EnsureBackupDir() error {
	if m.backupDir == "" {
		return fmt.Errorf("backup directory is not configured")
	}
	mode := os.FileMode(0o700)
	if current, err := user.Current(); err == nil && current.Uid == "0" {
		mode = 0o755
	}
	if err := os.MkdirAll(m.backupDir, mode); err != nil {
		return m.backupDirectoryError(err)
	}
	if resolved, err := filepath.EvalSymlinks(m.backupDir); err == nil {
		m.backupDir = resolved
	} else {
		return m.backupDirectoryError(err)
	}
	if err := os.Chmod(m.backupDir, mode); err != nil {
		return m.backupDirectoryError(err)
	}
	probe, err := os.CreateTemp(m.backupDir, ".casman-write-probe-")
	if err != nil {
		return m.backupDirectoryError(err)
	}
	probePath := probe.Name()
	if err := probe.Close(); err != nil {
		_ = os.Remove(probePath)
		return m.backupDirectoryError(err)
	}
	if err := os.Remove(probePath); err != nil {
		return m.backupDirectoryError(err)
	}
	entries, err := os.ReadDir(m.backupDir)
	if err != nil {
		return m.backupDirectoryError(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || (!strings.HasSuffix(entry.Name(), ".partial") && !strings.HasSuffix(entry.Name(), ".partial.enc")) {
			continue
		}
		if err := os.Remove(filepath.Join(m.backupDir, entry.Name())); err != nil {
			log.Printf("WARN: backup startup sweep could not remove leftover %s: %v", filepath.Join(m.backupDir, entry.Name()), err)
		}
	}
	return nil
}

func (m *Manager) backupDirectoryError(cause error) error {
	info, statErr := os.Stat(m.backupDir)
	mode := "unknown"
	owner := "unknown"
	if statErr == nil {
		mode = fmt.Sprintf("%04o", info.Mode().Perm())
		if systemInfo := reflect.ValueOf(info.Sys()); systemInfo.IsValid() {
			if systemInfo.Kind() == reflect.Pointer {
				systemInfo = systemInfo.Elem()
			}
			if systemInfo.Kind() == reflect.Struct {
				uid := systemInfo.FieldByName("Uid")
				if uid.IsValid() && uid.CanUint() {
					if account, err := user.LookupId(fmt.Sprint(uid.Uint())); err == nil {
						owner = account.Username
					}
				}
			}
		}
	}
	current, _ := user.Current()
	userName := "unknown"
	if current != nil {
		userName = current.Username
	}
	return fmt.Errorf("backup directory %s is unavailable (owner=%s mode=%s running_user=%s): %w", m.backupDir, owner, mode, userName, cause)
}

func (m *Manager) logAudit(action string, details map[string]string, success bool) {
	if m.audit != nil {
		m.audit(action, details, success)
	}
}

// ShouldSkipForDiskSpace checks the configured backup volume before a full
// backup and audits insufficient free space or excessive disk usage.
func (m *Manager) ShouldSkipForDiskSpace() (bool, error) {
	volumePath := m.backupDir
	for {
		if info, err := os.Stat(volumePath); err == nil && info.IsDir() {
			break
		} else if err != nil && !os.IsNotExist(err) {
			return false, fmt.Errorf("checking backup directory: %w", err)
		}
		parent := filepath.Dir(volumePath)
		if parent == volumePath {
			return false, fmt.Errorf("no existing directory for backup path %q", m.backupDir)
		}
		volumePath = parent
	}
	usage, err := m.volumeUsage(volumePath)
	if err != nil {
		return false, fmt.Errorf("checking backup disk usage: %w", err)
	}
	backups, err := m.ListBackups()
	if err != nil {
		return false, fmt.Errorf("checking existing backups: %w", err)
	}
	var previousSize int64
	for _, item := range backups {
		if strings.Contains(item.Name, "-daily") || strings.Contains(item.Name, "-hourly") {
			continue
		}
		previousSize = item.Size
		break
	}
	threshold := math.Float64frombits(m.diskThreshold.Load())
	if shouldSkipForDiskSpace(usage.Free, usage.UsedPercent, previousSize, threshold) {
		m.logAudit("backup.skipped_disk_full", map[string]string{
			"free_space_bytes":   fmt.Sprint(usage.Free),
			"disk_usage_percent": fmt.Sprintf("%.2f", usage.UsedPercent),
			"threshold_percent":  fmt.Sprintf("%.2f", threshold),
		}, false)
		return true, nil
	}
	return false, nil
}

func shouldSkipForDiskSpace(free uint64, usagePercent float64, previousSize int64, threshold float64) bool {
	return free < uint64(previousSize)*2 || usagePercent > threshold
}

// Dir returns the configured backup directory. Used by admin handlers to
// resolve user-supplied filenames to full paths inside the backup root.
func (m *Manager) Dir() string { return m.backupDir }

// Backup creates a backup archive.
func (m *Manager) Backup(ctx context.Context, filename, password, createdBy string) (result string, resultErr error) {
	defer func() {
		if resultErr != nil {
			m.logAudit("backup.failed", map[string]string{"error": resultErr.Error()}, false)
		}
	}()
	if password == "" {
		password = m.config.EncryptionPassword
	}
	if m.complianceEnabled.Load() && password == "" {
		return "", fmt.Errorf("compliance mode requires encrypted backups - password required")
	}
	if m.config.Encryption.Enabled && password == "" {
		return "", fmt.Errorf("backup encryption is enabled but backup.encryption.password is empty")
	}
	snapshotAt := time.Now().UTC()

	// Ensure backup directory exists
	if err := m.EnsureBackupDir(); err != nil {
		return "", fmt.Errorf("creating backup directory: %w", err)
	}

	// Generate filename if not provided
	if filename == "" {
		timestamp := snapshotAt.Format("2006-01-02_150405")
		filename = fmt.Sprintf("%s_backup_%s.tar.gz", config.ProjectName, timestamp)
	}
	if filename == "." || filename == ".." || filepath.Base(filename) != filename || strings.ContainsAny(filename, "/\\") {
		return "", fmt.Errorf("backup filename must be a file name without path separators")
	}

	// Add encryption extension if needed
	encrypt := password != "" || m.config.Encryption.Enabled
	if encrypt && !strings.HasSuffix(filename, ".enc") {
		filename += ".enc"
	}

	backupPath := filepath.Join(m.backupDir, filename)

	// Collect files to backup
	files, err := m.collectBackupFiles()
	if err != nil {
		return "", fmt.Errorf("collecting files: %w", err)
	}

	if len(files) == 0 {
		return "", fmt.Errorf("no files to backup")
	}
	archiveFiles, cleanupSnapshots, err := m.snapshotFiles(ctx, files)
	if err != nil {
		return "", fmt.Errorf("snapshotting SQLite databases: %w", err)
	}
	defer cleanupSnapshots()
	archiveFiles, cleanupSecrets, err := m.appendAppSecretsSnapshot(ctx, archiveFiles)
	if err != nil {
		return "", fmt.Errorf("snapshotting application secrets: %w", err)
	}
	defer cleanupSecrets()

	// Create manifest
	fileRecords, err := manifestFiles(archiveFiles)
	if err != nil {
		return "", fmt.Errorf("building backup manifest: %w", err)
	}
	manifest := Manifest{
		Version:      "1.0.0",
		CreatedAt:    snapshotAt,
		CreatedBy:    createdBy,
		AppVersion:   m.appVersion,
		SourceDriver: m.backupSourceDriver(),
		Contents:     archiveFileNames(archiveFiles),
		Encrypted:    encrypt,
		Type:         "full",
		SnapshotAt:   snapshotAt,
		Files:        fileRecords,
	}
	manifest.SHA256 = manifestFilesDigest(manifest.Files)
	if encrypt {
		manifest.EncryptionMethod = "AES-256-GCM"
	}

	if _, err := os.Stat(backupPath); err == nil {
		return "", fmt.Errorf("backup file already exists: %s", filename)
	} else if !os.IsNotExist(err) {
		return "", err
	}
	if err := m.writeAndVerifyArchive(backupPath, archiveFiles, manifest, password); err != nil {
		m.logAudit("backup.verification_failed", map[string]string{"filename": filename, "check": err.Error()}, false)
		return "", fmt.Errorf("backup verification failed: %w", err)
	}

	info, statErr := os.Stat(backupPath)
	if statErr == nil {
		m.logAudit("backup.created", map[string]string{"filename": filename, "size": fmt.Sprint(info.Size()), "encrypted": fmt.Sprint(encrypt), "verification_status": "passed"}, true)
	}
	log.Printf("Backup: created %s (%d files)", filename, len(files))
	if err := m.ApplyRetention(); err != nil {
		log.Printf("Backup: retention cleanup failed after successful backup: %v", err)
	}
	return backupPath, nil
}

// BackupDaily creates the rolling daily incremental from the previous full,
// then creates the new full from the same captured snapshot.
func (m *Manager) BackupDaily(ctx context.Context, password, createdBy string) (result string, resultErr error) {
	return m.backupDailyAt(ctx, password, createdBy, time.Now().UTC())
}

// BackupHourly creates the rolling cumulative incremental from the newest full.
func (m *Manager) BackupHourly(ctx context.Context, password, createdBy string) (result string, resultErr error) {
	defer func() {
		if resultErr != nil {
			m.logAudit("backup.failed", map[string]string{"error": resultErr.Error()}, false)
		}
	}()
	if password == "" {
		password = m.config.EncryptionPassword
	}
	if m.complianceEnabled.Load() && password == "" {
		return "", fmt.Errorf("compliance mode requires encrypted backups - password required")
	}
	if m.config.Encryption.Enabled && password == "" {
		return "", fmt.Errorf("backup encryption is enabled but backup.encryption.password is empty")
	}
	if err := m.EnsureBackupDir(); err != nil {
		return "", fmt.Errorf("creating backup directory: %w", err)
	}
	backups, err := m.ListBackups()
	if err != nil {
		return "", err
	}
	var base BackupInfo
	for _, item := range backups {
		if !isIncrementalName(item.Name) {
			base = item
			break
		}
	}
	if base.Name == "" {
		return "", nil
	}
	path, err := m.createRollingIncremental(ctx, password, createdBy, time.Now().UTC(), base, "hourly")
	if err != nil || path == "" {
		return path, err
	}
	if err := m.ApplyRetention(); err != nil {
		log.Printf("Backup: retention cleanup failed after successful backup: %v", err)
	}
	return path, nil
}

func (m *Manager) createRollingIncremental(ctx context.Context, password, createdBy string, snapshotAt time.Time, base BackupInfo, slot string) (string, error) {
	passwordMatches := base.Encrypted == (password != "")
	if base.Encrypted {
		matches, err := m.archivePasswordMatches(base.Path, password)
		if err != nil {
			return "", fmt.Errorf("%s incremental base is corrupt: %w", slot, err)
		}
		passwordMatches = passwordMatches && matches
	}
	if !passwordMatches {
		log.Printf("INFO: %s incremental skipped because backup password changed", slot)
		return "", nil
	}
	baseManifest, baseErr := m.readArchiveManifest(base.Path, password)
	if baseErr == nil {
		baseErr = m.verifyBackup(base.Path, password)
	}
	if baseErr != nil || baseManifest.Type != "full" {
		if baseErr == nil {
			baseErr = fmt.Errorf("base archive is not a full backup")
		}
		return "", fmt.Errorf("%s incremental base is corrupt: %w", slot, baseErr)
	}
	files, err := m.collectBackupFiles()
	if err != nil {
		return "", fmt.Errorf("collecting files: %w", err)
	}
	archiveFiles, cleanup, err := m.snapshotFiles(ctx, files)
	if err != nil {
		return "", fmt.Errorf("snapshotting SQLite databases: %w", err)
	}
	defer cleanup()
	archiveFiles, cleanupSecrets, err := m.appendAppSecretsSnapshot(ctx, archiveFiles)
	if err != nil {
		return "", fmt.Errorf("snapshotting application secrets: %w", err)
	}
	defer cleanupSecrets()
	currentFiles, err := manifestFiles(archiveFiles)
	if err != nil {
		return "", fmt.Errorf("building incremental manifest: %w", err)
	}
	baseByPath := make(map[string]ManifestFile, len(baseManifest.Files))
	for _, item := range baseManifest.Files {
		baseByPath[item.Path] = item
	}
	currentByPath := make(map[string]ManifestFile, len(currentFiles))
	selected := make([]archiveFile, 0)
	deleted := make([]string, 0)
	for _, item := range currentFiles {
		currentByPath[item.Path] = item
		previous, exists := baseByPath[item.Path]
		if !exists || previous.Size != item.Size || previous.MTime != item.MTime || previous.SHA256 != item.SHA256 {
			for _, file := range archiveFiles {
				if file.archiveName == item.Path {
					selected = append(selected, file)
					break
				}
			}
		}
	}
	for path := range baseByPath {
		if _, exists := currentByPath[path]; !exists {
			deleted = append(deleted, path)
		}
	}
	sort.Strings(deleted)
	snapshotAt = snapshotAt.UTC()
	filename := config.ProjectName + "-" + slot + ".tar.gz"
	if password != "" {
		filename += ".enc"
	}
	manifest := Manifest{Version: "1.0.0", CreatedAt: snapshotAt, CreatedBy: createdBy, AppVersion: m.appVersion,
		SourceDriver: m.backupSourceDriver(), Contents: archiveFileNames(selected), Encrypted: password != "", Type: "incremental", SnapshotAt: snapshotAt,
		Files: incrementalFileRecords(currentFiles, selected), BaseBackup: base.Name, BaseSHA256: baseManifest.SHA256, Deleted: deleted}
	manifest.SHA256 = manifestFilesDigest(manifest.Files)
	if password != "" {
		manifest.EncryptionMethod = "AES-256-GCM"
	}
	path := filepath.Join(m.backupDir, filename)
	if err := m.writeAndVerifyArchive(path, selected, manifest, password); err != nil {
		m.logAudit("backup.verification_failed", map[string]string{"filename": filename, "check": err.Error()}, false)
		return "", fmt.Errorf("%s incremental verification failed: %w", slot, err)
	}
	removeAlternateIncremental(m.backupDir, config.ProjectName+"-"+slot, filename)
	if slot == "daily" {
		m.logAudit("backup.daily_updated", map[string]string{"filename": filename, "changes_since_last": fmt.Sprint(len(selected) + len(deleted))}, true)
	} else {
		if info, statErr := os.Stat(path); statErr == nil {
			m.logAudit("backup.created", map[string]string{"filename": filename, "size": fmt.Sprint(info.Size()), "encrypted": fmt.Sprint(password != ""), "verification_status": "passed", "type": "incremental"}, true)
		}
	}
	return path, nil
}

func removeAlternateIncremental(directory, stem, currentName string) {
	for _, suffix := range []string{".tar.gz", ".tar.gz.enc"} {
		name := stem + suffix
		if name != currentName {
			_ = os.Remove(filepath.Join(directory, name))
		}
	}
}

func (m *Manager) backupDailyAt(ctx context.Context, password, createdBy string, snapshotAt time.Time) (result string, resultErr error) {
	defer func() {
		if resultErr != nil {
			m.logAudit("backup.failed", map[string]string{"error": resultErr.Error()}, false)
		}
	}()
	if password == "" {
		password = m.config.EncryptionPassword
	}
	if m.complianceEnabled.Load() && password == "" {
		err := fmt.Errorf("compliance mode requires encrypted backups - set backup.encryption.password")
		return "", err
	}
	if m.config.Encryption.Enabled && password == "" {
		err := fmt.Errorf("backup encryption is enabled but backup.encryption.password is empty")
		return "", err
	}
	if err := m.EnsureBackupDir(); err != nil {
		return "", fmt.Errorf("creating backup directory: %w", err)
	}
	snapshotAt = snapshotAt.UTC()
	files, err := m.collectBackupFiles()
	if err != nil {
		return "", fmt.Errorf("collecting files: %w", err)
	}
	if len(files) == 0 {
		return "", fmt.Errorf("no files to backup")
	}
	archiveFiles, cleanupSnapshots, err := m.snapshotFiles(ctx, files)
	if err != nil {
		return "", fmt.Errorf("snapshotting SQLite databases: %w", err)
	}
	defer cleanupSnapshots()
	archiveFiles, cleanupSecrets, err := m.appendAppSecretsSnapshot(ctx, archiveFiles)
	if err != nil {
		return "", fmt.Errorf("snapshotting application secrets: %w", err)
	}
	defer cleanupSecrets()
	currentFiles, err := manifestFiles(archiveFiles)
	if err != nil {
		return "", fmt.Errorf("building backup manifest: %w", err)
	}
	backups, err := m.ListBackups()
	if err != nil {
		return "", err
	}
	datePrefix := fmt.Sprintf("%s_backup_%s", config.ProjectName, snapshotAt.Format("2006-01-02"))
	dateAlreadyExists := false
	for _, item := range backups {
		if !isIncrementalName(item.Name) && strings.HasPrefix(item.Name, datePrefix) {
			dateAlreadyExists = true
			break
		}
	}
	fullName := fmt.Sprintf("%s_backup_%s.tar.gz", config.ProjectName, snapshotAt.Format("2006-01-02"))
	if password != "" {
		fullName += ".enc"
	}
	if dateAlreadyExists {
		fullName = fmt.Sprintf("%s_backup_%s.tar.gz", config.ProjectName, snapshotAt.Format("2006-01-02_150405"))
		if password != "" {
			fullName += ".enc"
		}
	}
	fullPath := filepath.Join(m.backupDir, fullName)
	if _, err := os.Stat(fullPath); err == nil {
		return "", fmt.Errorf("backup file already exists: %s", fullName)
	} else if !os.IsNotExist(err) {
		return "", err
	}
	var base BackupInfo
	for _, item := range backups {
		if strings.Contains(item.Name, "-daily") || strings.Contains(item.Name, "-hourly") {
			continue
		}
		base = item
		break
	}
	if base.Name != "" {
		var baseManifest Manifest
		var baseErr error
		passwordMatches := base.Encrypted == (password != "")
		if base.Encrypted {
			matches, passwordErr := m.archivePasswordMatches(base.Path, password)
			passwordMatches = passwordMatches && matches
			baseErr = passwordErr
		}
		if baseErr == nil && passwordMatches {
			baseManifest, baseErr = m.readArchiveManifest(base.Path, password)
		}
		if baseErr == nil && passwordMatches {
			baseErr = m.verifyBackup(base.Path, password)
		}
		if baseErr != nil || !passwordMatches || baseManifest.Type != "full" || baseManifest.SHA256 == "" {
			if baseErr != nil {
				log.Printf("WARN: daily incremental skipped because base backup is corrupt: %v", baseErr)
			} else if !passwordMatches {
				log.Printf("INFO: daily incremental skipped because backup password changed")
			}
		} else {
			baseByPath := make(map[string]ManifestFile, len(baseManifest.Files))
			for _, item := range baseManifest.Files {
				baseByPath[item.Path] = item
			}
			currentByPath := make(map[string]ManifestFile, len(currentFiles))
			incrementalFiles := make([]archiveFile, 0)
			deleted := make([]string, 0)
			for _, item := range currentFiles {
				currentByPath[item.Path] = item
				previous, exists := baseByPath[item.Path]
				if !exists || previous.Size != item.Size || previous.MTime != item.MTime || previous.SHA256 != item.SHA256 {
					for _, archiveFile := range archiveFiles {
						if archiveFile.archiveName == item.Path {
							incrementalFiles = append(incrementalFiles, archiveFile)
							break
						}
					}
				}
			}
			for path := range baseByPath {
				if _, exists := currentByPath[path]; !exists {
					deleted = append(deleted, path)
				}
			}
			sort.Strings(deleted)
			incrementalName := config.ProjectName + "-daily.tar.gz"
			if password != "" {
				incrementalName += ".enc"
			}
			incrementalPath := filepath.Join(m.backupDir, incrementalName)
			manifest := Manifest{Version: "1.0.0", CreatedAt: snapshotAt, CreatedBy: createdBy, AppVersion: m.appVersion,
				SourceDriver: m.backupSourceDriver(), Contents: archiveFileNames(incrementalFiles), Encrypted: password != "", Type: "incremental", SnapshotAt: snapshotAt,
				Files: incrementalFileRecords(currentFiles, incrementalFiles), BaseBackup: base.Name, BaseSHA256: baseManifest.SHA256, Deleted: deleted}
			manifest.SHA256 = manifestFilesDigest(manifest.Files)
			if password != "" {
				manifest.EncryptionMethod = "AES-256-GCM"
			}
			if err := m.writeAndVerifyArchive(incrementalPath, incrementalFiles, manifest, password); err != nil {
				m.logAudit("backup.verification_failed", map[string]string{"filename": incrementalName, "check": err.Error()}, false)
				return "", fmt.Errorf("daily incremental verification failed: %w", err)
			}
			removeAlternateIncremental(m.backupDir, config.ProjectName+"-daily", incrementalName)
			m.logAudit("backup.daily_updated", map[string]string{"filename": incrementalName, "changes_since_last": fmt.Sprint(len(incrementalFiles) + len(deleted))}, true)
		}
	}
	fullManifest := Manifest{Version: "1.0.0", CreatedAt: snapshotAt, CreatedBy: createdBy, AppVersion: m.appVersion,
		SourceDriver: m.backupSourceDriver(), Contents: archiveFileNames(archiveFiles), Encrypted: password != "", Type: "full", SnapshotAt: snapshotAt, Files: currentFiles}
	fullManifest.SHA256 = manifestFilesDigest(currentFiles)
	if password != "" {
		fullManifest.EncryptionMethod = "AES-256-GCM"
	}
	if err := m.writeAndVerifyArchive(fullPath, archiveFiles, fullManifest, password); err != nil {
		m.logAudit("backup.verification_failed", map[string]string{"filename": fullName, "check": err.Error()}, false)
		return "", fmt.Errorf("full backup verification failed: %w", err)
	}
	info, err := os.Stat(fullPath)
	if err != nil {
		return "", err
	}
	m.logAudit("backup.created", map[string]string{"filename": fullName, "size": fmt.Sprint(info.Size()), "encrypted": fmt.Sprint(password != ""), "verification_status": "passed"}, true)
	if err := m.ApplyRetention(); err != nil {
		log.Printf("Backup: retention cleanup failed after successful backup: %v", err)
	}
	return fullPath, nil
}

func incrementalFileRecords(all []ManifestFile, selected []archiveFile) []ManifestFile {
	selectedPaths := make(map[string]bool, len(selected))
	for _, file := range selected {
		selectedPaths[file.archiveName] = true
	}
	result := make([]ManifestFile, 0, len(selected))
	for _, item := range all {
		if selectedPaths[item.Path] {
			result = append(result, item)
		}
	}
	return result
}

func (m *Manager) writeArchive(path string, files []archiveFile, manifest Manifest, password string) error {
	if password == "" {
		return m.createArchiveToFile(path, files, manifest)
	}
	data, err := m.createArchiveInMemory(files, manifest)
	if err != nil {
		return err
	}
	data, err = m.encryptWithBase(data, password, manifest.BaseBackup)
	if err != nil {
		return err
	}
	return writeBackupFile(path, data)
}

func (m *Manager) writeAndVerifyArchive(path string, files []archiveFile, manifest Manifest, password string) error {
	cacheTmp, err := m.cacheTempDir()
	if err != nil {
		return err
	}
	pattern := "backup-archive-*.partial"
	if password != "" {
		pattern = "backup-archive-*.partial.enc"
	}
	stagedFile, err := os.CreateTemp(cacheTmp, pattern)
	if err != nil {
		return fmt.Errorf("stage backup archive under %s: %w", cacheTmp, err)
	}
	stagedPath := stagedFile.Name()
	if err := stagedFile.Close(); err != nil {
		_ = os.Remove(stagedPath)
		return fmt.Errorf("close staged backup archive %s: %w", stagedPath, err)
	}
	defer func() { _ = os.Remove(stagedPath) }()
	if err := m.writeArchive(stagedPath, files, manifest, password); err != nil {
		return err
	}
	if err := m.verifyArchive(stagedPath, password); err != nil {
		return err
	}
	temporary := path + ".partial"
	if strings.HasSuffix(path, ".enc") {
		temporary = strings.TrimSuffix(path, ".enc") + ".partial.enc"
	}
	_ = os.Remove(temporary)
	defer func() { _ = os.Remove(temporary) }()
	if err := copyBackupArchive(stagedPath, temporary); err != nil {
		return err
	}
	if err := m.verifyArchive(temporary, password); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

func copyBackupArchive(source, destination string) error {
	input, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("open staged backup archive %s: %w", source, err)
	}
	defer func() { _ = input.Close() }()
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create backup archive beside final path %s: %w", destination, err)
	}
	_, copyErr := io.Copy(output, input)
	if copyErr == nil {
		copyErr = output.Sync()
	}
	if chmodErr := output.Chmod(0o600); copyErr == nil {
		copyErr = chmodErr
	}
	if closeErr := output.Close(); copyErr == nil {
		copyErr = closeErr
	}
	if copyErr != nil {
		return fmt.Errorf("finish backup archive %s: %w", destination, copyErr)
	}
	return nil
}

func (m *Manager) verifyArchive(path, password string) error {
	if m.verifyArchiveFn != nil {
		return m.verifyArchiveFn(path, password)
	}
	return m.verifyBackup(path, password)
}

func (m *Manager) volumeUsage(path string) (*disk.UsageStat, error) {
	if m.diskUsage != nil {
		return m.diskUsage(path)
	}
	return disk.Usage(path)
}

func writeBackupFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func archiveFileNames(files []archiveFile) []string {
	names := make([]string, 0, len(files))
	for _, file := range files {
		names = append(names, file.archiveName)
	}
	sort.Strings(names)
	return names
}

func manifestFiles(files []archiveFile) ([]ManifestFile, error) {
	result := make([]ManifestFile, 0, len(files))
	for _, file := range files {
		opened, err := os.Open(file.sourcePath)
		if err != nil {
			return nil, err
		}
		info, err := opened.Stat()
		if err != nil {
			_ = opened.Close()
			return nil, err
		}
		hash := sha256.New()
		if _, err := io.Copy(hash, opened); err != nil {
			_ = opened.Close()
			return nil, err
		}
		if err := opened.Close(); err != nil {
			return nil, err
		}
		mtime := file.sourceMTime
		if mtime == 0 {
			mtime = info.ModTime().Unix()
		}
		result = append(result, ManifestFile{Path: file.archiveName, Size: info.Size(), MTime: mtime, SHA256: hex.EncodeToString(hash.Sum(nil))})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Path < result[j].Path })
	return result, nil
}

func manifestFilesDigest(files []ManifestFile) string {
	ordered := append([]ManifestFile(nil), files...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Path < ordered[j].Path })
	hash := sha256.New()
	for _, file := range ordered {
		_, _ = fmt.Fprintf(hash, "%s  %s\n", file.SHA256, file.Path)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func manifestSourceDriver(manifest Manifest) string {
	if strings.TrimSpace(manifest.SourceDriver) != "" {
		return normalizedBackupDriver(manifest.SourceDriver)
	}
	for _, name := range manifest.Contents {
		if name == "server.db" || name == "data/db/server.db" {
			return "sqlite"
		}
	}
	return "unknown"
}

// collectBackupFiles returns list of files to backup.
func (m *Manager) collectBackupFiles() ([]string, error) {
	var files []string
	seen := make(map[string]bool)
	add := func(path string) {
		if m.remoteDatabase && m.isRemoteDatabaseArtifact(path) {
			return
		}
		clean, err := filepath.Abs(path)
		if err == nil && !seen[clean] {
			seen[clean] = true
			files = append(files, path)
		}
	}

	// server.yml
	serverYml := filepath.Join(m.configDir, "server.yml")
	if err := addRequiredListedFile(serverYml, add); err != nil {
		return nil, err
	}
	for _, root := range []string{
		filepath.Join(m.configDir, "server.d"),
		filepath.Join(m.dataDir, "assets"),
	} {
		if err := m.addListedDirectory(root, add); err != nil {
			return nil, err
		}
	}
	secretsYml := filepath.Join(m.configDir, "secrets.yml")
	if err := addListedFile(secretsYml, add); err != nil {
		return nil, err
	}
	for path := range m.requiredFiles {
		info, err := os.Stat(path)
		if err != nil {
			return nil, backupPathError(path, nil, err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("required TLS file %s is not a regular file", path)
		}
		add(path)
	}
	if m.includeSSL {
		if err := m.addListedDirectory(filepath.Join(m.configDir, "ssl"), add); err != nil {
			return nil, fmt.Errorf("scanning SSL files: %w", err)
		}
	}
	if m.includeData {
		if err := m.addListedDirectory(m.dataDir, func(path string) {
			if !isBackupDatabaseFile(path) {
				add(path)
			}
		}); err != nil {
			return nil, fmt.Errorf("scanning selected data files: %w", err)
		}
	}

	registeredNames := make(map[string]bool, len(m.snapshotters))
	for _, snapshotter := range m.snapshotters {
		registeredNames[snapshotter.archiveName] = true
	}
	serverDB := filepath.Join(m.dataDir, "db", "server.db")
	if !registeredNames["data/db/server.db"] {
		if err := addListedFile(serverDB, add); err != nil {
			return nil, err
		}
	}
	usersDB := filepath.Join(m.dataDir, "db", "users.db")
	if !registeredNames["data/db/users.db"] {
		if err := addListedFile(usersDB, add); err != nil {
			return nil, err
		}
	}
	registeredPaths := make([]string, 0, len(m.snapshotters))
	for path := range m.snapshotters {
		registeredPaths = append(registeredPaths, path)
	}
	sort.Strings(registeredPaths)
	for _, path := range registeredPaths {
		if !m.remoteDatabase || m.snapshotters[path].archiveName != "data/db/server.db" {
			if err := addListedFile(path, add); err != nil {
				return nil, err
			}
		}
	}

	// Custom templates
	templatesDir := filepath.Join(m.configDir, "template")
	if err := m.addListedDirectory(templatesDir, add); err != nil {
		return nil, err
	}

	return files, nil
}

func isBackupDatabaseFile(path string) bool {
	name := strings.ToLower(filepath.Base(path))
	for _, suffix := range []string{".db", ".db-wal", ".db-shm", ".db-journal", ".sqlite", ".sqlite3"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

func (m *Manager) addListedDirectory(root string, add func(string)) error {
	info, err := os.Lstat(root)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return backupPathError(root, nil, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return backupPathError(root, info, fmt.Errorf("symbolic link is not a listed directory"))
	}
	if !info.IsDir() {
		return nil
	}
	if err := filepath.Walk(root, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return backupPathError(path, info, walkErr)
		}
		if info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() {
			add(path)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("scan listed backup directory %s: %w", root, err)
	}
	return nil
}

func addListedFile(path string, add func(string)) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return backupPathError(path, nil, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return backupPathError(path, info, fmt.Errorf("symbolic link is not a listed file"))
	}
	if info.Mode().IsRegular() {
		add(path)
		return nil
	}
	return fmt.Errorf("listed backup file %s is not a regular file", path)
}

func addRequiredListedFile(path string, add func(string)) error {
	info, err := os.Lstat(path)
	if err != nil {
		return backupPathError(path, nil, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return backupPathError(path, info, fmt.Errorf("symbolic link is not a listed file"))
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("listed backup file %s is not a regular file", path)
	}
	add(path)
	return nil
}

func backupPathError(path string, info os.FileInfo, err error) error {
	owner := "unknown"
	mode := "unknown"
	if info != nil {
		mode = fmt.Sprintf("%04o", info.Mode().Perm())
		stat := reflect.ValueOf(info.Sys())
		if stat.IsValid() {
			if stat.Kind() == reflect.Pointer && !stat.IsNil() {
				stat = stat.Elem()
			}
			if stat.Kind() == reflect.Struct {
				uid := stat.FieldByName("Uid")
				if uid.IsValid() && uid.CanUint() {
					owner = strconv.FormatUint(uid.Uint(), 10)
				}
			}
		}
	}
	running := "unknown"
	if current, currentErr := user.Current(); currentErr == nil {
		running = current.Uid
	}
	return fmt.Errorf("open %s: %w (owner %s, mode %s, running as %s)", path, err, owner, mode, running)
}

func (m *Manager) isRemoteDatabaseArtifact(path string) bool {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	absolute = filepath.Clean(absolute)
	paths := []string{filepath.Join(m.dataDir, "db", "server.db"), m.remoteCachePath}
	for _, base := range paths {
		if base == "" {
			continue
		}
		if resolved, resolveErr := filepath.Abs(base); resolveErr == nil {
			base = filepath.Clean(resolved)
		}
		for _, candidate := range []string{base, base + "-wal", base + "-shm", base + "-journal"} {
			if absolute == candidate {
				return true
			}
		}
	}
	return false
}

func (m *Manager) snapshotFiles(ctx context.Context, files []string) ([]archiveFile, func(), error) {
	archiveFiles := make([]archiveFile, 0, len(files))
	var snapshotDir string
	cleanup := func() {
		if snapshotDir != "" {
			if err := os.RemoveAll(snapshotDir); err != nil {
				log.Printf("Backup: could not remove snapshot directory %q: %v", snapshotDir, err)
			}
		}
	}
	ensureSnapshotDir := func() error {
		if snapshotDir != "" {
			return nil
		}
		var err error
		cacheTmp, cacheErr := m.cacheTempDir()
		if cacheErr != nil {
			return cacheErr
		}
		snapshotDir, err = os.MkdirTemp(cacheTmp, "backup-snapshot-")
		if err != nil {
			return fmt.Errorf("create backup snapshot directory under %s: %w", cacheTmp, err)
		}
		if err := os.Chmod(snapshotDir, 0o700); err != nil {
			return fmt.Errorf("secure backup snapshot directory %s: %w", snapshotDir, err)
		}
		return nil
	}
	for index, file := range files {
		originalPath, err := filepath.Abs(file)
		if err != nil {
			cleanup()
			return nil, func() {}, err
		}
		originalInfo, err := os.Stat(originalPath)
		if err != nil {
			cleanup()
			return nil, func() {}, backupPathError(originalPath, nil, err)
		}
		archiveName := m.archiveName(file)
		if err := ensureSnapshotDir(); err != nil {
			cleanup()
			return nil, func() {}, err
		}
		destination := filepath.Join(snapshotDir, fmt.Sprintf("%06d.snapshot", index))
		source := destination
		if snapshotter, ok := m.snapshotters[filepath.Clean(originalPath)]; ok {
			if err := snapshotter.snapshot(ctx, destination); err != nil {
				cleanup()
				return nil, func() {}, fmt.Errorf("snapshot %s: %w", snapshotter.archiveName, err)
			}
			archiveName = snapshotter.archiveName
		} else if strings.EqualFold(filepath.Ext(originalPath), ".db") {
			if err := snapshotSQLiteFile(ctx, originalPath, destination); err != nil {
				cleanup()
				return nil, func() {}, fmt.Errorf("snapshot SQLite database %s: %w", originalPath, err)
			}
		} else {
			var copyErr error
			if filepath.Clean(originalPath) == filepath.Join(filepath.Clean(m.configDir), "secrets.yml") {
				var content []byte
				content, copyErr = os.ReadFile(originalPath)
				if copyErr == nil {
					content, copyErr = redactBackupSecrets(content)
				}
				if copyErr == nil {
					copyErr = os.WriteFile(destination, content, 0o600)
				}
			} else {
				var input *os.File
				input, copyErr = os.Open(originalPath)
				if copyErr == nil {
					var output *os.File
					output, copyErr = os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
					if copyErr == nil {
						_, copyErr = io.Copy(output, input)
						if closeErr := output.Close(); copyErr == nil {
							copyErr = closeErr
						}
					}
					if closeErr := input.Close(); copyErr == nil {
						copyErr = closeErr
					}
				}
			}
			if copyErr != nil {
				cleanup()
				info, _ := os.Stat(originalPath)
				return nil, func() {}, backupPathError(originalPath, info, copyErr)
			}
		}
		archiveFiles = append(archiveFiles, archiveFile{sourcePath: source, archiveName: archiveName, sourceMTime: originalInfo.ModTime().Unix(), sourceMode: int64(originalInfo.Mode())})
	}
	return archiveFiles, cleanup, nil
}

func (m *Manager) appendAppSecretsSnapshot(ctx context.Context, files []archiveFile) ([]archiveFile, func(), error) {
	if m.remoteDatabase {
		log.Printf("INFO: remote database driver %s is provider-managed; database contents are not included in this backup", m.backupSourceDriver())
	}
	if m.exportAppSecrets != nil {
		contents, err := m.exportAppSecrets(ctx)
		if err != nil {
			return nil, func() {}, err
		}
		cacheTmp, err := m.cacheTempDir()
		if err != nil {
			return nil, func() {}, err
		}
		return appendAppSecretsFile(files, contents, cacheTmp)
	}
	if m.remoteDatabase {
		return nil, func() {}, fmt.Errorf("remote app_secrets backup requires a configured export handler")
	}
	var databasePath string
	for _, file := range files {
		if file.archiveName == "data/db/server.db" {
			databasePath = file.sourcePath
			break
		}
	}
	if databasePath == "" {
		return files, func() {}, nil
	}
	database, err := sql.Open("sqlite", databasePath+"?mode=ro")
	if err != nil {
		return nil, func() {}, err
	}
	rows, err := database.Query(`SELECT name,value,updated_at FROM app_secrets ORDER BY name`)
	if err != nil {
		_ = database.Close()
		if strings.Contains(strings.ToLower(err.Error()), "no such table") {
			return files, func() {}, nil
		}
		return nil, func() {}, err
	}
	secrets := make([]appSecretRecord, 0)
	for rows.Next() {
		var secret appSecretRecord
		if err := rows.Scan(&secret.Name, &secret.Value, &secret.UpdatedAt); err != nil {
			_ = rows.Close()
			_ = database.Close()
			return nil, func() {}, err
		}
		secrets = append(secrets, secret)
	}
	rowsErr := rows.Err()
	closeErr := rows.Close()
	if rowsErr == nil && closeErr == nil {
		secrets, err = appendLocalPGPMetadataSnapshot(database, secrets)
	}
	databaseErr := database.Close()
	if rowsErr != nil {
		return nil, func() {}, rowsErr
	}
	if closeErr != nil {
		return nil, func() {}, closeErr
	}
	if databaseErr != nil {
		return nil, func() {}, databaseErr
	}
	if err != nil {
		return nil, func() {}, err
	}
	if len(secrets) == 0 {
		return nil, func() {}, fmt.Errorf("application secrets table is empty")
	}
	contents, err := json.Marshal(secrets)
	if err != nil {
		return nil, func() {}, err
	}
	cacheTmp, err := m.cacheTempDir()
	if err != nil {
		return nil, func() {}, err
	}
	return appendAppSecretsFile(files, contents, cacheTmp)
}

func appendLocalPGPMetadataSnapshot(database *sql.DB, secrets []appSecretRecord) ([]appSecretRecord, error) {
	var fingerprint, createdAt, published string
	var expiresAt, lastRotatedAt sql.NullString
	var revoked bool
	err := database.QueryRow(`SELECT fingerprint,created_at,expires_at,last_rotated_at,keyservers_published,revoked FROM security_pgp_key_metadata WHERE id=1`).Scan(&fingerprint, &createdAt, &expiresAt, &lastRotatedAt, &published, &revoked)
	if errors.Is(err, sql.ErrNoRows) || (err != nil && strings.Contains(strings.ToLower(err.Error()), "no such table")) {
		return secrets, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read local PGP key metadata for backup: %w", err)
	}
	values := map[string]string{
		"pgp_fingerprint":          fingerprint,
		"pgp_created_at":           createdAt,
		"pgp_expires_at":           expiresAt.String,
		"pgp_last_rotated_at":      lastRotatedAt.String,
		"pgp_keyservers_published": published,
		"pgp_revoked":              strconv.FormatBool(revoked),
	}
	return mergePGPMetadataSnapshot(secrets, values, createdAt), nil
}

func mergePGPMetadataSnapshot(secrets []appSecretRecord, values map[string]string, updatedAt string) []appSecretRecord {
	for name, value := range values {
		found := false
		for index := range secrets {
			if secrets[index].Name == name {
				secrets[index].Value = value
				found = true
				break
			}
		}
		if !found {
			secrets = append(secrets, appSecretRecord{Name: name, Value: value, UpdatedAt: updatedAt})
		}
	}
	return secrets
}

func appendAppSecretsFile(files []archiveFile, contents []byte, stagingDir string) ([]archiveFile, func(), error) {
	secrets := []appSecretRecord{}
	if err := json.Unmarshal(contents, &secrets); err != nil || len(secrets) == 0 {
		return nil, func() {}, fmt.Errorf("application secret export is invalid")
	}
	dir, err := os.MkdirTemp(stagingDir, "backup-app-secrets-")
	if err != nil {
		return nil, func() {}, fmt.Errorf("stage application secrets under %s: %w", stagingDir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, func() {}, fmt.Errorf("secure application-secret snapshot directory %s: %w", dir, err)
	}
	cleanup := func() {
		if err := os.RemoveAll(dir); err != nil {
			log.Printf("Backup: could not remove application-secret snapshot directory %q: %v", dir, err)
		}
	}
	path := filepath.Join(dir, "app_secrets.json")
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		cleanup()
		return nil, func() {}, err
	}
	latestUpdate := time.Time{}
	for _, secret := range secrets {
		updatedAt, err := time.Parse(time.RFC3339Nano, secret.UpdatedAt)
		if err != nil {
			updatedAt, err = time.Parse(time.RFC3339, secret.UpdatedAt)
		}
		if err != nil || strings.TrimSpace(secret.Name) == "" {
			cleanup()
			return nil, func() {}, fmt.Errorf("application secret export contains an invalid row")
		}
		if updatedAt.After(latestUpdate) {
			latestUpdate = updatedAt
		}
	}
	return append(files, archiveFile{sourcePath: path, archiveName: "app_secrets.json", sourceMTime: latestUpdate.Unix(), sourceMode: 0o600}), cleanup, nil
}

func redactBackupSecrets(data []byte) ([]byte, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("parse secrets.yml for backup: %w", err)
	}
	root := mappingValue(&document, "server")
	if root == nil {
		return data, nil
	}
	for _, key := range []string{"token"} {
		if node := mappingValue(root, key); node != nil {
			node.Tag, node.Value = "!!str", ""
		}
	}
	if backup := mappingValue(root, "backup"); backup != nil {
		if node := mappingValue(backup, "encryption_password"); node != nil {
			node.Tag, node.Value = "!!str", ""
		}
		if encryption := mappingValue(backup, "encryption"); encryption != nil {
			if node := mappingValue(encryption, "password"); node != nil {
				node.Tag, node.Value = "!!str", ""
			}
		}
	}
	redacted, err := yaml.Marshal(&document)
	if err != nil {
		return nil, fmt.Errorf("encode redacted secrets.yml: %w", err)
	}
	return redacted, nil
}

func mappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil {
		return nil
	}
	if node.Kind == yaml.DocumentNode && len(node.Content) == 1 {
		node = node.Content[0]
	}
	if node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			return node.Content[index+1]
		}
	}
	return nil
}

func snapshotSQLiteFile(ctx context.Context, source, destination string) error {
	database, err := sql.Open("sqlite", source)
	if err != nil {
		return err
	}
	database.SetMaxOpenConns(1)
	quotedDestination := strings.ReplaceAll(destination, "'", "''")
	_, err = database.ExecContext(ctx, "VACUUM INTO '"+quotedDestination+"'")
	if closeErr := database.Close(); err == nil {
		err = closeErr
	}
	return err
}

func (m *Manager) archiveName(filePath string) string {
	absolute, err := filepath.Abs(filePath)
	if err == nil {
		if name := m.requiredFiles[filepath.Clean(absolute)]; name != "" {
			return name
		}
	}
	if relPath, err := filepath.Rel(m.configDir, filePath); err == nil {
		return filepath.ToSlash(filepath.Join("config", relPath))
	}
	if relPath, err := filepath.Rel(m.dataDir, filePath); err == nil {
		return filepath.ToSlash(filepath.Join("data", relPath))
	}
	return filepath.ToSlash(filepath.Base(filePath))
}

// createArchiveInMemory creates a tar.gz archive in memory.
func (m *Manager) createArchiveInMemory(files []archiveFile, manifest Manifest) ([]byte, error) {
	var buf strings.Builder
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)

	// Add manifest
	manifestData, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}

	if err := tw.WriteHeader(&tar.Header{
		Name:    "manifest.json",
		Mode:    0o644,
		Size:    int64(len(manifestData)),
		ModTime: time.Now(),
	}); err != nil {
		return nil, err
	}
	if _, err := tw.Write(manifestData); err != nil {
		return nil, err
	}

	// Add files
	for _, file := range files {
		if err := m.addFileToTar(tw, file); err != nil {
			return nil, fmt.Errorf("adding %s: %w", file.archiveName, err)
		}
	}

	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gzw.Close(); err != nil {
		return nil, err
	}

	return []byte(buf.String()), nil
}

// createArchiveToFile creates a tar.gz archive to a file.
func (m *Manager) createArchiveToFile(path string, files []archiveFile, manifest Manifest) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	defer func() { _ = f.Close() }()

	gzw := gzip.NewWriter(f)
	defer func() { _ = gzw.Close() }()

	tw := tar.NewWriter(gzw)
	defer func() { _ = tw.Close() }()

	// Add manifest
	manifestData, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}

	if err := tw.WriteHeader(&tar.Header{
		Name:    "manifest.json",
		Mode:    0o644,
		Size:    int64(len(manifestData)),
		ModTime: time.Now(),
	}); err != nil {
		return err
	}
	if _, err := tw.Write(manifestData); err != nil {
		return err
	}

	// Add files
	for _, file := range files {
		if err := m.addFileToTar(tw, file); err != nil {
			return fmt.Errorf("adding %s: %w", file.archiveName, err)
		}
	}

	return nil
}

// addFileToTar adds a file to the tar archive.
func (m *Manager) addFileToTar(tw *tar.Writer, archiveFile archiveFile) error {
	file, err := os.Open(archiveFile.sourcePath)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()

	stat, err := file.Stat()
	if err != nil {
		return err
	}

	header := &tar.Header{
		Name:    archiveFile.archiveName,
		Mode:    int64(stat.Mode()),
		Size:    stat.Size(),
		ModTime: stat.ModTime(),
	}
	if archiveFile.sourceMode != 0 {
		header.Mode = archiveFile.sourceMode
	}
	if archiveFile.sourceMTime != 0 {
		header.ModTime = time.Unix(archiveFile.sourceMTime, 0).UTC()
	}

	if err := tw.WriteHeader(header); err != nil {
		return err
	}

	_, err = io.Copy(tw, file)
	return err
}

// encrypt encrypts data using AES-256-GCM with Argon2id key derivation.
func (m *Manager) encrypt(data []byte, password string) ([]byte, error) {
	return m.encryptWithBase(data, password, "")
}

func (m *Manager) encryptWithBase(data []byte, password, baseBackup string) ([]byte, error) {
	if len(baseBackup) > 255 || strings.ContainsAny(baseBackup, "/\\") || !utf8.ValidString(baseBackup) {
		return nil, fmt.Errorf("invalid incremental base filename")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	const memory, iterations, parallelism = 64 * 1024, 3, 4
	key := argon2.IDKey([]byte(password), salt, iterations, memory, uint8(parallelism), 32)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	keyID := hex.EncodeToString(mac.Sum(nil)[:4])
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	header := make([]byte, 55+len(baseBackup))
	copy(header[:5], []byte("BKUP1"))
	copy(header[5:21], salt)
	binary.BigEndian.PutUint32(header[21:25], memory)
	binary.BigEndian.PutUint32(header[25:29], iterations)
	binary.BigEndian.PutUint32(header[29:33], parallelism)
	copy(header[33:45], nonce)
	copy(header[45:53], keyID)
	binary.BigEndian.PutUint16(header[53:55], uint16(len(baseBackup)))
	copy(header[55:], baseBackup)
	ciphertext := gcm.Seal(nil, nonce, data, header)
	return append(header, ciphertext...), nil
}

// decrypt decrypts data using AES-256-GCM with Argon2id key derivation.
func (m *Manager) decrypt(data []byte, password string) ([]byte, error) {
	header, headerLength, err := parseEncryptedHeader(data)
	if err != nil {
		return nil, err
	}
	salt := header[5:21]
	memory := binary.BigEndian.Uint32(header[21:25])
	iterations := binary.BigEndian.Uint32(header[25:29])
	parallelism := binary.BigEndian.Uint32(header[29:33])
	nonce := header[33:45]
	if memory < backupArgon2MinMemoryKiB || memory > backupArgon2MaxMemoryKiB ||
		iterations < backupArgon2MinIterations || iterations > backupArgon2MaxIterations ||
		parallelism < backupArgon2MinLanes || parallelism > backupArgon2MaxLanes || memory < 8*parallelism {
		return nil, fmt.Errorf("invalid encrypted backup parameters")
	}
	key := argon2.IDKey([]byte(password), salt, iterations, memory, uint8(parallelism), 32)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	if !hmac.Equal([]byte(hex.EncodeToString(mac.Sum(nil)[:4])), header[45:53]) {
		return nil, fmt.Errorf("encrypted backup key id mismatch")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	plaintext, err := gcm.Open(nil, nonce, data[headerLength:], header)
	if err != nil {
		return nil, fmt.Errorf("decryption failed (wrong password?)")
	}

	return plaintext, nil
}

func parseEncryptedHeader(data []byte) ([]byte, int, error) {
	if len(data) < 55 || string(data[:5]) != "BKUP1" {
		return nil, 0, fmt.Errorf("invalid encrypted backup header")
	}
	baseLength := int(binary.BigEndian.Uint16(data[53:55]))
	if baseLength > 255 || len(data) < 55+baseLength+16 {
		return nil, 0, fmt.Errorf("invalid encrypted backup header length")
	}
	baseName := data[55 : 55+baseLength]
	if !utf8.Valid(baseName) || strings.ContainsAny(string(baseName), "/\\") {
		return nil, 0, fmt.Errorf("invalid encrypted backup base name")
	}
	return data[:55+baseLength], 55 + baseLength, nil
}

// verifyBackup verifies a backup file.
func (m *Manager) verifyBackup(path, password string) error {
	stat, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("file not found: %w", err)
	}

	// Check file size
	if stat.Size() == 0 {
		return fmt.Errorf("file is empty")
	}

	manifest, data, err := m.readArchive(path, password)
	if err != nil {
		return err
	}
	if manifest.Type != "full" && manifest.Type != "incremental" {
		return fmt.Errorf("invalid backup type %q", manifest.Type)
	}
	for _, item := range manifest.Files {
		if item.Path == "app_secrets.json" {
			continue
		}
		if _, err := m.restoreTargetPath(item.Path); err != nil {
			return fmt.Errorf("invalid manifest path: %w", err)
		}
	}
	for _, name := range manifest.Deleted {
		if _, err := m.restoreTargetPath(name); err != nil {
			return fmt.Errorf("invalid deleted manifest path: %w", err)
		}
	}
	if manifest.SHA256 == "" || manifest.SHA256 != manifestFilesDigest(manifest.Files) {
		return fmt.Errorf("manifest checksum mismatch")
	}
	if err := verifyArchiveFiles(data, manifest); err != nil {
		return err
	}
	if err := verifySQLiteFiles(data); err != nil {
		return err
	}
	if manifest.Type == "incremental" {
		if manifest.BaseBackup == "" || filepath.Base(manifest.BaseBackup) != manifest.BaseBackup || strings.ContainsAny(manifest.BaseBackup, "/\\") {
			return fmt.Errorf("invalid incremental base name")
		}
		basePath := filepath.Join(filepath.Dir(path), manifest.BaseBackup)
		if _, statErr := os.Stat(basePath); os.IsNotExist(statErr) {
			basePath = filepath.Join(m.backupDir, manifest.BaseBackup)
		}
		baseManifest, _, err := m.readArchive(basePath, password)
		if err != nil {
			return fmt.Errorf("incremental base unavailable: %w", err)
		}
		if baseManifest.Type != "full" || baseManifest.SHA256 != manifest.BaseSHA256 {
			return fmt.Errorf("incremental base checksum mismatch")
		}
		if err := m.verifyBackup(basePath, password); err != nil {
			return fmt.Errorf("incremental base verification failed: %w", err)
		}
		if strings.HasSuffix(path, ".enc") {
			header, _, err := parseEncryptedHeaderFromFile(path)
			if err != nil || string(header[55:]) != manifest.BaseBackup {
				return fmt.Errorf("incremental encryption header base mismatch")
			}
		}
	} else if strings.HasSuffix(path, ".enc") {
		header, _, err := parseEncryptedHeaderFromFile(path)
		if err != nil || len(header) != 55 {
			return fmt.Errorf("full backup encryption header contains a base name")
		}
	}
	return nil
}

// BackupTestTargets returns the archives checked by the maintenance backup test.
// With an explicit path it returns only that archive; otherwise it returns the
// newest full backup and each existing rolling incremental.
func (m *Manager) BackupTestTargets(path string) ([]string, error) {
	if path != "" {
		if !filepath.IsAbs(path) {
			if _, err := os.Stat(path); os.IsNotExist(err) {
				path = filepath.Join(m.backupDir, path)
			}
		}
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("backup file is unavailable: %w", err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("backup path is not a regular file")
		}
		return []string{path}, nil
	}

	newest, err := m.NewestFullBackup()
	if err != nil {
		return nil, err
	}
	targets := []string{newest}
	for _, name := range []string{
		config.ProjectName + "-daily.tar.gz",
		config.ProjectName + "-daily.tar.gz.enc",
		config.ProjectName + "-hourly.tar.gz",
		config.ProjectName + "-hourly.tar.gz.enc",
	} {
		path := filepath.Join(m.backupDir, name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			targets = append(targets, path)
		} else if err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("checking rolling backup %s: %w", name, err)
		}
	}
	return targets, nil
}

// VerifyBackup validates one full or incremental archive without restoring it.
func (m *Manager) VerifyBackup(path, password string) error {
	if path == "" {
		return fmt.Errorf("backup path is required")
	}
	return m.verifyBackup(path, password)
}

func (m *Manager) readArchive(path, password string) (Manifest, []byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("reading backup: %w", err)
	}
	if strings.HasSuffix(path, ".enc") {
		data, err = m.decrypt(data, password)
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("decryption: %w", err)
		}
	}
	gzr, err := gzip.NewReader(strings.NewReader(string(data)))
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("invalid gzip: %w", err)
	}
	defer func() { _ = gzr.Close() }()
	tr := tar.NewReader(gzr)
	var manifest Manifest
	foundManifest := false

	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("reading tar: %w", err)
		}

		if header.Name == "manifest.json" {
			foundManifest = true
			if err := json.NewDecoder(tr).Decode(&manifest); err != nil {
				return Manifest{}, nil, fmt.Errorf("invalid manifest: %w", err)
			}
			break
		}
	}

	if !foundManifest {
		return Manifest{}, nil, fmt.Errorf("manifest not found")
	}
	return manifest, data, nil
}

func verifyArchiveFiles(data []byte, manifest Manifest) error {
	expected := make(map[string]ManifestFile, len(manifest.Files))
	for _, item := range manifest.Files {
		expected[item.Path] = item
	}
	gzr, err := gzip.NewReader(strings.NewReader(string(data)))
	if err != nil {
		return fmt.Errorf("invalid gzip: %w", err)
	}
	defer func() { _ = gzr.Close() }()
	tr := tar.NewReader(gzr)
	foundManifest := false
	foundFiles := make(map[string]bool, len(expected))
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("reading tar: %w", err)
		}
		if !regularTarEntry(header.Typeflag) {
			return fmt.Errorf("unsupported archive entry type for %q", header.Name)
		}
		if header.Name == "manifest.json" {
			if foundManifest {
				return fmt.Errorf("duplicate manifest.json in archive")
			}
			foundManifest = true
			continue
		}
		item, ok := expected[header.Name]
		if !ok || foundFiles[header.Name] {
			return fmt.Errorf("unexpected or duplicate archive file %q", header.Name)
		}
		hash := sha256.New()
		written, err := io.Copy(hash, tr)
		if err != nil {
			return fmt.Errorf("reading archive file %q: %w", header.Name, err)
		}
		if written != item.Size || header.Size != item.Size || hex.EncodeToString(hash.Sum(nil)) != item.SHA256 {
			return fmt.Errorf("archive file checksum mismatch for %q", header.Name)
		}
		foundFiles[header.Name] = true
	}
	if !foundManifest || len(foundFiles) != len(expected) {
		return fmt.Errorf("archive contents do not match the manifest")
	}
	return nil
}

func regularTarEntry(typeflag byte) bool {
	return typeflag == 0 || typeflag == tar.TypeReg
}

func verifySQLiteFiles(data []byte) (resultErr error) {
	gzr, err := gzip.NewReader(strings.NewReader(string(data)))
	if err != nil {
		return fmt.Errorf("invalid gzip: %w", err)
	}
	defer func() {
		if closeErr := gzr.Close(); resultErr == nil && closeErr != nil {
			resultErr = closeErr
		}
	}()
	tempDir, err := createProjectTempDir("verify")
	if err != nil {
		return err
	}
	defer func() {
		if cleanupErr := os.RemoveAll(tempDir); resultErr == nil && cleanupErr != nil {
			resultErr = cleanupErr
		}
	}()
	tr := tar.NewReader(gzr)
	databaseIndex := 0
	for {
		header, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading backup for database verification: %w", err)
		}
		if !strings.HasSuffix(strings.ToLower(header.Name), ".db") {
			continue
		}
		databaseIndex++
		dbPath := filepath.Join(tempDir, fmt.Sprintf("%06d.db", databaseIndex))
		file, err := os.OpenFile(dbPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(file, tr); err != nil {
			_ = file.Close()
			return err
		}
		if err := file.Close(); err != nil {
			return err
		}
		database, err := sql.Open("sqlite", dbPath)
		if err != nil {
			return fmt.Errorf("open SQLite backup %q: %w", header.Name, err)
		}
		var integrity string
		checkErr := database.QueryRow("PRAGMA integrity_check").Scan(&integrity)
		closeErr := database.Close()
		if checkErr != nil {
			return fmt.Errorf("check SQLite backup %q: %w", header.Name, checkErr)
		}
		if integrity != "ok" {
			return fmt.Errorf("SQLite backup %q integrity check: %s", header.Name, integrity)
		}
		if closeErr != nil {
			return closeErr
		}
	}
}

func (m *Manager) archivePasswordMatches(path, password string) (bool, error) {
	header, _, err := parseEncryptedHeaderFromFile(path)
	if err != nil {
		return false, err
	}
	memory := binary.BigEndian.Uint32(header[21:25])
	iterations := binary.BigEndian.Uint32(header[25:29])
	parallelism := binary.BigEndian.Uint32(header[29:33])
	if memory < backupArgon2MinMemoryKiB || memory > backupArgon2MaxMemoryKiB ||
		iterations < backupArgon2MinIterations || iterations > backupArgon2MaxIterations ||
		parallelism < backupArgon2MinLanes || parallelism > backupArgon2MaxLanes || memory < 8*parallelism {
		return false, fmt.Errorf("invalid encrypted backup parameters")
	}
	key := argon2.IDKey([]byte(password), header[5:21], iterations, memory, uint8(parallelism), 32)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	return hmac.Equal([]byte(hex.EncodeToString(mac.Sum(nil)[:4])), header[45:53]), nil
}

func parseEncryptedHeaderFromFile(path string) ([]byte, int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	return parseEncryptedHeader(data)
}

// Restore restores from a backup archive.
func (m *Manager) Restore(ctx context.Context, backupPath, password string) (resultErr error) {
	m.pendingRemoteSecrets = nil
	defer func() { m.pendingRemoteSecrets = nil }()
	defer func() { m.restoreBackupPassword = "" }()
	if backupPath == "" {
		selected, err := m.NewestFullBackup()
		if err != nil {
			return err
		}
		backupPath = selected
	} else if !filepath.IsAbs(backupPath) {
		if _, err := os.Stat(backupPath); os.IsNotExist(err) {
			backupPath = filepath.Join(m.backupDir, backupPath)
		}
	}
	defer func() {
		if resultErr == nil {
			m.logAudit("backup.restored", map[string]string{"filename": filepath.Base(backupPath)}, true)
		}
	}()
	if err := m.checkRestoreArchiveSize(backupPath); err != nil {
		return err
	}
	manifest, data, err := m.readArchive(backupPath, password)
	if err != nil {
		return err
	}
	if manifest.AppVersion != "" && m.appVersion != "" && manifest.AppVersion != m.appVersion {
		log.Printf("Backup: warning: backup was created by application version %s; current version is %s", manifest.AppVersion, m.appVersion)
	}
	archives := []struct {
		path string
		data []byte
	}{{backupPath, data}}
	effectiveSourceDriver := manifestSourceDriver(manifest)
	if manifest.Type == "incremental" {
		if manifest.BaseBackup == "" || filepath.Base(manifest.BaseBackup) != manifest.BaseBackup || strings.ContainsAny(manifest.BaseBackup, "/\\") {
			return fmt.Errorf("invalid incremental base name")
		}
		basePath := filepath.Join(filepath.Dir(backupPath), manifest.BaseBackup)
		if _, err := os.Stat(basePath); os.IsNotExist(err) {
			return fmt.Errorf("ERR_BASE_MISSING: %s", manifest.BaseBackup)
		}
		if err := m.checkRestoreArchiveSize(basePath); err != nil {
			return err
		}
		baseManifest, baseData, err := m.readArchive(basePath, password)
		if err != nil || baseManifest.Type != "full" || baseManifest.SHA256 != manifest.BaseSHA256 {
			return fmt.Errorf("ERR_BASE_CORRUPT: %s", manifest.BaseBackup)
		}
		archives = []struct {
			path string
			data []byte
		}{{basePath, baseData}, {backupPath, data}}
		effectiveSourceDriver = manifestSourceDriver(baseManifest)
	}
	for _, archive := range archives {
		if err := m.verifyBackup(archive.path, password); err != nil {
			return fmt.Errorf("backup verification failed: %w", err)
		}
	}
	for _, archive := range archives {
		if err := validateAppSecretsArchive(archive.data); err != nil {
			return fmt.Errorf("backup application secrets validation failed: %w", err)
		}
	}
	if err := m.checkRestoreLimits(archives); err != nil {
		return err
	}
	for _, name := range manifest.Deleted {
		if _, err := m.restoreTargetPath(name); err != nil {
			return fmt.Errorf("invalid deleted restore path %q: %w", name, err)
		}
	}
	preserveRemoteKeys := false
	if m.remoteDatabase && m.inspectRemoteSecrets != nil {
		var archivedSecrets []byte
		for _, archive := range archives {
			contents, found, err := archiveAppSecrets(archive.data)
			if err != nil {
				return fmt.Errorf("read archived application secrets: %w", err)
			}
			if found {
				archivedSecrets = contents
			}
		}
		if len(archivedSecrets) > 0 {
			liveSecrets, err := m.inspectRemoteSecrets(ctx)
			if err != nil {
				return fmt.Errorf("inspect live remote application secrets: %w", err)
			}
			if mismatch := keyMaterialMismatch(archivedSecrets, liveSecrets); mismatch != "" {
				preserveRemoteKeys = true
				log.Printf("WARN: restore.key_material_kept: remote %s differs from archive; live remote key material remains authoritative", mismatch)
			}
		}
	}
	stagedRoots, err := m.stageRestoreRoots()
	if err != nil {
		return fmt.Errorf("stage restore roots: %w", err)
	}
	defer stagedRoots.cleanup()
	committed := false
	defer func() {
		if committed {
			return
		}
		if rollbackErr := stagedRoots.rollback(); rollbackErr != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("roll back restored files: %w", rollbackErr))
		}
	}()
	originalConfigDir, originalDataDir := m.configDir, m.dataDir
	m.configDir, m.dataDir = stagedRoots.configRoot, stagedRoots.dataRoot
	defer func() { m.configDir, m.dataDir = originalConfigDir, originalDataDir }()
	remoteSeedPath := ""
	if m.remoteDatabase && effectiveSourceDriver == "sqlite" {
		stagingDir, err := createProjectTempDir("remote-restore")
		if err != nil {
			return fmt.Errorf("create remote restore staging directory: %w", err)
		}
		defer func() {
			if err := os.RemoveAll(stagingDir); err != nil {
				log.Printf("Backup: could not remove remote restore staging directory %q: %v", stagingDir, err)
			}
		}()
		remoteSeedPath = filepath.Join(stagingDir, "server.db")
	}
	for index, archive := range archives {
		deleted := []string(nil)
		if index == len(archives)-1 {
			deleted = manifest.Deleted
		}
		if err := m.restoreArchiveData(ctx, archive.data, deleted, preserveRemoteKeys, remoteSeedPath, originalConfigDir); err != nil {
			return err
		}
	}
	if m.restoreBackupPassword != "" {
		if err := m.storeRestoredBackupPassword(m.restoreBackupPassword); err != nil {
			return fmt.Errorf("configure future scheduled backups: %w", err)
		}
	}
	if err := stagedRoots.apply(); err != nil {
		return fmt.Errorf("commit restored files: %w", err)
	}
	if m.remoteDatabase && m.restoreRemoteDatabase != nil && ((remoteSeedPath != "" && fileExists(remoteSeedPath)) || len(m.pendingRemoteSecrets) > 0) {
		if err := m.restoreRemoteDatabase(ctx, remoteSeedPath, m.pendingRemoteSecrets); err != nil {
			return fmt.Errorf("restoring remote database: %w", err)
		}
		m.pendingRemoteSecrets = nil
	} else if m.remoteDatabase && remoteSeedPath != "" && fileExists(remoteSeedPath) {
		if m.seedRemoteDatabase == nil {
			return fmt.Errorf("remote SQLite restore seeding requires a configured database handler")
		}
		if err := m.seedRemoteDatabase(ctx, remoteSeedPath); err != nil {
			return fmt.Errorf("seed remote database from SQLite backup: %w", err)
		}
	}
	if m.remoteDatabase && len(m.pendingRemoteSecrets) > 0 {
		if m.restoreAppSecretsHandler == nil {
			return fmt.Errorf("remote app_secrets restore requires a configured restore handler")
		}
		if err := m.restoreAppSecretsHandler(ctx, m.pendingRemoteSecrets); err != nil {
			return fmt.Errorf("restoring remote application secrets: %w", err)
		}
	}
	m.pendingRemoteSecrets = nil
	stagedRoots.finalize()
	committed = true
	log.Println("Backup: restore completed")
	return nil
}

func (m *Manager) storeRestoredBackupPassword(password string) error {
	path := filepath.Join(m.configDir, "secrets.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read restored secrets.yml: %w", err)
	}
	key, err := secret.ReadEncryptionKey(m.configDir)
	if err != nil {
		return fmt.Errorf("read restored encryption key: %w", err)
	}
	vault, err := secret.NewVault(key)
	if err != nil {
		return fmt.Errorf("initialize restored secret vault: %w", err)
	}
	ciphertext, err := vault.Encrypt([]byte(password))
	if err != nil {
		return fmt.Errorf("encrypt scheduled backup password: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("parse restored secrets.yml: %w", err)
	}
	if len(document.Content) == 0 {
		document.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	root := ensureMappingNode(document.Content[0], "server")
	if root == nil {
		return fmt.Errorf("restored secrets.yml server value is not a mapping")
	}
	backup := ensureMappingNode(root, "backup")
	if backup == nil {
		return fmt.Errorf("restored secrets.yml backup value is not a mapping")
	}
	encryption := ensureMappingNode(backup, "encryption")
	if encryption == nil {
		return fmt.Errorf("restored secrets.yml backup encryption value is not a mapping")
	}
	if err := setMappingNodeValue(encryption, "password", &yaml.Node{
		Kind:  yaml.ScalarNode,
		Tag:   "!!str",
		Value: "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext),
	}); err != nil {
		return err
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode restored secrets.yml: %w", err)
	}
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		return fmt.Errorf("write restored secrets.yml: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("secure restored secrets.yml: %w", err)
	}
	return nil
}

func ensureMappingNode(parent *yaml.Node, key string) *yaml.Node {
	if parent == nil || parent.Kind != yaml.MappingNode {
		return nil
	}
	if value := mappingNodeValue(parent, key); value != nil {
		if value.Kind != yaml.MappingNode {
			return nil
		}
		return value
	}
	value := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	parent.Content = append(parent.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		value,
	)
	return value
}

func setMappingNodeValue(parent *yaml.Node, key string, value *yaml.Node) error {
	if parent == nil || parent.Kind != yaml.MappingNode || value == nil {
		return fmt.Errorf("restored secrets.yml contains an invalid mapping")
	}
	for index := 0; index+1 < len(parent.Content); index += 2 {
		if parent.Content[index].Value == key {
			parent.Content[index+1] = value
			return nil
		}
	}
	parent.Content = append(parent.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		value,
	)
	return nil
}

type restoreRoots struct {
	configRoot string
	dataRoot   string
	configSwap restoreRootSwap
	dataSwap   restoreRootSwap
	committed  []*restoreRootSwap
}

type restoreRootSwap struct {
	target string
	stage  string
	backup string
	exists bool
}

func (m *Manager) stageRestoreRoots() (*restoreRoots, error) {
	roots := &restoreRoots{}
	config, err := stageRestoreRoot(m.configDir)
	if err != nil {
		return nil, err
	}
	roots.configSwap, roots.configRoot = config, config.stage
	data, err := stageRestoreRoot(m.dataDir)
	if err != nil {
		roots.cleanup()
		return nil, err
	}
	roots.dataSwap, roots.dataRoot = data, data.stage
	return roots, nil
}

func stageRestoreRoot(target string) (restoreRootSwap, error) {
	absolute, err := filepath.Abs(target)
	if err != nil {
		return restoreRootSwap{}, err
	}
	parent, name := filepath.Dir(absolute), filepath.Base(absolute)
	info, err := os.Lstat(absolute)
	if err != nil && !os.IsNotExist(err) {
		return restoreRootSwap{}, err
	}
	if err == nil && !info.IsDir() {
		return restoreRootSwap{}, fmt.Errorf("restore root %q is not a directory", absolute)
	}
	exists := err == nil
	stageDir, err := os.MkdirTemp(parent, "."+name+"-restore-stage-")
	if err != nil {
		return restoreRootSwap{}, err
	}
	stage := filepath.Join(stageDir, "root")
	if err := os.Mkdir(stage, 0o700); err != nil {
		_ = os.RemoveAll(stageDir)
		return restoreRootSwap{}, err
	}
	if exists {
		if err := copyRestoreTree(absolute, stage); err != nil {
			_ = os.RemoveAll(stageDir)
			return restoreRootSwap{}, err
		}
	}
	return restoreRootSwap{target: absolute, stage: stage, backup: filepath.Join(stageDir, "original"), exists: exists}, nil
}

func copyRestoreTree(source, destination string) error {
	return filepath.WalkDir(source, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		if relative == "." {
			return nil
		}
		from, to := path, filepath.Join(destination, relative)
		info, err := os.Lstat(from)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			link, err := os.Readlink(from)
			if err != nil {
				return err
			}
			return os.Symlink(link, to)
		}
		if info.IsDir() {
			return os.Mkdir(to, info.Mode().Perm())
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("unsupported file in restore root: %q", from)
		}
		input, err := os.Open(from)
		if err != nil {
			return err
		}
		output, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, info.Mode().Perm())
		if err != nil {
			_ = input.Close()
			return err
		}
		_, copyErr := io.Copy(output, input)
		inputErr := input.Close()
		outputErr := output.Close()
		if copyErr != nil {
			return copyErr
		}
		if inputErr != nil {
			return inputErr
		}
		return outputErr
	})
}

func (roots *restoreRoots) apply() error {
	for _, root := range []*restoreRootSwap{&roots.configSwap, &roots.dataSwap} {
		if root.exists {
			if err := os.Rename(root.target, root.backup); err != nil {
				rollbackErr := rollbackRestoreRoots(roots.committed, err)
				roots.committed = nil
				return rollbackErr
			}
		}
		if err := os.Rename(root.stage, root.target); err != nil {
			if root.exists {
				_ = os.Rename(root.backup, root.target)
			}
			rollbackErr := rollbackRestoreRoots(roots.committed, err)
			roots.committed = nil
			return rollbackErr
		}
		roots.committed = append(roots.committed, root)
	}
	return nil
}

func (roots *restoreRoots) finalize() {
	for _, root := range roots.committed {
		if root.exists {
			if err := os.RemoveAll(root.backup); err != nil {
				log.Printf("Backup: warning: remove restore rollback directory %q: %v", root.backup, err)
			}
		}
	}
	roots.committed = nil
}

func (roots *restoreRoots) rollback() error {
	if len(roots.committed) == 0 {
		return nil
	}
	if err := rollbackRestoreRoots(roots.committed, nil); err != nil {
		return err
	}
	roots.committed = nil
	return nil
}

func rollbackRestoreRoots(committed []*restoreRootSwap, cause error) error {
	for index := len(committed) - 1; index >= 0; index-- {
		root := committed[index]
		if err := os.RemoveAll(root.target); err != nil {
			if cause != nil {
				return fmt.Errorf("%w; rollback remove %q: %v", cause, root.target, err)
			}
			return fmt.Errorf("rollback remove %q: %w", root.target, err)
		}
		if root.exists {
			if err := os.Rename(root.backup, root.target); err != nil {
				if cause != nil {
					return fmt.Errorf("%w; rollback restore %q: %v", cause, root.target, err)
				}
				return fmt.Errorf("rollback restore %q: %w", root.target, err)
			}
		}
	}
	return cause
}

func (roots *restoreRoots) cleanup() {
	for _, root := range []restoreRootSwap{roots.configSwap, roots.dataSwap} {
		if root.stage != "" {
			if _, err := os.Lstat(root.backup); err == nil {
				log.Printf("Backup: warning: preserve restore rollback directory %q after cleanup failure", root.backup)
				continue
			}
			if err := os.RemoveAll(filepath.Dir(root.stage)); err != nil {
				log.Printf("Backup: warning: remove restore staging directory %q: %v", filepath.Dir(root.stage), err)
			}
		}
	}
}

func (m *Manager) NewestFullBackup() (string, error) {
	backups, err := m.ListBackups()
	if err != nil {
		return "", err
	}
	var newest BackupInfo
	for _, item := range backups {
		if isIncrementalName(item.Name) {
			continue
		}
		if newest.Name == "" || backupDate(item).After(backupDate(newest)) || (backupDate(item).Equal(backupDate(newest)) && item.CreatedAt.After(newest.CreatedAt)) {
			newest = item
		}
	}
	if newest.Name == "" {
		return "", fmt.Errorf("no full backup found in %s", m.backupDir)
	}
	return newest.Path, nil
}

func (m *Manager) checkRestoreArchiveSize(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("backup file not found: %w", err)
	}
	if info.Size() > m.config.Restore.MaxArchiveSize {
		return fmt.Errorf("ERR_RESTORE_LIMIT: archive size %d exceeds %d bytes", info.Size(), m.config.Restore.MaxArchiveSize)
	}
	return nil
}

func (m *Manager) checkRestoreLimits(archives []struct {
	path string
	data []byte
}) error {
	var expanded, count int64
	for _, archive := range archives {
		gz, err := gzip.NewReader(strings.NewReader(string(archive.data)))
		if err != nil {
			return fmt.Errorf("invalid gzip: %w", err)
		}
		tr := tar.NewReader(gz)
		for {
			header, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				_ = gz.Close()
				return fmt.Errorf("reading restore archive: %w", err)
			}
			count++
			if count > m.config.Restore.MaxFiles {
				_ = gz.Close()
				return fmt.Errorf("ERR_RESTORE_LIMIT: file count exceeds %d", m.config.Restore.MaxFiles)
			}
			if len([]byte(header.Name)) > m.config.Restore.MaxPathLength {
				_ = gz.Close()
				return fmt.Errorf("ERR_RESTORE_LIMIT: path length exceeds %d bytes", m.config.Restore.MaxPathLength)
			}
			if header.Name != "manifest.json" && header.Name != "app_secrets.json" {
				if _, err := m.restoreTargetPath(header.Name); err != nil {
					_ = gz.Close()
					return fmt.Errorf("invalid restore path %q: %w", header.Name, err)
				}
			}
			if header.Name != "manifest.json" {
				if header.Size < 0 || expanded > m.config.Restore.MaxExpandedSize-header.Size {
					_ = gz.Close()
					return fmt.Errorf("ERR_RESTORE_LIMIT: expanded size exceeds %d bytes", m.config.Restore.MaxExpandedSize)
				}
				expanded += header.Size
			}
		}
		if err := gz.Close(); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) restoreArchiveData(ctx context.Context, data []byte, deleted []string, preserveRemoteKeys bool, remoteSeedPath, finalConfigDir string) error {
	gzr, err := gzip.NewReader(strings.NewReader(string(data)))
	if err != nil {
		return fmt.Errorf("invalid gzip: %w", err)
	}
	defer func() { _ = gzr.Close() }()
	tr := tar.NewReader(gzr)
	var appSecrets []byte
	type restoredSSLPath struct {
		field string
		path  string
	}
	var restoredSSLPaths []restoredSSLPath
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("reading tar: %w", err)
		}
		if header.Name == "manifest.json" {
			continue
		}
		if header.Name == "app_secrets.json" {
			appSecrets, err = io.ReadAll(tr)
			if err != nil {
				return fmt.Errorf("reading app_secrets.json: %w", err)
			}
			continue
		}
		if preserveRemoteKeys && strings.HasPrefix(header.Name, "config/security/pgp.") {
			continue
		}
		if m.remoteDatabase && isServerDatabaseArchiveMember(header.Name) {
			if remoteSeedPath == "" {
				if _, err := io.Copy(io.Discard, tr); err != nil {
					return fmt.Errorf("discard remote database mirror from archive: %w", err)
				}
				continue
			}
			if err := os.MkdirAll(filepath.Dir(remoteSeedPath), 0o700); err != nil {
				return fmt.Errorf("prepare SQLite backup staging file: %w", err)
			}
			staged, err := os.OpenFile(remoteSeedPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
			if err != nil {
				return fmt.Errorf("create staged SQLite backup: %w", err)
			}
			if _, err := io.Copy(staged, tr); err != nil {
				_ = staged.Close()
				return fmt.Errorf("stage SQLite backup: %w", err)
			}
			if err := staged.Close(); err != nil {
				return fmt.Errorf("close staged SQLite backup: %w", err)
			}
			continue
		}
		targetPath, err := m.restoreTargetPath(header.Name)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(targetPath), 0o700); err != nil {
			return fmt.Errorf("creating directory: %w", err)
		}
		outFile, err := os.OpenFile(targetPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("creating file: %w", err)
		}
		if _, err := io.Copy(outFile, tr); err != nil {
			_ = outFile.Close()
			return fmt.Errorf("extracting file: %w", err)
		}
		if err := outFile.Close(); err != nil {
			return err
		}
		if err := os.Chmod(targetPath, os.FileMode(header.Mode)&0o777); err != nil {
			log.Printf("Backup: warning setting permissions on %s: %v", targetPath, err)
		}
		if strings.HasPrefix(header.Name, "ssl-external/key/") {
			if err := os.Chmod(targetPath, 0o600); err != nil {
				return fmt.Errorf("secure restored TLS key: %w", err)
			}
		}
		if strings.HasPrefix(header.Name, "ssl-external/cert/") || strings.HasPrefix(header.Name, "ssl-external/key/") {
			field := "cert"
			if strings.HasPrefix(header.Name, "ssl-external/key/") {
				field = "key"
			}
			relativePath, err := filepath.Rel(m.configDir, targetPath)
			if err != nil {
				return fmt.Errorf("resolve restored SSL %s path: %w", field, err)
			}
			restoredSSLPaths = append(restoredSSLPaths, restoredSSLPath{field: field, path: filepath.Join(finalConfigDir, relativePath)})
		}
	}
	for _, restored := range restoredSSLPaths {
		if err := rewriteRestoredSSLPath(filepath.Join(m.configDir, "server.yml"), restored.field, restored.path); err != nil {
			return fmt.Errorf("rewrite restored SSL %s path: %w", restored.field, err)
		}
	}
	for _, name := range deleted {
		if m.remoteDatabase && name == "data/db/server.db" {
			continue
		}
		targetPath, err := m.restoreTargetPath(name)
		if err != nil {
			return err
		}
		if err := os.Remove(targetPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("removing deleted backup path %q: %w", name, err)
		}
	}
	if len(appSecrets) > 0 {
		if m.remoteDatabase {
			m.pendingRemoteSecrets = append(m.pendingRemoteSecrets[:0], appSecrets...)
		} else if m.restoreAppSecretsHandler != nil {
			if err := m.restoreAppSecretsHandler(ctx, appSecrets); err != nil {
				return fmt.Errorf("restoring application secrets: %w", err)
			}
		}
		databasePath := filepath.Join(m.dataDir, "db", "server.db")
		if !m.remoteDatabase && m.restoreAppSecretsHandler == nil {
			if _, err := os.Stat(databasePath); err != nil {
				return fmt.Errorf("restored SQLite database is unavailable for app_secrets import: %w", err)
			}
		}
		if !m.remoteDatabase && m.restoreAppSecretsHandler == nil {
			if err := restoreAppSecrets(databasePath, appSecrets); err != nil {
				return fmt.Errorf("restoring application secrets: %w", err)
			}
		}
	}
	return nil
}

func isServerDatabaseArchiveMember(name string) bool {
	return name == "server.db" || name == "data/db/server.db"
}

func validateAppSecretsArchive(data []byte) error {
	gzr, err := gzip.NewReader(strings.NewReader(string(data)))
	if err != nil {
		return fmt.Errorf("invalid gzip: %w", err)
	}
	defer func() { _ = gzr.Close() }()
	tr := tar.NewReader(gzr)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read archive: %w", err)
		}
		if header.Name != "app_secrets.json" {
			continue
		}
		contents, err := io.ReadAll(tr)
		if err != nil {
			return fmt.Errorf("read app_secrets.json: %w", err)
		}
		return validateAppSecretsData(contents)
	}
}

func archiveAppSecrets(data []byte) ([]byte, bool, error) {
	gzr, err := gzip.NewReader(strings.NewReader(string(data)))
	if err != nil {
		return nil, false, fmt.Errorf("invalid gzip: %w", err)
	}
	defer func() { _ = gzr.Close() }()
	tr := tar.NewReader(gzr)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		if header.Name != "app_secrets.json" {
			continue
		}
		contents, err := io.ReadAll(tr)
		return contents, err == nil, err
	}
}

func keyMaterialMismatch(archiveData []byte, live map[string]string) string {
	if len(live) == 0 {
		return ""
	}
	var archived []appSecretRecord
	if err := json.Unmarshal(archiveData, &archived); err != nil {
		return ""
	}
	var archivedValues = make(map[string]string, len(archived))
	for _, secret := range archived {
		archivedValues[secret.Name] = secret.Value
	}
	if archivedSecret, exists := archivedValues["installation_secret"]; exists {
		if liveSecret, exists := live["installation_secret"]; exists && subtle.ConstantTimeCompare([]byte(archivedSecret), []byte(liveSecret)) != 1 {
			return "installation_secret"
		}
	}
	if archivedFingerprint := archivedValues["pgp_fingerprint"]; archivedFingerprint != "" {
		if liveFingerprint := live["pgp_fingerprint"]; liveFingerprint != "" && !strings.EqualFold(archivedFingerprint, liveFingerprint) {
			return "pgp_fingerprint"
		}
	}
	return ""
}

func validateAppSecretsData(data []byte) error {
	secrets := []appSecretRecord{}
	if err := json.Unmarshal(data, &secrets); err != nil {
		return fmt.Errorf("invalid app_secrets.json: %w", err)
	}
	if len(secrets) == 0 {
		return fmt.Errorf("app_secrets.json is empty")
	}
	for _, secret := range secrets {
		if strings.TrimSpace(secret.Name) == "" {
			return fmt.Errorf("app_secrets.json contains an invalid row")
		}
		if _, err := time.Parse(time.RFC3339Nano, secret.UpdatedAt); err != nil {
			return fmt.Errorf("app_secrets.json contains an invalid updated_at timestamp")
		}
	}
	return nil
}

func restoreAppSecrets(databasePath string, data []byte) error {
	if err := validateAppSecretsData(data); err != nil {
		return err
	}
	secrets := []appSecretRecord{}
	if err := json.Unmarshal(data, &secrets); err != nil {
		return fmt.Errorf("invalid app_secrets.json: %w", err)
	}
	database, err := sql.Open("sqlite", databasePath)
	if err != nil {
		return err
	}
	defer func() { _ = database.Close() }()
	transaction, err := database.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = transaction.Rollback() }()
	if _, err := transaction.Exec(`CREATE TABLE IF NOT EXISTS app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		return err
	}
	statement, err := transaction.Prepare(`INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`)
	if err != nil {
		return err
	}
	defer func() { _ = statement.Close() }()
	for _, secret := range secrets {
		if strings.TrimSpace(secret.Name) == "" || secret.UpdatedAt == "" {
			return fmt.Errorf("app_secrets.json contains an invalid row")
		}
		if _, err := statement.Exec(secret.Name, secret.Value, secret.UpdatedAt); err != nil {
			return err
		}
	}
	return transaction.Commit()
}

func (m *Manager) restoreTargetPath(name string) (string, error) {
	if name == "" || strings.Contains(name, "\\") || filepath.IsAbs(name) {
		return "", fmt.Errorf("invalid backup path %q", name)
	}
	clean := filepath.Clean(filepath.FromSlash(name))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.ToSlash(clean) != name {
		return "", fmt.Errorf("invalid backup path %q", name)
	}
	base := m.configDir
	var relative string
	if strings.HasPrefix(filepath.ToSlash(clean), "config/") {
		relative = strings.TrimPrefix(filepath.ToSlash(clean), "config/")
	} else if strings.HasPrefix(filepath.ToSlash(clean), "ssl-external/cert/") {
		relative = filepath.ToSlash(filepath.Join("ssl", "external-cert", filepath.Base(filepath.FromSlash(name))))
	} else if strings.HasPrefix(filepath.ToSlash(clean), "ssl-external/key/") {
		relative = filepath.ToSlash(filepath.Join("ssl", "external-key", filepath.Base(filepath.FromSlash(name))))
	} else if strings.HasPrefix(filepath.ToSlash(clean), "data/") {
		base = m.dataDir
		relative = strings.TrimPrefix(filepath.ToSlash(clean), "data/")
	} else {
		return "", fmt.Errorf("backup path has unknown root %q", name)
	}
	baseAbs, err := filepath.Abs(base)
	if err != nil {
		return "", err
	}
	target, err := filepath.Abs(filepath.Join(baseAbs, filepath.FromSlash(relative)))
	if err != nil {
		return "", err
	}
	if target != baseAbs && !strings.HasPrefix(target, baseAbs+string(filepath.Separator)) {
		return "", fmt.Errorf("backup path escapes restore root")
	}
	relativeTarget, err := filepath.Rel(baseAbs, target)
	if err != nil {
		return "", err
	}
	current := baseAbs
	for _, segment := range strings.Split(relativeTarget, string(filepath.Separator)) {
		current = filepath.Join(current, segment)
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			break
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("restore path traverses symbolic link %q", current)
		}
	}
	return target, nil
}

func rewriteRestoredSSLPath(path, field, value string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return err
	}
	ssl := mappingNodeValue(document.Content[0], "ssl")
	target := mappingNodeValue(ssl, field)
	if target == nil {
		return fmt.Errorf("ssl.%s is missing", field)
	}
	target.Value = value
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".server-restore-*.tmp")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := temp.Chmod(info.Mode().Perm()); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.Write(encoded); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(tempPath, path)
}

func mappingNodeValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			return node.Content[index+1]
		}
	}
	return nil
}

// ListBackups returns available backups sorted by date (newest first).
func (m *Manager) ListBackups() ([]BackupInfo, error) {
	var backups []BackupInfo

	entries, err := os.ReadDir(m.backupDir)
	if err != nil {
		if os.IsNotExist(err) {
			return backups, nil
		}
		return nil, err
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		name := entry.Name()
		incremental := name == config.ProjectName+"-daily.tar.gz" || name == config.ProjectName+"-daily.tar.gz.enc" || name == config.ProjectName+"-hourly.tar.gz" || name == config.ProjectName+"-hourly.tar.gz.enc"
		if !incremental && !strings.HasPrefix(name, config.ProjectName+"_backup_") {
			continue
		}
		if !strings.HasSuffix(name, ".tar.gz") && !strings.HasSuffix(name, ".tar.gz.enc") {
			continue
		}

		info, err := entry.Info()
		if err != nil {
			continue
		}

		encrypted := strings.HasSuffix(name, ".enc")

		backups = append(backups, BackupInfo{
			Name:      name,
			Path:      filepath.Join(m.backupDir, name),
			Size:      info.Size(),
			CreatedAt: info.ModTime(),
			Encrypted: encrypted,
		})
	}

	// Sort by the UTC date embedded in the name, then modification time.
	sort.Slice(backups, func(i, j int) bool {
		left, right := backupDate(backups[i]), backupDate(backups[j])
		if left.Equal(right) {
			return backups[i].CreatedAt.After(backups[j].CreatedAt)
		}
		return left.After(right)
	})

	return backups, nil
}

func (m *Manager) readArchiveManifest(path, password string) (Manifest, error) {
	manifest, _, err := m.readArchive(path, password)
	return manifest, err
}

// BackupInfo holds information about a backup file.
type BackupInfo struct {
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"created_at"`
	Encrypted bool      `json:"encrypted"`
}

// ApplyRetention applies retention policy and deletes old backups.
func (m *Manager) ApplyRetention() error {
	backups, err := m.ListBackups()
	if err != nil {
		return err
	}

	protectedBases, err := m.protectedIncrementalBases()
	if err != nil {
		return err
	}
	fullBackups := make([]BackupInfo, 0, len(backups))
	for _, item := range backups {
		if !isIncrementalName(item.Name) {
			fullBackups = append(fullBackups, item)
		}
	}
	kept := make(map[string]bool, len(fullBackups))
	var daily, weekly, monthly, yearly []BackupInfo
	for _, item := range fullBackups {
		date := backupDate(item)
		switch {
		case m.config.Retention.KeepYearly > 0 && date.Month() == time.January && date.Day() == 1:
			yearly = append(yearly, item)
		case m.config.Retention.KeepMonthly > 0 && date.Day() == 1:
			monthly = append(monthly, item)
		case m.config.Retention.KeepWeekly > 0 && date.Weekday() == time.Sunday:
			weekly = append(weekly, item)
		default:
			daily = append(daily, item)
		}
	}
	keepNewest := func(items []BackupInfo, count int) {
		sort.Slice(items, func(i, j int) bool { return backupDate(items[i]).After(backupDate(items[j])) })
		for i := 0; i < len(items) && i < count; i++ {
			kept[items[i].Name] = true
		}
	}
	keepNewest(yearly, m.config.Retention.KeepYearly)
	keepNewest(monthly, m.config.Retention.KeepMonthly)
	keepNewest(weekly, m.config.Retention.KeepWeekly)
	maxDaily := m.config.Retention.MaxBackups
	if maxDaily < 1 {
		maxDaily = 1
	}
	keepNewest(daily, maxDaily)
	deleted := make([]string, 0)
	cleanupReason := "retention_policy"
	remove := func(item BackupInfo, reason string) (bool, error) {
		if protectedBases[item.Name] {
			return false, nil
		}
		if err := os.Remove(item.Path); err != nil {
			log.Printf("WARN: backup retention could not delete %s: %v", item.Path, err)
			return false, err
		}
		deleted = append(deleted, item.Name)
		if reason == "size_limit" {
			if len(deleted) == 1 {
				cleanupReason = "size_limit"
			} else {
				cleanupReason = "retention_and_size"
			}
		}
		m.logAudit("backup.deleted", map[string]string{"filename": item.Name}, true)
		log.Printf("Backup: deleted %s (%s)", item.Name, reason)
		return true, nil
	}
	for _, item := range fullBackups {
		if !kept[item.Name] {
			_, _ = remove(item, "retention_policy")
		}
	}
	if target, targetErr := m.retentionSizeTarget(); targetErr != nil {
		log.Printf("WARN: backup size retention disabled: %v", targetErr)
	} else if target > 0 {
		remaining, listErr := m.ListBackups()
		if listErr != nil {
			return listErr
		}
		var total int64
		for _, item := range remaining {
			total += item.Size
		}
		deletionFailed := false
		for i := len(remaining) - 1; total > target && i >= 0; i-- {
			item := remaining[i]
			if isIncrementalName(item.Name) || protectedBases[item.Name] {
				continue
			}
			removed, removeErr := remove(item, "size_limit")
			if removeErr != nil {
				deletionFailed = true
				continue
			}
			if removed {
				total -= item.Size
			}
		}
		if total > target {
			if deletionFailed {
				log.Printf("WARN: backup size retention could not reach the %d-byte target because an archive could not be deleted", target)
			} else {
				log.Printf("WARN: backup.cap_exceeded_protected_restore_set: protected restore sets exceed %d bytes", target)
			}
		}
	}
	if len(deleted) > 0 {
		remaining, _ := m.ListBackups()
		m.logAudit("backup.retention_cleanup", map[string]string{"deleted_files": strings.Join(deleted, ","), "reason": cleanupReason, "remaining_count": fmt.Sprint(len(remaining))}, true)
	}
	return nil
}

func isIncrementalName(name string) bool {
	return strings.Contains(name, "-daily.tar.gz") || strings.Contains(name, "-hourly.tar.gz")
}

func backupDate(item BackupInfo) time.Time {
	name := strings.TrimSuffix(strings.TrimSuffix(item.Name, ".enc"), ".tar.gz")
	if index := strings.Index(name, "_backup_"); index >= 0 {
		stamp := name[index+len("_backup_"):]
		for _, layout := range []string{"2006-01-02_150405", "2006-01-02"} {
			if parsed, err := time.ParseInLocation(layout, stamp, time.UTC); err == nil {
				return parsed
			}
		}
	}
	return item.CreatedAt.UTC()
}

func (m *Manager) retentionSizeTarget() (int64, error) {
	value := strings.TrimSpace(m.config.Retention.MaxTotalSize)
	if value == "" {
		value = "10%"
	}
	if value == "0" || strings.EqualFold(value, "false") || strings.EqualFold(value, "no") || strings.EqualFold(value, "none") || strings.EqualFold(value, "disable") || strings.EqualFold(value, "disabled") || strings.EqualFold(value, "off") {
		return 0, nil
	}
	if strings.HasSuffix(value, "%") {
		percent, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(value, "%")), 64)
		if err != nil || math.IsNaN(percent) || math.IsInf(percent, 0) || percent < 0 {
			return 0, fmt.Errorf("invalid max_total_size %q", value)
		}
		usage, err := m.volumeUsage(m.backupDir)
		if err != nil {
			return 0, err
		}
		target := float64(usage.Total) * percent / 100
		if math.IsNaN(target) || math.IsInf(target, 0) || target < 0 || target >= float64(math.MaxInt64) {
			return 0, fmt.Errorf("max_total_size %q exceeds the supported byte range", value)
		}
		return int64(target), nil
	}
	return parseBackupByteSize(value)
}

func parseBackupByteSize(value string) (int64, error) {
	value = strings.TrimSpace(strings.ToUpper(value))
	units := []struct {
		suffix     string
		multiplier int64
	}{
		{"GIB", 1 << 30}, {"GB", 1_000_000_000}, {"MIB", 1 << 20}, {"MB", 1_000_000},
		{"KIB", 1 << 10}, {"KB", 1_000}, {"B", 1},
	}
	for _, unit := range units {
		if strings.HasSuffix(value, unit.suffix) {
			number, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(value, unit.suffix)), 64)
			if err != nil || math.IsNaN(number) || math.IsInf(number, 0) || number < 0 || number > float64(^uint64(0)>>1)/float64(unit.multiplier) {
				return 0, fmt.Errorf("invalid max_total_size %q", value)
			}
			return int64(number * float64(unit.multiplier)), nil
		}
	}
	number, err := strconv.ParseInt(value, 10, 64)
	if err != nil || number < 0 {
		return 0, fmt.Errorf("invalid max_total_size %q", value)
	}
	return number, nil
}

func (m *Manager) protectedIncrementalBases() (map[string]bool, error) {
	protected := make(map[string]bool)
	for _, name := range []string{config.ProjectName + "-daily.tar.gz", config.ProjectName + "-daily.tar.gz.enc", config.ProjectName + "-hourly.tar.gz", config.ProjectName + "-hourly.tar.gz.enc"} {
		path := filepath.Join(m.backupDir, name)
		if !fileExists(path) {
			continue
		}
		baseName := ""
		if strings.HasSuffix(path, ".enc") {
			header, _, err := parseEncryptedHeaderFromFile(path)
			if err != nil {
				return nil, fmt.Errorf("read incremental base header %s: %w", name, err)
			}
			baseName = string(header[55:])
		} else {
			manifest, err := m.readArchiveManifest(path, "")
			if err != nil {
				return nil, fmt.Errorf("read incremental manifest %s: %w", name, err)
			}
			baseName = manifest.BaseBackup
		}
		if baseName == "" || filepath.Base(baseName) != baseName || strings.ContainsAny(baseName, "/\\") {
			return nil, fmt.Errorf("incremental %s has invalid base name", name)
		}
		protected[baseName] = true
	}
	return protected, nil
}

// fileExists checks if a file exists.
func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// dirExists checks if a directory exists.
func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}
