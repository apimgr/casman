package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/notify"
	"github.com/apimgr/casman/src/server/store"
)

type exportedOwner struct {
	ID        string            `json:"id"`
	CreatedAt string            `json:"created_at"`
	LastSeen  *string           `json:"last_seen_at"`
	Tokens    []exportedToken   `json:"tokens"`
	Resources []json.RawMessage `json:"resources"`
}

type exportedToken struct {
	Prefix    string  `json:"prefix"`
	Kind      string  `json:"kind"`
	Name      string  `json:"name"`
	CreatedAt string  `json:"created_at"`
	LastUsed  *string `json:"last_used_at"`
	Expires   *string `json:"expires_at"`
	Status    string  `json:"status"`
}

type dataExport struct {
	Format int           `json:"format"`
	Owner  exportedOwner `json:"owner"`
}

func handleMaintenanceData(cfg *CLIConfig, appCfg *config.Config) int {
	language := maintenanceLanguage(cfg, appCfg)
	if len(cfg.MaintenanceArgs) == 0 {
		fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "usage_data", map[string]string{"action": "<export|delete>"}))
		return 2
	}
	command := cfg.MaintenanceArgs[0]
	args := cfg.MaintenanceArgs[1:]
	flags := flag.NewFlagSet("maintenance data "+command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	ownerPrefix := flags.String("owner", "", "owner token prefix")
	output := flags.String("output", "", "export output path or - for stdout")
	yes := flags.Bool("yes", false, "skip typed owner confirmation")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *ownerPrefix == "" {
		fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "usage_data", map[string]string{"action": command}))
		return 2
	}
	if command != "export" && command != "delete" || command == "export" && *yes || command == "delete" && *output != "" {
		fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "invalid_options", nil))
		return 2
	}
	if authorized, err := authorizeMaintenancePGP(appCfg.Paths.ConfigDir, language); err != nil || !authorized {
		fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "authorization_failed", nil))
		return 1
	}
	db, err := openComplianceStore(appCfg, true)
	if err != nil {
		fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "database_failed", nil))
		return 1
	}
	defer func() { _ = db.Close() }()
	owner, err := db.OwnerDataByTokenPrefix(strings.TrimSpace(*ownerPrefix))
	if err != nil {
		fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "owner_not_found", nil))
		return 1
	}
	requestID, err := newComplianceRequestID()
	if err != nil {
		fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "operation_failed", nil))
		return 1
	}
	if command == "export" {
		if err := db.LogAudit(complianceEvent("compliance.data_export_requested", owner.ID, map[string]any{"request_id": requestID}, true)); err != nil {
			fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "audit_failed", nil))
			return 1
		}
		payload := buildDataExport(owner, time.Now().UTC())
		data, err := json.MarshalIndent(payload, "", "  ")
		if err == nil {
			data = append(data, '\n')
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "operation_failed", nil))
			return 1
		}
		if *output == "-" {
			if _, err := os.Stdout.Write(data); err != nil {
				fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "operation_failed", nil))
				return 1
			}
		} else {
			path := complianceExportPath(*output, owner.ID, time.Now().UTC())
			if err := writeComplianceExport(path, data); err != nil {
				fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "operation_failed", nil))
				return 1
			}
		}
		if err := db.LogAudit(complianceEvent("compliance.data_export_completed", owner.ID, map[string]any{"request_id": requestID, "file_size": len(data)}, true)); err != nil {
			fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "audit_failed", nil))
			return 1
		}
		return 0
	}
	if err := db.LogAudit(complianceEvent("compliance.data_deletion_requested", owner.ID, map[string]any{"request_id": requestID}, true)); err != nil {
		fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "audit_failed", nil))
		return 1
	}
	if !*yes {
		fmt.Fprint(os.Stderr, complianceMaintenanceText(language, "delete_prompt", map[string]string{"owner": owner.ID}))
		confirmation, readErr := bufio.NewReader(os.Stdin).ReadString('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) || strings.TrimSpace(confirmation) != owner.ID {
			fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "delete_cancelled", nil))
			return 1
		}
	}
	deleted, anonymized, err := db.DeleteOwnerData(owner.ID)
	if err != nil {
		fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "operation_failed", nil))
		return 1
	}
	if err := db.LogAudit(complianceEvent("compliance.data_deletion_completed", owner.ID, map[string]any{"request_id": requestID, "deleted_count": deleted, "anonymized_count": anonymized}, true)); err != nil {
		fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "delete_audit_failed", nil))
		return 1
	}
	fmt.Println(complianceMaintenanceText(language, "delete_complete", map[string]string{"deleted": fmt.Sprint(deleted), "anonymized": fmt.Sprint(anonymized)}))
	return 0
}

func buildDataExport(owner store.OwnerData, now time.Time) dataExport {
	exported := exportedOwner{ID: owner.ID, CreatedAt: time.Unix(owner.CreatedAt, 0).UTC().Format(time.RFC3339), Tokens: make([]exportedToken, 0, len(owner.Tokens)), Resources: []json.RawMessage{}}
	if owner.LastSeenAt > 0 {
		value := time.Unix(owner.LastSeenAt, 0).UTC().Format(time.RFC3339)
		exported.LastSeen = &value
	}
	for _, token := range owner.Tokens {
		item := exportedToken{Prefix: token.Prefix, Kind: token.Kind, Name: token.Name, CreatedAt: time.Unix(token.CreatedAt, 0).UTC().Format(time.RFC3339), Status: "active"}
		if token.LastUsedAt.Valid {
			value := time.Unix(token.LastUsedAt.Int64, 0).UTC().Format(time.RFC3339)
			item.LastUsed = &value
		}
		if token.ExpiresAt.Valid {
			value := time.Unix(token.ExpiresAt.Int64, 0).UTC().Format(time.RFC3339)
			item.Expires = &value
			if token.ExpiresAt.Int64 <= now.Unix() {
				item.Status = "expired"
			}
		}
		if token.RevokedAt.Valid {
			item.Status = "revoked"
		}
		exported.Tokens = append(exported.Tokens, item)
	}
	return dataExport{Format: 1, Owner: exported}
}

func handleMaintenanceCompliance(cfg *CLIConfig, appCfg *config.Config) int {
	language := maintenanceLanguage(cfg, appCfg)
	if len(cfg.MaintenanceArgs) != 1 || cfg.MaintenanceArgs[0] != "report" {
		fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "compliance_usage", nil))
		return 2
	}
	if authorized, err := authorizeMaintenancePGP(appCfg.Paths.ConfigDir, language); err != nil || !authorized {
		fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "authorization_failed", nil))
		return 1
	}
	db, err := openComplianceStore(appCfg, true)
	if err != nil {
		fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "database_failed", nil))
		return 1
	}
	defer func() { _ = db.Close() }()
	now := time.Now().UTC()
	owners, activeTokens, err := db.ComplianceCounts(now)
	if err != nil {
		fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "operation_failed", nil))
		return 1
	}
	resources, err := db.CountResources()
	if err != nil {
		fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "operation_failed", nil))
		return 1
	}
	openReports, err := db.SecurityReportCount()
	if err != nil {
		fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "operation_failed", nil))
		return 1
	}
	events, err := db.ComplianceEventsSince(now.Add(-30 * 24 * time.Hour))
	if err != nil {
		fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "operation_failed", nil))
		return 1
	}
	backups, err := loadBackupManager(appCfg, language)
	if err != nil {
		fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "operation_failed", nil))
		return 1
	}
	backupItems, err := backups.ListBackups()
	if err != nil {
		fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "operation_failed", nil))
		return 1
	}
	lastBackup := i18n.Translate(language, "cli.maintenance_compliance.backup_never")
	if len(backupItems) > 0 {
		lastBackup = maintenanceTimestamp(backupItems[0].CreatedAt.UTC().Format(time.RFC3339), language)
	}
	entries, brokenLine, err := store.VerifyAuditLog(appCfg.AuditLogPath())
	if err != nil {
		fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "operation_failed", nil))
		return 1
	}
	configuredRetention := appCfg.Server.Logs.Audit.Keep
	if configuredRetention == "" {
		configuredRetention = appCfg.Server.Logs.Defaults.Keep
	}
	retention := config.EffectiveAuditRetention(configuredRetention, appCfg.Server.Compliance)
	fmt.Println(complianceMaintenanceText(language, "report_title", nil))
	standards := appCfg.Server.Compliance.EnabledStandards()
	if len(standards) == 0 {
		fmt.Println(complianceMaintenanceText(language, "standards_none", nil))
	} else {
		fmt.Println(complianceMaintenanceText(language, "standards_enabled", map[string]string{"standards": strings.Join(standards, ", ")}))
	}
	fmt.Println(complianceMaintenanceText(language, "retention", map[string]string{"retention": retention}))
	backupEncryption := "no"
	if appCfg.Server.Compliance.Enabled() {
		backupEncryption = "yes"
	}
	fmt.Println(complianceMaintenanceText(language, "backup_encryption", map[string]string{"required": backupEncryption}))
	fmt.Println(complianceMaintenanceText(language, "counts", map[string]string{"owners": fmt.Sprint(owners), "resources": fmt.Sprint(resources), "tokens": fmt.Sprint(activeTokens), "reports": fmt.Sprint(openReports)}))
	fmt.Println(complianceMaintenanceText(language, "events_heading", nil))
	for _, event := range []string{"compliance.standard_enabled", "compliance.standard_disabled", "compliance.data_export_requested", "compliance.data_export_completed", "compliance.data_deletion_requested", "compliance.data_deletion_completed", "compliance.consent_updated", "compliance.report_generated"} {
		fmt.Println(complianceMaintenanceText(language, "event_count", map[string]string{"event": event, "count": fmt.Sprint(events[event])}))
	}
	fmt.Println(complianceMaintenanceText(language, "last_backup", map[string]string{"time": lastBackup}))
	if brokenLine > 0 {
		fmt.Println(complianceMaintenanceText(language, "audit_broken", map[string]string{"file": appCfg.AuditLogPath(), "line": fmt.Sprint(brokenLine)}))
	} else {
		fmt.Println(complianceMaintenanceText(language, "audit_intact", map[string]string{"entries": fmt.Sprint(entries)}))
	}
	generatedBy := "operator"
	if isRootOperator() {
		generatedBy = "root"
	}
	if err := db.LogAudit(complianceEvent("compliance.report_generated", "", map[string]any{"report_type": "summary", "generated_by": generatedBy}, true)); err != nil {
		fmt.Fprintln(os.Stderr, complianceMaintenanceText(language, "audit_failed", nil))
		return 1
	}
	return 0
}

func complianceMaintenanceText(language, key string, values map[string]string) string {
	return i18n.TranslateFormat(language, "cli.maintenance_compliance."+key, values)
}

func openComplianceStore(appCfg *config.Config, enableAudit bool) (*store.DB, error) {
	database := appCfg.Server.Database
	cache := store.DatabaseCacheConfig{Path: database.Cache.Path, SyncInterval: database.Cache.SyncInterval, MaxAge: database.Cache.MaxAge}
	db, err := store.NewWithDatabaseConfig(store.DatabaseConfig{Driver: database.Driver, Path: database.Path, URL: database.URL, Token: database.Token, TLSInvalid: database.TLSInvalid, Pool: store.DatabasePoolConfig{MaxOpen: database.Pool.MaxOpen, MaxIdle: database.Pool.MaxIdle, MaxLifetime: database.Pool.MaxLifetime, MaxIdleTime: database.Pool.MaxIdleTime}, Cache: cache}, nil)
	if err != nil {
		return nil, err
	}
	if !enableAudit {
		return db, nil
	}
	enabled := appCfg.Server.Logs.Audit.Enabled == nil || *appCfg.Server.Logs.Audit.Enabled
	db.SetAuditEventPolicy(appCfg.Server.Logs.Audit.Events, appCfg.Server.Logs.Audit.TokenUsage, enabled)
	mode := os.FileMode(0o600)
	if strings.TrimSpace(appCfg.Server.Logs.Audit.Group) != "" {
		if info, statErr := os.Stat(appCfg.Paths.LogDir); statErr == nil && info.Mode()&os.ModeSetgid != 0 {
			mode = 0o640
		}
	}
	if err := db.SetAuditLogWithMode(appCfg.AuditLogPath(), mode); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func complianceEvent(action, ownerID string, details map[string]any, success bool) store.AuditEvent {
	encoded, _ := json.Marshal(details)
	targetType := ""
	if ownerID != "" {
		targetType = "owner"
	}
	return store.AuditEvent{Level: "info", Category: "compliance", Action: action, Source: "cli", ActorType: "operator", TargetType: targetType, TargetID: ownerID, Details: string(encoded), Success: success}
}

func newComplianceRequestID() (string, error) {
	return notify.NewWebhookID()
}

func complianceExportPath(output, ownerID string, now time.Time) string {
	if output != "" {
		return filepath.Clean(output)
	}
	return fmt.Sprintf("%s-export-%s-%s.json", config.ProjectName, ownerID, now.UTC().Format("20060102"))
}

func writeComplianceExport(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		_ = os.Remove(path)
		return writeErr
	}
	return nil
}
