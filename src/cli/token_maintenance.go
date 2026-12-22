package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/store"
)

func handleMaintenanceToken(cfg *CLIConfig, appCfg *config.Config) int {
	language := maintenanceLanguage(cfg, appCfg)
	if len(cfg.MaintenanceArgs) == 0 {
		fmt.Fprintln(os.Stderr, tokenMaintenanceText(language, "usage", nil))
		return 2
	}
	action := cfg.MaintenanceArgs[0]
	if action != "list" && action != "revoke" {
		fmt.Fprintln(os.Stderr, tokenMaintenanceText(language, "usage", nil))
		return 2
	}
	var yes bool
	positionals := make([]string, 0, 1)
	for _, arg := range cfg.MaintenanceArgs[1:] {
		if arg == "--yes" {
			yes = true
		} else {
			positionals = append(positionals, arg)
		}
	}
	if action == "list" && (len(positionals) != 0 || yes) || action == "revoke" && len(positionals) != 1 {
		fmt.Fprintln(os.Stderr, tokenMaintenanceText(language, "usage", nil))
		return 2
	}
	if authorized, err := authorizeMaintenancePGP(appCfg.Paths.ConfigDir, language); err != nil || !authorized {
		fmt.Fprintln(os.Stderr, tokenMaintenanceText(language, "authorization_failed", nil))
		return 1
	}
	db, err := openComplianceStore(appCfg, action == "revoke")
	if err != nil {
		fmt.Fprintln(os.Stderr, tokenMaintenanceText(language, "database_failed", nil))
		return 1
	}
	defer func() { _ = db.Close() }()
	if action == "list" {
		tokens, err := db.ListAllTokens()
		if err != nil {
			fmt.Fprintln(os.Stderr, tokenMaintenanceText(language, "operation_failed", nil))
			return 1
		}
		if err := writeTokenInventory(os.Stdout, tokens, time.Now().UTC(), language); err != nil {
			return 1
		}
		return 0
	}
	prefix := strings.TrimSpace(positionals[0])
	if prefix == "" {
		fmt.Fprintln(os.Stderr, tokenMaintenanceText(language, "prefix_required", nil))
		return 2
	}
	token, err := db.TokenByPrefix(prefix)
	if err != nil {
		fmt.Fprintln(os.Stderr, tokenMaintenanceText(language, "token_not_found", nil))
		return 1
	}
	if token.Kind == "primary" {
		owner, err := db.OwnerDataByTokenPrefix(prefix)
		if err != nil {
			fmt.Fprintln(os.Stderr, tokenMaintenanceText(language, "owner_not_found", nil))
			return 1
		}
		resourceCount, err := db.CountResources()
		if err != nil {
			fmt.Fprintln(os.Stderr, tokenMaintenanceText(language, "operation_failed", nil))
			return 1
		}
		fmt.Fprintln(os.Stderr, tokenMaintenanceText(language, "primary_summary", map[string]string{"owner": owner.ID, "tokens": i18n.FormatInteger(len(owner.Tokens), language), "resources": i18n.FormatInteger(resourceCount, language)}))
		if !yes && !confirmTokenValue(tokenMaintenanceText(language, "primary_prompt", map[string]string{"owner": owner.ID}), owner.ID) {
			fmt.Fprintln(os.Stderr, tokenMaintenanceText(language, "cancelled", nil))
			return 1
		}
		_, _, err = db.DeleteOwnerData(owner.ID)
		if err != nil {
			fmt.Fprintln(os.Stderr, tokenMaintenanceText(language, "operation_failed", nil))
			return 1
		}
		details, _ := json.Marshal(map[string]any{"scope": "owner", "tokens": len(owner.Tokens), "resources": resourceCount, "source": "cli"})
		if err := db.LogAudit(store.AuditEvent{Level: "info", Category: "auth", Action: "token.revoked", Source: "cli", ActorType: "operator", TargetType: "owner", TargetID: owner.ID, Details: string(details), Success: true}); err != nil {
			fmt.Fprintln(os.Stderr, tokenMaintenanceText(language, "audit_failed_after_delete", nil))
			return 1
		}
		fmt.Println(tokenMaintenanceText(language, "primary_deleted", map[string]string{"owner": owner.ID, "tokens": i18n.FormatInteger(len(owner.Tokens), language), "resources": i18n.FormatInteger(resourceCount, language)}))
		return 0
	}
	if token.Kind != "linked" {
		fmt.Fprintln(os.Stderr, tokenMaintenanceText(language, "unsupported_kind", nil))
		return 1
	}
	if !yes && !confirmTokenValue(tokenMaintenanceText(language, "linked_prompt", map[string]string{"prefix": token.Prefix}), token.Prefix) {
		fmt.Fprintln(os.Stderr, tokenMaintenanceText(language, "cancelled", nil))
		return 1
	}
	if err := db.RevokeLinkedTokenWithAudit(token.OwnerID, token.ID, time.Now().UTC(), store.AuditMetadata{Source: "cli", ActorType: "operator"}); err != nil {
		fmt.Fprintln(os.Stderr, tokenMaintenanceText(language, "operation_failed", nil))
		return 1
	}
	if _, err := fmt.Fprintln(os.Stdout, tokenMaintenanceText(language, "linked_revoked", map[string]string{"prefix": token.Prefix})); err != nil {
		return 1
	}
	return 0
}

func tokenStatus(token store.APIToken, now time.Time) string {
	if token.RevokedAt.Valid {
		return "revoked"
	}
	if token.ExpiresAt.Valid && token.ExpiresAt.Int64 <= now.Unix() {
		return "expired"
	}
	return "active"
}

func writeTokenInventory(writer io.Writer, tokens []store.APIToken, now time.Time, language string) error {
	if _, err := fmt.Fprintln(writer, tokenMaintenanceText(language, "inventory_header", nil)); err != nil {
		return err
	}
	for _, token := range tokens {
		lastUsed := tokenMaintenanceText(language, "never", nil)
		if token.LastUsedAt.Valid {
			lastUsed = maintenanceTimestamp(time.Unix(token.LastUsedAt.Int64, 0).UTC().Format(time.RFC3339), language)
		}
		name := token.Name
		if name == "" {
			name = "-"
		}
		kind := tokenMaintenanceText(language, "kind_"+token.Kind, nil)
		status := tokenMaintenanceText(language, "status_"+tokenStatus(token, now), nil)
		created := maintenanceTimestamp(time.Unix(token.CreatedAt, 0).UTC().Format(time.RFC3339), language)
		if _, err := fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", token.Prefix, kind, token.OwnerID, name, created, lastUsed, status); err != nil {
			return err
		}
	}
	return nil
}

func confirmTokenValue(prompt, expected string) bool {
	fmt.Fprint(os.Stderr, prompt)
	answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && err != io.EOF {
		return false
	}
	return strings.TrimSpace(answer) == expected
}

func tokenMaintenanceText(language, key string, values map[string]string) string {
	return i18n.TranslateFormat(language, "cli.maintenance_token."+key, values)
}
