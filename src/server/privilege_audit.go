package server

import (
	"log"
	"strings"

	"github.com/apimgr/casman/src/config"
)

func warnIgnoredUserAuditGroup(userMode bool) {
	if userMode {
		log.Printf("WARNING: logging.audit_log.group is ignored in user mode; audit log permissions remain private")
	}
}

func enforceAuditGroupMode(cfg *config.Config, systemMode bool) {
	if cfg == nil || strings.TrimSpace(cfg.Server.Logs.Audit.Group) == "" || systemMode {
		return
	}
	warnIgnoredUserAuditGroup(true)
	cfg.Server.Logs.Audit.Group = ""
}
