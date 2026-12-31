package server

import (
	"bytes"
	"log"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/config"
)

func TestWarnIgnoredUserAuditGroup(t *testing.T) {
	var output bytes.Buffer
	previousWriter := log.Writer()
	previousFlags := log.Flags()
	log.SetOutput(&output)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
	})

	warnIgnoredUserAuditGroup(true)
	if !strings.Contains(output.String(), "logging.audit_log.group is ignored in user mode") {
		t.Fatalf("user-mode warning = %q", output.String())
	}
	output.Reset()
	warnIgnoredUserAuditGroup(false)
	if output.Len() != 0 {
		t.Fatalf("system-mode warning output = %q, want empty", output.String())
	}
}

func TestEnforceAuditGroupMode(t *testing.T) {
	var output bytes.Buffer
	previousWriter := log.Writer()
	previousFlags := log.Flags()
	log.SetOutput(&output)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
	})

	userConfig := &config.Config{}
	userConfig.Server.Logs.Audit.Group = "operators"
	enforceAuditGroupMode(userConfig, false)
	if userConfig.Server.Logs.Audit.Group != "" {
		t.Fatalf("user-mode audit group = %q, want empty", userConfig.Server.Logs.Audit.Group)
	}
	if strings.Count(output.String(), "logging.audit_log.group is ignored in user mode") != 1 {
		t.Fatalf("user-mode audit warning = %q", output.String())
	}

	output.Reset()
	systemConfig := &config.Config{}
	systemConfig.Server.Logs.Audit.Group = "operators"
	enforceAuditGroupMode(systemConfig, true)
	if systemConfig.Server.Logs.Audit.Group != "operators" {
		t.Fatalf("system-mode audit group = %q, want operators", systemConfig.Server.Logs.Audit.Group)
	}
	if output.Len() != 0 {
		t.Fatalf("system-mode warning = %q, want empty", output.String())
	}
}
