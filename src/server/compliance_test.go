package server

import (
	"testing"

	"github.com/apimgr/casman/src/config"
)

func TestComplianceStandardChangesEmitOneAuditEventPerSetting(t *testing.T) {
	events := complianceConfigAuditEvents(config.ComplianceConfig{GDPR: true, HIPAA: true}, config.ComplianceConfig{GDPR: true, CCPA: true})
	if len(events) != 2 {
		t.Fatalf("compliance events = %#v, want two changed standards", events)
	}
	want := map[string]bool{"compliance.standard_disabled": false, "compliance.standard_enabled": false}
	for _, event := range events {
		if _, ok := want[event.Action]; !ok {
			t.Errorf("unexpected action %q", event.Action)
		}
		want[event.Action] = true
	}
	for action, found := range want {
		if !found {
			t.Errorf("missing action %q", action)
		}
	}
}
