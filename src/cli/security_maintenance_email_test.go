package cli

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/securityreport"
)

func TestSecurityStatusNoticeUsesStoredLanguageAndExcludesComments(t *testing.T) {
	appCfg := &config.Config{Paths: config.PathConfig{ConfigDir: t.TempDir()}}
	comment := "private operator comment must not be mailed"
	subject, body, err := renderSecurityStatusNotice(appCfg, "example.test", "fr", securityreport.Summary{
		TrackingID: "sec_0123456789abcdef", Status: "triaged", Comment: comment, DisclosureDate: "2099-12-31",
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(subject, "Statut du signalement") || !strings.Contains(body, "sec_0123456789abcdef") || !strings.Contains(body, "triaged") {
		t.Fatalf("status notice was not rendered in French with its tracking data: subject=%q body=%q", subject, body)
	}
	if strings.Contains(body, comment) || strings.Contains(body, "2099-12-31") {
		t.Fatalf("status notice exposed operator-only data: %q", body)
	}
}

func TestSecurityCVENoticeContainsOnlyAssignmentMetadata(t *testing.T) {
	appCfg := &config.Config{Paths: config.PathConfig{ConfigDir: t.TempDir()}}
	comment := "private operator comment must not be mailed"
	subject, body, err := renderSecurityStatusNotice(appCfg, "example.test", "en", securityreport.Summary{
		TrackingID: "sec_0123456789abcdef", Status: "confirmed", CVEID: "CVE-2026-12345", Comment: comment, DisclosureDate: "2099-12-31",
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(subject, "CVE Assigned") || !strings.Contains(body, "sec_0123456789abcdef") || !strings.Contains(body, "confirmed") || !strings.Contains(body, "CVE-2026-12345") {
		t.Fatalf("CVE notice omitted assignment metadata: subject=%q body=%q", subject, body)
	}
	if strings.Contains(body, comment) || strings.Contains(body, "2099-12-31") {
		t.Fatalf("CVE notice exposed operator-only data: %q", body)
	}
}

func TestParseSecurityUpdateOptionsValidatesCVEArgument(t *testing.T) {
	options, err := parseSecurityUpdateOptions([]string{"--status", "confirmed", "--cve", "CVE-2026-12345"}, "en")
	if err != nil || options["status"] != "confirmed" || options["cve"] != "CVE-2026-12345" {
		t.Fatalf("parsed security update options = %#v, %v", options, err)
	}
	for _, args := range [][]string{
		{"--cve"},
		{"--cve", "CVE-2026-123"},
		{"--cve", "cve-2026-12345"},
		{"--unknown", "value"},
	} {
		if options, err := parseSecurityUpdateOptions(args, "en"); err == nil {
			t.Errorf("accepted invalid options %q: %#v", args, options)
		}
	}
	if _, err := parseSecurityUpdateOptions([]string{"unexpected"}, "es"); err == nil || !strings.Contains(err.Error(), "Argumento inesperado") {
		t.Fatalf("Spanish unexpected-argument error = %v", err)
	}
}

func TestResearcherStatusNoticeIsEncryptedWhenPublicKeyWasSubmitted(t *testing.T) {
	entity, err := openpgp.NewEntity("Researcher", "", "researcher@example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	var publicBinary bytes.Buffer
	if err := entity.Serialize(&publicBinary); err != nil {
		t.Fatal(err)
	}
	var public bytes.Buffer
	publicWriter, err := armor.Encode(&public, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(publicWriter, &publicBinary); err != nil {
		t.Fatal(err)
	}
	if err := publicWriter.Close(); err != nil {
		t.Fatal(err)
	}
	subject, body, err := encryptResearcherStatusNotice("Status changed", "tracking ID and triaged", public.String())
	if err != nil {
		t.Fatal(err)
	}
	if subject != "[casman security] Encrypted status update" || !strings.Contains(body, "-----BEGIN PGP MESSAGE-----") {
		t.Fatalf("encrypted status notice headers = %q, %q", subject, body)
	}
	if strings.Contains(body, "tracking ID and triaged") || strings.Contains(body, "Status changed") {
		t.Fatal("encrypted status notice contains plaintext status data")
	}
	var privateBinary bytes.Buffer
	if err := entity.SerializePrivate(&privateBinary, nil); err != nil {
		t.Fatal(err)
	}
	var private bytes.Buffer
	privateWriter, err := armor.Encode(&private, openpgp.PrivateKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(privateWriter, &privateBinary); err != nil {
		t.Fatal(err)
	}
	if err := privateWriter.Close(); err != nil {
		t.Fatal(err)
	}
	plaintext, err := securityreport.DecryptArmored(private.Bytes(), []byte(body))
	if err != nil || string(plaintext) != "Status changed\r\n\r\ntracking ID and triaged" {
		t.Fatalf("decrypt encrypted status notice = %q, %v", plaintext, err)
	}
}
