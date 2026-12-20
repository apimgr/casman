package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/secret"
	"github.com/apimgr/casman/src/server/securityreport"
)

type pgpRoundTripper func(*http.Request) (*http.Response, error)

func (roundTripper pgpRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTripper(request)
}

func TestPGPExportPublicCLIUsesAuthorizedOutput(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	securityDir := filepath.Join(configDir, "security")
	if err := os.MkdirAll(securityDir, 0o700); err != nil {
		t.Fatal(err)
	}
	publicKey := []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\npublic test key\n")
	if err := os.WriteFile(filepath.Join(securityDir, "pgp.pub.asc"), publicKey, 0o600); err != nil {
		t.Fatal(err)
	}
	appCfg := &config.Config{Paths: config.PathConfig{ConfigDir: configDir}}
	calls := 0
	output, status := capturePGPCLIOutput(t, func() int {
		return handleMaintenancePGPWithAuthorization(
			&CLIConfig{MaintenanceArgs: []string{"export", "public"}, Language: "en"},
			appCfg,
			func(gotConfigDir, language string) (bool, error) {
				calls++
				if gotConfigDir != configDir || language != "en" {
					t.Fatalf("authorization received config=%q language=%q", gotConfigDir, language)
				}
				return true, nil
			},
		)
	})
	if status != 0 || output != string(publicKey) || calls != 1 {
		t.Fatalf("authorized public export = status %d, calls %d, output %q", status, calls, output)
	}

	output, status = capturePGPCLIOutput(t, func() int {
		return handleMaintenancePGPWithAuthorization(
			&CLIConfig{MaintenanceArgs: []string{"export", "public"}, Language: "en"},
			appCfg,
			func(string, string) (bool, error) { return false, nil },
		)
	})
	if status == 0 || output != "" {
		t.Fatalf("unauthorized public export = status %d, output %q", status, output)
	}
}

func TestPGPMetadataFailureRemovesUncommittedKeypair(t *testing.T) {
	root := t.TempDir()
	publicPath := filepath.Join(root, "security", "pgp.pub.asc")
	privatePath := filepath.Join(root, "security", "pgp.priv.asc.enc")
	if err := os.MkdirAll(filepath.Dir(publicPath), 0o700); err != nil {
		t.Fatal(err)
	}
	for path, contents := range map[string]string{publicPath: "public key", privatePath: "encrypted private key"} {
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reports, _, err := securityreport.Open(filepath.Join(root, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := reports.Close(); err != nil {
		t.Fatal(err)
	}
	createdAt := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	if err := persistPGPMetadataOrRollback(reports, publicPath, privatePath, "FINGERPRINT", createdAt, nil); err == nil {
		t.Fatal("metadata write through a closed store succeeded")
	}
	for _, path := range []string{publicPath, privatePath} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("uncommitted key file %s remains: %v", path, err)
		}
	}
}

func TestPGPCLIGenerateRotateDeleteLifecycle(t *testing.T) {
	root := t.TempDir()
	appCfg := &config.Config{
		Paths: config.PathConfig{
			ConfigDir:   filepath.Join(root, "config"),
			DatabaseDir: filepath.Join(root, "data"),
			LogDir:      filepath.Join(root, "log"),
		},
	}
	for _, directory := range []string{appCfg.Paths.ConfigDir, appCfg.Paths.DatabaseDir, appCfg.Paths.LogDir} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	appCfg.Server.Branding.Title = "Project"
	appCfg.Server.Contact.Security.Email = "security@example.test"
	run := func(args ...string) (string, int) {
		t.Helper()
		return capturePGPCLIOutput(t, func() int {
			return handleMaintenancePGPWithCallbacks(
				&CLIConfig{MaintenanceArgs: args, Language: "en"}, appCfg,
				func(string, string) (bool, error) { return true, nil },
				func(string, bool, string, string) bool { return true },
				securityreport.PublishKey,
			)
		})
	}
	publicPath := filepath.Join(appCfg.Paths.ConfigDir, "security", "pgp.pub.asc")
	privatePath := filepath.Join(appCfg.Paths.ConfigDir, "security", "pgp.priv.asc.enc")
	output, status := run("generate")
	if status != 0 || !strings.Contains(output, "Generated project PGP key") {
		t.Fatalf("PGP generate = status %d, output %q", status, output)
	}
	oldPublic, err := os.ReadFile(publicPath)
	if err != nil {
		t.Fatalf("generated public key: %v", err)
	}
	if info, err := os.Stat(privatePath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("generated private key info = %v, stat error = %v", info, err)
	}
	store, _, err := openPGPStore(appCfg)
	if err != nil {
		t.Fatal(err)
	}
	oldFingerprint, err := store.PGPFingerprint()
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	output, status = run("rotate")
	if status != 0 || !strings.Contains(output, "Rotated project PGP key") {
		t.Fatalf("PGP rotate = status %d, output %q", status, output)
	}
	newPublic, err := os.ReadFile(publicPath)
	if err != nil {
		t.Fatalf("rotated public key: %v", err)
	}
	newFingerprint, err := securityreport.PublicKeyFingerprint(string(newPublic))
	if err != nil || newFingerprint == oldFingerprint {
		t.Fatalf("rotated fingerprint = %q, previous = %q, error = %v", newFingerprint, oldFingerprint, err)
	}
	if _, err := os.Stat(filepath.Join(appCfg.Paths.ConfigDir, "security", "pgp.priv.old.asc.enc")); err != nil {
		t.Fatalf("retired private key after rotation: %v", err)
	}
	if string(newPublic) == string(oldPublic) {
		t.Fatal("rotation retained the previous public key")
	}
	stagedSecretRotation := filepath.Join(appCfg.Paths.ConfigDir, "security", "pgp.priv.asc.enc.rotation.new")
	if err := os.WriteFile(stagedSecretRotation, []byte("staged key ciphertext"), 0o600); err != nil {
		t.Fatal(err)
	}

	output, status = run("delete")
	if status != 0 {
		t.Fatalf("PGP delete = status %d, output %q", status, output)
	}
	for _, path := range []string{
		publicPath,
		publicPath + ".sig",
		publicPath + ".new",
		publicPath + ".sig.new",
		privatePath,
		privatePath + ".new",
		filepath.Join(appCfg.Paths.ConfigDir, "security", "pgp.priv.old.asc.enc"),
		stagedSecretRotation,
	} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("deleted PGP key file %s remains: %v", path, err)
		}
	}
	store, _, err = openPGPStore(appCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if fingerprint, err := store.PGPFingerprint(); err != nil || fingerprint != newFingerprint {
		t.Errorf("revoked key fingerprint = %q, error = %v; want retained audit fingerprint %q", fingerprint, err, newFingerprint)
	}
}

func TestPGPCLIImportsPrivateKey(t *testing.T) {
	entity, err := openpgp.NewEntity("Project Security", "", "security@example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	var privateBinary bytes.Buffer
	if err := entity.SerializePrivate(&privateBinary, nil); err != nil {
		t.Fatal(err)
	}
	var armoredPrivate bytes.Buffer
	writer, err := armor.Encode(&armoredPrivate, openpgp.PrivateKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(writer, &privateBinary); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	appCfg := &config.Config{
		Paths: config.PathConfig{
			ConfigDir:   filepath.Join(root, "config"),
			DatabaseDir: filepath.Join(root, "data"),
			LogDir:      filepath.Join(root, "log"),
		},
	}
	for _, directory := range []string{appCfg.Paths.ConfigDir, appCfg.Paths.DatabaseDir, appCfg.Paths.LogDir} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	appCfg.Server.Contact.Security.Email = "security@example.test"
	importPath := filepath.Join(root, "import.asc")
	if err := os.WriteFile(importPath, armoredPrivate.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	output, status := capturePGPCLIOutput(t, func() int {
		return handleMaintenancePGPWithCallbacks(
			&CLIConfig{MaintenanceArgs: []string{"import", importPath}, Language: "en"}, appCfg,
			func(string, string) (bool, error) { return true, nil },
			func(string, bool, string, string) bool { return true },
			securityreport.PublishKey,
		)
	})
	if status != 0 || !strings.Contains(output, "Imported PGP key") {
		t.Fatalf("PGP import = status %d, output %q", status, output)
	}
	publicPath := filepath.Join(appCfg.Paths.ConfigDir, "security", "pgp.pub.asc")
	privatePath := filepath.Join(appCfg.Paths.ConfigDir, "security", "pgp.priv.asc.enc")
	if _, err := os.Stat(publicPath); err != nil {
		t.Fatalf("imported public key: %v", err)
	}
	if info, err := os.Stat(privatePath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("imported private key info = %v, stat error = %v", info, err)
	}
}

func TestPGPCLIPublishesPublicKey(t *testing.T) {
	root := t.TempDir()
	appCfg := &config.Config{
		Paths: config.PathConfig{
			ConfigDir:   filepath.Join(root, "config"),
			DatabaseDir: filepath.Join(root, "data"),
			LogDir:      filepath.Join(root, "log"),
		},
	}
	for _, directory := range []string{appCfg.Paths.ConfigDir, appCfg.Paths.DatabaseDir, appCfg.Paths.LogDir} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	appCfg.Server.Branding.Title = "Project"
	appCfg.Server.Contact.Security.Email = "security@example.test"
	generate := func() int {
		return handleMaintenancePGPWithCallbacks(
			&CLIConfig{MaintenanceArgs: []string{"generate"}, Language: "en"}, appCfg,
			func(string, string) (bool, error) { return true, nil },
			func(string, bool, string, string) bool { return true },
			securityreport.PublishKey,
		)
	}
	if _, status := capturePGPCLIOutput(t, generate); status != 0 {
		t.Fatalf("PGP generate status = %d", status)
	}
	publicPath := filepath.Join(appCfg.Paths.ConfigDir, "security", "pgp.pub.asc")
	public, err := os.ReadFile(publicPath)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := securityreport.PublicKeyFingerprint(string(public))
	if err != nil {
		t.Fatal(err)
	}
	hosts := []string{"keys.openpgp.org"}
	appCfg.Web.Security.Keyservers = hosts
	called := false
	publish := func(configDir string, configuredHosts []string, armored []byte, gotFingerprint string, now time.Time) error {
		if configDir != appCfg.Paths.ConfigDir || len(configuredHosts) != 1 || configuredHosts[0] != hosts[0] || string(armored) != string(public) || gotFingerprint != fingerprint || now.IsZero() {
			t.Fatalf("publish arguments = %q, %v, fingerprint %q, timestamp %v", configDir, configuredHosts, gotFingerprint, now)
		}
		called = true
		return securityreport.PublishKeyWithClient(configDir, configuredHosts, armored, gotFingerprint, now, &http.Client{
			Transport: pgpRoundTripper(func(request *http.Request) (*http.Response, error) {
				if request.Method != http.MethodPost || request.URL.Host != "keys.openpgp.org" || request.URL.Path != "/vks/v1/upload" || request.Header.Get("Content-Type") != "application/json" {
					t.Errorf("keyserver request = %s %s content-type %q", request.Method, request.URL, request.Header.Get("Content-Type"))
				}
				body, err := io.ReadAll(request.Body)
				if err != nil {
					return nil, err
				}
				var payload map[string]string
				if err := json.Unmarshal(body, &payload); err != nil || payload["keytext"] != string(public) {
					t.Errorf("keyserver payload keytext mismatch: error = %v", err)
				}
				confirmation, err := json.Marshal(map[string]string{"key_fpr": fingerprint, "status": "ok"})
				if err != nil {
					return nil, err
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(confirmation))), Request: request}, nil
			}),
		})
	}
	output, status := capturePGPCLIOutput(t, func() int {
		return handleMaintenancePGPWithCallbacks(
			&CLIConfig{MaintenanceArgs: []string{"publish"}, Language: "en"}, appCfg,
			func(string, string) (bool, error) { return true, nil },
			func(string, bool, string, string) bool { return true },
			publish,
		)
	})
	if status != 0 || output != "" || !called {
		t.Fatalf("PGP publish = status %d, output %q, called %t", status, output, called)
	}
	store, _, err := openPGPStore(appCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	metadata, err := store.GetPGPKeyMetadata()
	if err != nil {
		t.Fatal(err)
	}
	if len(metadata.KeyserversPublished) != 1 || metadata.KeyserversPublished[0].Host != hosts[0] {
		t.Fatalf("published keyservers = %#v", metadata.KeyserversPublished)
	}
}

func TestPGPImportIdentityMismatchRequiresExplicitOverride(t *testing.T) {
	tests := []struct {
		name        string
		identities  []string
		expected    string
		confirm     bool
		wantAllowed bool
		wantPrompts int
	}{
		{name: "matching identity", identities: []string{"Project Security <security@example.test>"}, expected: "security@example.test", wantAllowed: true},
		{name: "matching secondary identity", identities: []string{"Project Security <other@example.test>", "Project Security <security@example.test>"}, expected: "security@example.test", wantAllowed: true},
		{name: "no expected email", identities: []string{"Project Security <other@example.test>"}, wantAllowed: true},
		{name: "mismatch rejected", identities: []string{"Project Security <other@example.test>"}, expected: "security@example.test", wantPrompts: 1},
		{name: "mismatch explicitly accepted", identities: []string{"Project Security <other@example.test>"}, expected: "security@example.test", confirm: true, wantAllowed: true, wantPrompts: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			prompts := 0
			got := confirmPGPImportIdentity(test.identities, test.expected, true, "/config", "en", func(phrase string, root bool, configDir, language string) bool {
				prompts++
				if phrase != "IMPORT MISMATCHED PGP KEY" || !root || configDir != "/config" || language != "en" {
					t.Fatalf("mismatch confirmation = phrase %q root %t config %q language %q", phrase, root, configDir, language)
				}
				return test.confirm
			})
			if got != test.wantAllowed || prompts != test.wantPrompts {
				t.Fatalf("identity confirmation = %t with %d prompts, want %t with %d", got, prompts, test.wantAllowed, test.wantPrompts)
			}
		})
	}
}

func TestPGPPrivateExportReauthorizesAndAudits(t *testing.T) {
	root := t.TempDir()
	appCfg := &config.Config{Paths: config.PathConfig{
		ConfigDir: filepath.Join(root, "config"), DatabaseDir: filepath.Join(root, "data"),
		LogDir: filepath.Join(root, "log"),
	}}
	for _, directory := range []string{appCfg.Paths.DatabaseDir, appCfg.Paths.LogDir} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_, operatorToken, _, err := secret.LoadOrCreateWithOperator(appCfg.Paths.ConfigDir)
	if err != nil {
		t.Fatal(err)
	}
	pgpStore, installationSecret, err := openPGPStore(appCfg)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, _, err := securityreport.GenerateKeypair(appCfg.Paths.ConfigDir, "Project Security", "security@example.test", installationSecret)
	if closeErr := pgpStore.Close(); closeErr != nil {
		t.Fatalf("close PGP store: %v", closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if publicKey == "" {
		t.Fatal("generated public key is empty")
	}

	outputPath := filepath.Join(root, "private.asc")
	input := bufio.NewReader(strings.NewReader("rotate signing key\nEXPORT PGP PRIVATE KEY\n"))
	confirm := func(phrase string, root bool, configDir, language string, reader *bufio.Reader) bool {
		if phrase != "EXPORT PGP PRIVATE KEY" || root || configDir != appCfg.Paths.ConfigDir || language != "en" {
			t.Fatalf("private export confirmation = phrase %q root %t config %q language %q", phrase, root, configDir, language)
		}
		return confirmMaintenanceOperationWithInput(phrase, root, configDir, language, reader, func(gotConfigDir, gotLanguage string) (bool, error) {
			return promptOperatorTokenWithReader(gotConfigDir, gotLanguage, func() ([]byte, error) {
				return []byte(operatorToken), nil
			})
		})
	}
	output, status := capturePGPCLIOutput(t, func() int {
		return exportPGPPrivateWithInput(
			appCfg,
			filepath.Join(appCfg.Paths.ConfigDir, "security", "pgp.priv.asc.enc"),
			outputPath, false, "en", input, confirm,
		)
	})
	if status != 0 || output != "" {
		t.Fatalf("token-authorized private export = status %d, output %q", status, output)
	}
	privateKey, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(privateKey), "-----BEGIN PGP PRIVATE KEY BLOCK-----") {
		t.Fatal("private export is not ASCII-armored PGP material")
	}
	info, err := os.Stat(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("private export permissions = %04o, want 0600", info.Mode().Perm())
	}
	if strings.Contains(output, string(privateKey)) {
		t.Fatal("private key was written to command output")
	}
	auditData, err := os.ReadFile(appCfg.AuditLogPath())
	if err != nil {
		t.Fatal(err)
	}
	var auditEntry map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(auditData)), "\n") {
		candidate := map[string]any{}
		if err := json.Unmarshal([]byte(line), &candidate); err == nil && candidate["event"] == "security.private_key_exported" {
			auditEntry = candidate
		}
	}
	if auditEntry == nil {
		t.Fatalf("private export audit event is missing: %s", auditData)
	}
	actor, _ := auditEntry["actor"].(map[string]any)
	if actor["type"] != "operator" || actor["ip"] != nil {
		t.Fatalf("private export audit actor = %#v, want operator with no IP", actor)
	}
	details, _ := auditEntry["details"].(map[string]any)
	if details["reason"] != "rotate signing key" || details["operator"] == "" {
		t.Fatalf("private export audit details = %#v", details)
	}

	secondOutputPath := filepath.Join(root, "second-private.asc")
	confirmCalls := 0
	_, status = capturePGPCLIOutput(t, func() int {
		return exportPGPPrivateWithInput(
			appCfg,
			filepath.Join(appCfg.Paths.ConfigDir, "security", "pgp.priv.asc.enc"),
			secondOutputPath, false, "en", bufio.NewReader(strings.NewReader("another reason\nEXPORT PGP PRIVATE KEY\n")),
			func(string, bool, string, string, *bufio.Reader) bool {
				confirmCalls++
				return true
			},
		)
	})
	if status == 0 || confirmCalls != 0 {
		t.Fatalf("second private export = status %d after %d confirmation calls; want rate-limit rejection before confirmation", status, confirmCalls)
	}
	if _, err := os.Stat(secondOutputPath); !os.IsNotExist(err) {
		t.Fatalf("rate-limited private export created a file: %v", err)
	}
}

func TestPGPPrivateExportSerializesConcurrentAttempts(t *testing.T) {
	root := t.TempDir()
	appCfg := &config.Config{Paths: config.PathConfig{
		ConfigDir: filepath.Join(root, "config"), DatabaseDir: filepath.Join(root, "data"),
		LogDir: filepath.Join(root, "log"),
	}}
	for _, directory := range []string{appCfg.Paths.DatabaseDir, appCfg.Paths.LogDir} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	pgpStore, installationSecret, err := openPGPStore(appCfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := securityreport.GenerateKeypair(appCfg.Paths.ConfigDir, "Project Security", "security@example.test", installationSecret); err != nil {
		t.Fatal(err)
	}
	if err := pgpStore.Close(); err != nil {
		t.Fatal(err)
	}

	privatePath := filepath.Join(appCfg.Paths.ConfigDir, "security", "pgp.priv.asc.enc")
	firstConfirmed := make(chan struct{})
	releaseFirst := make(chan struct{})
	firstDone := make(chan int, 1)
	go func() {
		firstDone <- exportPGPPrivateWithInput(
			appCfg, privatePath, filepath.Join(root, "first-private.asc"), true, "en",
			bufio.NewReader(strings.NewReader("first export\n")),
			func(string, bool, string, string, *bufio.Reader) bool {
				close(firstConfirmed)
				<-releaseFirst
				return true
			},
		)
	}()
	select {
	case <-firstConfirmed:
	case <-time.After(5 * time.Second):
		close(releaseFirst)
		t.Fatal("first export did not reach confirmation")
	}

	secondConfirmed := make(chan struct{}, 1)
	secondStarted := make(chan struct{})
	secondDone := make(chan int, 1)
	go func() {
		close(secondStarted)
		secondDone <- exportPGPPrivateWithInput(
			appCfg, privatePath, filepath.Join(root, "second-private.asc"), true, "en",
			bufio.NewReader(strings.NewReader("second export\n")),
			func(string, bool, string, string, *bufio.Reader) bool {
				secondConfirmed <- struct{}{}
				return true
			},
		)
	}()
	<-secondStarted
	select {
	case <-secondConfirmed:
		close(releaseFirst)
		<-firstDone
		<-secondDone
		t.Fatal("concurrent export reached confirmation before the first export recorded its rate state")
	case <-time.After(200 * time.Millisecond):
	}
	close(releaseFirst)
	if status := <-firstDone; status != 0 {
		t.Fatalf("first concurrent export status = %d, want 0", status)
	}
	if status := <-secondDone; status == 0 {
		t.Fatal("second concurrent export was not rate limited")
	}
	select {
	case <-secondConfirmed:
		t.Fatal("rate-limited concurrent export reached confirmation")
	default:
	}
}

func TestMaintenanceConfirmationRequiresPhraseAndOperatorToken(t *testing.T) {
	configDir := t.TempDir()
	_, token, _, err := secret.LoadOrCreateWithOperator(configDir)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name           string
		input          string
		provided       string
		wantAuthorized bool
		wantPrompts    int
	}{
		{name: "wrong phrase", input: "DELETE PGP KEY\n", provided: token, wantPrompts: 0},
		{name: "wrong token", input: "EXPORT PGP PRIVATE KEY\n", provided: "wrong", wantPrompts: 1},
		{name: "valid token", input: "EXPORT PGP PRIVATE KEY\n", provided: token, wantAuthorized: true, wantPrompts: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			prompts := 0
			reader := bufio.NewReader(strings.NewReader(test.input))
			got := confirmMaintenanceOperationWithInput("EXPORT PGP PRIVATE KEY", false, configDir, "en", reader, func(gotConfigDir, language string) (bool, error) {
				prompts++
				return promptOperatorTokenWithReader(gotConfigDir, language, func() ([]byte, error) {
					return []byte(test.provided), nil
				})
			})
			if got != test.wantAuthorized || prompts != test.wantPrompts {
				t.Fatalf("confirmation = %t with %d token prompts, want %t with %d", got, prompts, test.wantAuthorized, test.wantPrompts)
			}
		})
	}
}

func capturePGPCLIOutput(t *testing.T, run func() int) (string, int) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdout
	os.Stdout = writer
	status := run()
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = previous
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	return string(output), status
}

func TestMaintenanceTimestampUsesLocalizedDisplayFormat(t *testing.T) {
	value := "2026-01-05T14:03:07Z"
	for _, locale := range i18n.Languages() {
		t.Run(locale.Code, func(t *testing.T) {
			formatted := maintenanceTimestamp(value, locale.Code)
			if formatted == value || formatted == "" {
				t.Fatalf("timestamp was not formatted for display: %q", formatted)
			}
			parsed, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				t.Fatal(err)
			}
			if want := i18n.FormatTimeInZone(parsed, locale.Code, time.Local.String()); formatted != want {
				t.Fatalf("timestamp = %q, want local-zone format %q", formatted, want)
			}
		})
	}
	if formatted := maintenanceTimestamp("invalid", "en"); formatted != "—" {
		t.Fatalf("invalid timestamp = %q, want em dash", formatted)
	}
}

func TestSecurityMaintenanceListAndShowNeverPrintEncryptedBody(t *testing.T) {
	if !isRootOperator() {
		t.Skip("maintenance command integration test requires root authorization")
	}
	appCfg, trackingID, body := seedSecurityMaintenanceReport(t)
	for _, action := range [][]string{{"list"}, {"show", trackingID}} {
		output, status := captureSecurityMaintenanceOutput(t, appCfg, action...)
		if status != 0 {
			t.Fatalf("security maintenance %v exit code = %d; output: %s", action, status, output)
		}
		if strings.Contains(output, string(body)) || strings.Contains(output, "encrypted report body") {
			t.Fatalf("security maintenance %v exposed report content: %q", action, output)
		}
		if action[0] == "list" {
			fields := strings.Split(strings.TrimSpace(output), "\t")
			if len(fields) != 6 || fields[0] != trackingID {
				t.Fatalf("list output fields = %#v, want six safe columns for %s", fields, trackingID)
			}
		} else if !strings.Contains(output, "operator comment") || !strings.Contains(output, "2099-12-31") {
			t.Fatalf("show output omitted safe report metadata: %q", output)
		}
	}
}

func TestSecurityMaintenanceAuthorizesBeforeOpeningStorage(t *testing.T) {
	root := t.TempDir()
	databaseDir := filepath.Join(root, "data")
	appCfg := &config.Config{Paths: config.PathConfig{
		ConfigDir: filepath.Join(root, "config"), DatabaseDir: databaseDir,
	}}
	authorized := false
	status := handleMaintenanceSecurityWithAuthorization(
		&CLIConfig{MaintenanceArgs: []string{"list"}, Language: "en"}, appCfg,
		func(configDir, language string) (bool, error) {
			if configDir != appCfg.Paths.ConfigDir || language != "en" {
				t.Fatalf("authorization received config=%q language=%q", configDir, language)
			}
			return authorized, nil
		},
	)
	if status == 0 {
		t.Fatal("unauthorized security maintenance command succeeded")
	}
	if _, err := os.Stat(filepath.Join(databaseDir, "server.db")); !os.IsNotExist(err) {
		t.Fatalf("database opened before authorization; stat error = %v", err)
	}
}

func TestSecurityMaintenanceExportWritesOnlyProtectedCiphertext(t *testing.T) {
	if !isRootOperator() {
		t.Skip("maintenance command integration test requires root authorization")
	}
	appCfg, trackingID, ciphertext := seedSecurityMaintenanceReport(t)
	outputPath := filepath.Join(t.TempDir(), "report.asc")
	output, status := captureSecurityMaintenanceOutput(t, appCfg, "export", trackingID, "--output", outputPath)
	if status != 0 {
		t.Fatalf("security maintenance export exit code = %d; output: %s", status, output)
	}
	got, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(ciphertext) || strings.Contains(string(got), "encrypted report body") {
		t.Fatalf("exported bytes differ from ciphertext or contain plaintext")
	}
	info, err := os.Stat(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("export permissions = %04o, want 0600", info.Mode().Perm())
	}
	audit, err := os.ReadFile(appCfg.AuditLogPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(audit), "security.report_exported") || !strings.Contains(string(audit), trackingID) || strings.Contains(string(audit), "encrypted report body") {
		t.Fatalf("export audit omitted ID/action or exposed content: %s", audit)
	}
}

func seedSecurityMaintenanceReport(t *testing.T) (*config.Config, string, []byte) {
	t.Helper()
	root := t.TempDir()
	appCfg := &config.Config{Paths: config.PathConfig{
		ConfigDir:   filepath.Join(root, "config"),
		DatabaseDir: filepath.Join(root, "data"),
		LogDir:      filepath.Join(root, "log"),
	}}
	if err := os.MkdirAll(appCfg.Paths.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(appCfg.Paths.DatabaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(appCfg.Paths.LogDir, 0o700); err != nil {
		t.Fatal(err)
	}
	trackingID := "sec_0123456789abcdef"
	vault, err := secret.NewVault(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("encrypted report body")
	ciphertext, err := vault.Encrypt(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	reports, _, err := openPGPStore(appCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := reports.Save(securityreport.Report{
		TrackingID: trackingID, Severity: "high", Component: "component",
		Body: ciphertext, BodyAlgorithm: "aes-256-gcm",
	}); err != nil {
		_ = reports.Close()
		t.Fatal(err)
	}
	if err := reports.Update(trackingID, "triaged", "operator comment", "2099-12-31", "", "", time.Now().UTC()); err != nil {
		_ = reports.Close()
		t.Fatal(err)
	}
	if err := reports.Close(); err != nil {
		t.Fatal(err)
	}
	return appCfg, trackingID, ciphertext
}

func captureSecurityMaintenanceOutput(t *testing.T, appCfg *config.Config, args ...string) (string, int) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdout
	os.Stdout = writer
	status := handleMaintenanceSecurity(&CLIConfig{MaintenanceArgs: args, Language: "en"}, appCfg)
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = previous
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	return string(output), status
}
