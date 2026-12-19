package store

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOpenAuditLogWithModeUsesReadOnlyGroupMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	if _, err := OpenAuditLogWithMode(path, 0o640); err != nil {
		t.Fatalf("open group-readable audit log: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("audit log mode = %04o, want 0640", info.Mode().Perm())
	}
}

func TestOpenAuditLogWithModeRejectsOtherPermissions(t *testing.T) {
	if _, err := OpenAuditLogWithMode(filepath.Join(t.TempDir(), "audit.log"), 0o644); err == nil {
		t.Fatal("world-readable audit log mode was accepted")
	}
}

func TestRemoteDegradedUsesCanonicalAuditEvent(t *testing.T) {
	db := newTestDB(t)
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	if err := db.SetAuditLog(auditPath); err != nil {
		t.Fatal(err)
	}
	db.remote = true
	db.cache = &remoteSQLiteCache{readConn: db.readConn, writeConn: db.writeConn, wake: make(chan struct{}, 1)}
	db.markRemoteDegraded("remote connection failed")
	content, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), `"event":"db.degraded"`) {
		t.Fatalf("audit log omitted canonical degraded event: %s", content)
	}
}

func TestAuditLogWritesChainedJSONL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	writer, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	first, err := writer.Append(AuditEvent{
		Level: "info", Category: "config", Action: "config.updated", ActorType: "operator", ActorID: "owner-1",
		ActorIP: "192.0.2.4", TargetType: "config", TargetID: "server.port", Details: `{"changed_keys":["server.port"]}`, Success: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := writer.Append(AuditEvent{Level: "warning", Category: "security", Action: "security.rate_limit_exceeded", ActorType: "anonymous", ActorID: "ignored", Success: false})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.ID) != 26 || len(second.ID) != 26 || first.ID == second.ID {
		t.Fatalf("audit IDs = %q and %q, want distinct 26-character ULIDs", first.ID, second.ID)
	}
	if first.Prev != auditZeroHash {
		t.Fatalf("first prev = %q, want zero hash", first.Prev)
	}
	if second.Prev == auditZeroHash {
		t.Fatal("second entry did not chain to the first")
	}
	if second.Actor.ID != "" || second.Severity != "warn" || second.Result != "failure" {
		t.Fatalf("normalized second entry = %#v", second)
	}

	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	lines := make([][]byte, 0, 2)
	for scanner.Scan() {
		lines = append(lines, append([]byte(nil), scanner.Bytes()...))
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 {
		t.Fatalf("audit line count = %d, want 2", len(lines))
	}
	var decoded AuditEntry
	if err := json.Unmarshal(lines[1], &decoded); err != nil {
		t.Fatalf("decode second line: %v", err)
	}
	digest := sha256.Sum256(lines[0])
	if decoded.Prev != hex.EncodeToString(digest[:]) {
		t.Fatalf("second prev = %q, want hash of first exact line", decoded.Prev)
	}
	if !strings.HasSuffix(string(lines[1]), "}") {
		t.Fatalf("audit line is not a JSON object: %s", lines[1])
	}
}

func TestVerifyAuditLogReportsEntryCountAndTampering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	writer, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"first", "second"} {
		if _, err := writer.Append(AuditEvent{Level: "info", Category: "system", Action: action, ActorType: "system", Success: true}); err != nil {
			t.Fatal(err)
		}
	}
	entries, brokenLine, err := VerifyAuditLog(path)
	if err != nil || entries != 2 || brokenLine != 0 {
		t.Fatalf("VerifyAuditLog() = (%d, %d, %v), want (2, 0, nil)", entries, brokenLine, err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	contents = []byte(strings.Replace(string(contents), `"event":"first"`, `"event":"changed"`, 1))
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	entries, brokenLine, err = VerifyAuditLog(path)
	if err != nil || entries != 2 || brokenLine != 2 {
		t.Fatalf("tampered VerifyAuditLog() = (%d, %d, %v), want (2, 2, nil)", entries, brokenLine, err)
	}
}

func TestAuditEntryUsesOnlySupportedTopLevelSources(t *testing.T) {
	entry, err := auditEntry(AuditEvent{Action: "mcp.read", Source: "mcp", Details: `{"source":"web"}`, Success: true}, auditZeroHash, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if entry.Source != "mcp" {
		t.Fatalf("source = %q, want explicit MCP source", entry.Source)
	}
	entry, err = auditEntry(AuditEvent{Action: "config.file_changed", Source: "config_file", Success: true}, auditZeroHash, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if entry.Source != "config_file" {
		t.Fatalf("source = %q, want config_file", entry.Source)
	}
	entry, err = auditEntry(AuditEvent{Action: "token.created", Details: `{"source":"owner"}`, Success: true}, auditZeroHash, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if entry.Source != "" {
		t.Fatalf("unsupported internal detail leaked into top-level source: %q", entry.Source)
	}
}

func TestAuditEntryOmitsIPForSystemActors(t *testing.T) {
	entry, err := auditEntry(AuditEvent{
		Action: "scheduler.task_failed", ActorType: "system", ActorIP: "192.0.2.4", UserAgent: "scheduler-agent", Success: false,
	}, auditZeroHash, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if entry.Actor.IP != "" {
		t.Fatalf("system actor IP = %q, want omitted", entry.Actor.IP)
	}
	if entry.Actor.UserAgent != "" {
		t.Fatalf("system actor user agent = %q, want omitted", entry.Actor.UserAgent)
	}
}

func TestAuditEntrySanitizesRequestUserAgent(t *testing.T) {
	entry, err := auditEntry(AuditEvent{
		Action: "token.revealed", ActorType: "owner", UserAgent: "Browser/1\r\nBearer secret-value", Success: true,
	}, auditZeroHash, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if entry.Actor.UserAgent != "Browser/1 [redacted]" {
		t.Fatalf("audit actor user agent = %q, want sanitized value", entry.Actor.UserAgent)
	}
}

func TestAuditEntryOmitsEmptyRequestUserAgent(t *testing.T) {
	entry, err := auditEntry(AuditEvent{
		Action: "token.revealed", ActorType: "owner", Success: true,
	}, auditZeroHash, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		t.Fatalf("marshal audit entry: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("decode audit entry: %v", err)
	}
	actor, ok := decoded["actor"].(map[string]any)
	if !ok {
		t.Fatalf("audit actor = %#v, want object", decoded["actor"])
	}
	if _, exists := actor["user_agent"]; exists {
		t.Fatalf("empty request user agent was included in actor: %#v", actor)
	}
	if _, exists := decoded["user_agent"]; exists {
		t.Fatalf("user agent was serialized at top level: %#v", decoded)
	}
}

func TestAuditEntryCapsRequestUserAgentAtUTF8Boundary(t *testing.T) {
	const maxUserAgentBytes = 256
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "ASCII is capped",
			input: strings.Repeat("a", maxUserAgentBytes+1),
			want:  strings.Repeat("a", maxUserAgentBytes),
		},
		{
			name:  "multibyte rune is not split",
			input: strings.Repeat("a", 255) + "é",
			want:  strings.Repeat("a", 255),
		},
		{
			name:  "controls are sanitized before capping",
			input: strings.Repeat("a", 127) + "\r\n" + strings.Repeat("é", 65),
			want:  strings.Repeat("a", 127) + " " + strings.Repeat("é", 64),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			entry, err := auditEntry(AuditEvent{
				Action: "token.revealed", ActorType: "owner", UserAgent: test.input, Success: true,
			}, auditZeroHash, time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			if got := len(entry.Actor.UserAgent); got > maxUserAgentBytes {
				t.Fatalf("audit user agent length = %d bytes, want at most %d", got, maxUserAgentBytes)
			}
			if entry.Actor.UserAgent != test.want {
				t.Fatalf("audit user agent length = %d bytes, want %d", len(entry.Actor.UserAgent), len(test.want))
			}
		})
	}
}

func TestAuditEntryRedactsSensitiveDetailFields(t *testing.T) {
	event := AuditEvent{
		Action: "config.file_changed",
		Details: `{"smtp_password":"mail-secret","contact_email":"person@example.com",` +
			`"nested":{"API_KEY":"api-secret","safe":"visible"},` +
			`"changed_keys":["server.security.encryption_key"],"token_prefix_sha256":"a1b2c3d4"}`,
		Success: true,
	}
	entry, err := auditEntry(event, auditZeroHash, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(entry.Details)
	if err != nil {
		t.Fatal(err)
	}
	for _, secretValue := range []string{"mail-secret", "person@example.com", "api-secret"} {
		if strings.Contains(string(encoded), secretValue) {
			t.Errorf("audit details exposed sensitive value %q: %s", secretValue, encoded)
		}
	}
	if !strings.Contains(string(encoded), `"smtp_password":"[redacted]"`) || !strings.Contains(string(encoded), `"contact_email":"[redacted]"`) || !strings.Contains(string(encoded), `"API_KEY":"[redacted]"`) {
		t.Fatalf("sensitive detail fields were not redacted: %s", encoded)
	}
	if !strings.Contains(string(encoded), "server.security.encryption_key") || !strings.Contains(string(encoded), "a1b2c3d4") || !strings.Contains(string(encoded), "visible") {
		t.Fatalf("safe audit metadata was unexpectedly removed: %s", encoded)
	}
}

func TestAuditEntryRedactsCredentialsEmbeddedInText(t *testing.T) {
	entry, err := auditEntry(AuditEvent{
		Action: "backup.failed", ActorType: "operator", ActorID: "operator@example.com",
		TargetType: "database", TargetID: "https://deploy:password@example.com/db?authToken=abc123",
		Details: `{"error":"request failed for https://deploy:password@example.com/db?authToken=abc123 with Bearer token_abcdefghijklmnopqrstuvwxyz123456","reason":"password=hunter2 key=enc:v1:c2VjcmV0 contact operator@example.com"}`,
		Success: false,
	}, auditZeroHash, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	for _, secretValue := range []string{
		"deploy:password", "authToken=abc123", "Bearer token_abcdefghijklmnopqrstuvwxyz123456",
		"password=hunter2", "enc:v1:c2VjcmV0", "operator@example.com",
	} {
		if strings.Contains(string(encoded), secretValue) {
			t.Errorf("audit entry exposed credential or email %q: %s", secretValue, encoded)
		}
	}
	if !strings.Contains(string(encoded), "request failed") || !strings.Contains(string(encoded), "database") {
		t.Fatalf("sanitizing text removed useful audit context: %s", encoded)
	}
}

func TestAuditEntryDoesNotPersistUnstructuredDetails(t *testing.T) {
	for _, details := range []string{`"password=mail-secret"`, `{"secret":"mail-secret"`} {
		entry, err := auditEntry(AuditEvent{Action: "security.test", Details: details, Success: false}, auditZeroHash, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(entry.Details)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(encoded), "mail-secret") {
			t.Errorf("unstructured audit details exposed a credential: %s", encoded)
		}
	}
}

func TestTokenCreationAuditKeepsRequestActorMetadata(t *testing.T) {
	db := newTestDB(t)
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	if err := db.SetAuditLog(auditPath); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Unix()
	owner := TokenOwner{ID: "owner-1", CreatedAt: now, Token: APIToken{
		ID: "token-1", OwnerID: "owner-1", Hash: "token-hash", Prefix: "own_abcdefgh",
		Last4: "abcd", Encrypted: "encrypted-token", CreatedAt: now,
	}}
	metadata := AuditMetadata{Source: "api", ActorType: "anonymous", ActorIP: "192.0.2.10", UserAgent: "casman-test-agent/1"}
	if err := db.CreateTokenOwnerWithAudit(owner, metadata); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(contents)), "\n")
	var entry AuditEntry
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Event != "token.created" || entry.Source != "api" || entry.Actor.Type != "anonymous" || entry.Actor.ID != "" || entry.Actor.IP != metadata.ActorIP || entry.Actor.UserAgent != metadata.UserAgent {
		t.Fatalf("token creation audit = %#v, want API anonymous request metadata", entry)
	}
}

func TestAuditLogDetectsTamperingAndContinues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	writer, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Append(AuditEvent{Level: "info", Category: "system", Action: "server.started", ActorType: "system", Success: true}); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	contents = []byte(strings.Replace(string(contents), `"prev":"`+auditZeroHash+`"`, `"prev":"1`+auditZeroHash[1:]+`"`, 1))
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	writer, err = OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	line, broken := writer.ChainIssue()
	if !broken || line != 1 {
		t.Fatalf("chain issue = (%d, %v), want (1, true)", line, broken)
	}
	if _, err := writer.Append(AuditEvent{Level: "critical", Category: "security", Action: "security.audit_chain_broken", ActorType: "system", Success: false}); err != nil {
		t.Fatalf("append after chain issue: %v", err)
	}
}

func TestAuditLogAppendReportsTailTamperingAndContinues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	writer, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Append(AuditEvent{Level: "info", Category: "system", Action: "server.started", ActorType: "system", Success: true}); err != nil {
		t.Fatal(err)
	}
	acceptedTail := writer.tailHash
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	contents = []byte(strings.Replace(string(contents), `"event":"server.started"`, `"event":"server.stopped"`, 1))
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Append(AuditEvent{Level: "info", Category: "system", Action: "server.ready", ActorType: "system", Success: true}); err != nil {
		t.Fatalf("Append() did not continue after recording tail tampering: %v", err)
	}
	if _, err := writer.Append(AuditEvent{Level: "info", Category: "system", Action: "server.continued", ActorType: "system", Success: true}); err != nil {
		t.Fatalf("Append() did not continue after the tampering alert: %v", err)
	}
	contents, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(contents)), "\n")
	if len(lines) != 4 {
		t.Fatalf("audit line count = %d, want original, alert and two appended events", len(lines))
	}
	var alert AuditEntry
	if err := json.Unmarshal([]byte(lines[1]), &alert); err != nil {
		t.Fatalf("decode chain alert: %v", err)
	}
	if alert.Event != "security.audit_chain_broken" || alert.Severity != "critical" || alert.Result != "failure" || alert.Prev != acceptedTail || alert.Details["reason"] != "tail_changed" {
		t.Fatalf("tail tampering alert = %#v", alert)
	}
	alerts := 0
	for _, line := range lines {
		var entry AuditEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("decode audit line: %v", err)
		}
		if entry.Event == "security.audit_chain_broken" {
			alerts++
		}
	}
	if alerts != 1 {
		t.Fatalf("chain alert count = %d, want exactly one", alerts)
	}
	issue, err := verifyAuditChain(path, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if issue == nil || issue.line != 2 {
		t.Fatalf("verifyAuditChain() issue = %#v, want mismatch at alert successor line 2", issue)
	}
}

func TestAuditLogRotationKeepsAnchorWhenArchivesAreDisabled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	writer, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Append(AuditEvent{Level: "info", Category: "system", Action: "server.started", ActorType: "system", Success: true}); err != nil {
		t.Fatal(err)
	}
	staleWriter, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lastLine := strings.TrimSuffix(string(contents), "\n")
	digest := sha256.Sum256([]byte(lastLine))
	expectedAnchor := hex.EncodeToString(digest[:])
	if err := writer.Rotate(time.Date(2026, time.November, 28, 0, 0, 0, 0, time.UTC), "none", false); err != nil {
		t.Fatalf("rotate audit log: %v", err)
	}
	anchor, err := os.ReadFile(filepath.Join(filepath.Dir(path), "audit.anchor"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(anchor)) != expectedAnchor {
		t.Fatalf("anchor = %q, want %q", strings.TrimSpace(string(anchor)), expectedAnchor)
	}
	if info, err := os.Stat(path); err != nil || info.Size() != 0 {
		t.Fatalf("new audit log stat = (%v, %v), want empty file", info, err)
	}
	entry, err := staleWriter.Append(AuditEvent{Level: "info", Category: "system", Action: "server.started", ActorType: "system", Success: true})
	if err != nil {
		t.Fatal(err)
	}
	if entry.Prev != expectedAnchor {
		t.Fatalf("first post-rotation prev = %q, want anchor %q", entry.Prev, expectedAnchor)
	}
	if line, broken := staleWriter.ChainIssue(); broken {
		t.Fatalf("valid anchored chain reported broken at line %d", line)
	}
}

func TestAuditLogAnchorUsesConfiguredFilenameStem(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "operator.audit.jsonl")
	writer, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Append(AuditEvent{Level: "info", Category: "system", Action: "server.started", ActorType: "system", Success: true}); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lastLine := strings.TrimSuffix(string(contents), "\n")
	digest := sha256.Sum256([]byte(lastLine))
	expectedAnchor := hex.EncodeToString(digest[:])
	if err := writer.Rotate(time.Date(2026, time.November, 28, 0, 0, 0, 0, time.UTC), "none", false); err != nil {
		t.Fatalf("rotate audit log: %v", err)
	}
	anchorPath := filepath.Join(dir, "operator.audit.anchor")
	anchor, err := os.ReadFile(anchorPath)
	if err != nil {
		t.Fatalf("read configured audit anchor: %v", err)
	}
	if strings.TrimSpace(string(anchor)) != expectedAnchor {
		t.Fatalf("anchor = %q, want %q", strings.TrimSpace(string(anchor)), expectedAnchor)
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.anchor")); !os.IsNotExist(err) {
		t.Fatalf("default audit anchor exists for custom filename: %v", err)
	}

	reopened, err := OpenAuditLog(path)
	if err != nil {
		t.Fatalf("reopen configured audit log: %v", err)
	}
	entry, err := reopened.Append(AuditEvent{Level: "info", Category: "system", Action: "server.started", ActorType: "system", Success: true})
	if err != nil {
		t.Fatalf("append after reopening: %v", err)
	}
	if entry.Prev != expectedAnchor {
		t.Fatalf("first post-rotation prev = %q, want anchor %q", entry.Prev, expectedAnchor)
	}
	if line, broken := reopened.ChainIssue(); broken {
		t.Fatalf("configured anchored chain reported broken at line %d", line)
	}
}

func TestAuditLogRotationKeepsConfiguredArchiveCount(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	writer, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 3; index++ {
		if _, err := writer.Append(AuditEvent{Level: "info", Category: "system", Action: "rotation.test", ActorType: "system", Success: true}); err != nil {
			t.Fatalf("append before rotation %d: %v", index, err)
		}
		at := time.Date(2026, time.November, 26+index, 0, 0, 0, 0, time.UTC)
		if err := writer.Rotate(at, "2", false); err != nil {
			t.Fatalf("rotation %d: %v", index, err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	archives := 0
	for _, entry := range entries {
		if isAuditArchive("audit.log", entry.Name()) {
			archives++
		}
	}
	if archives != 2 {
		t.Fatalf("retained audit archives = %d, want 2", archives)
	}
	if _, err := os.Stat(path + ".lock"); err != nil {
		t.Fatalf("audit lock file should not be pruned as an archive: %v", err)
	}
}

func TestAuditLogRotationPreservesGroupReadableMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	writer, err := OpenAuditLogWithMode(path, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Append(AuditEvent{Level: "info", Category: "system", Action: "rotation.test", ActorType: "system", Success: true}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Rotate(time.Date(2026, time.November, 30, 0, 0, 0, 0, time.UTC), "none", false); err != nil {
		t.Fatalf("rotate group-readable audit log: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("post-rotation audit mode = %04o, want 0640", info.Mode().Perm())
	}
}

func TestLogAuditUsesFileAsAuthorityAndMirrorsAuditID(t *testing.T) {
	db := newTestDB(t)
	path := filepath.Join(t.TempDir(), "logs", "audit.log")
	if err := db.SetAuditLog(path); err != nil {
		t.Fatal(err)
	}
	event := AuditEvent{
		Level: "info", Category: "system", Action: "test.audit", ActorType: "system",
		Details: `{"source":"cli"}`, Success: true,
	}
	if err := db.LogAudit(event); err != nil {
		t.Fatalf("LogAudit: %v", err)
	}
	logs, err := db.GetAuditLogs(10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 {
		t.Fatalf("GetAuditLogs returned %d rows, want 1", len(logs))
	}
	details, ok := logs[0]["details"].(string)
	if !ok {
		t.Fatalf("mirrored details have type %T", logs[0]["details"])
	}
	var mirrored map[string]any
	if err := json.Unmarshal([]byte(details), &mirrored); err != nil {
		t.Fatalf("decode mirrored details: %v", err)
	}
	auditID, ok := mirrored["audit_id"].(string)
	if !ok || len(auditID) != 26 {
		t.Fatalf("mirrored audit_id = %#v, want 26-character ULID", mirrored["audit_id"])
	}
	file, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var entries []AuditEntry
	scanner := bufio.NewScanner(strings.NewReader(string(file)))
	for scanner.Scan() {
		var entry AuditEntry
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].ID != auditID {
		t.Fatalf("file entries = %#v, mirror audit_id = %q", entries, auditID)
	}
}

func TestLogAuditIncludesUserAgentByDefaultAndCanDisable(t *testing.T) {
	for _, test := range []struct {
		name          string
		disable       bool
		wantUserAgent bool
	}{
		{name: "default enabled", wantUserAgent: true},
		{name: "configured disabled", disable: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			db := newTestDB(t)
			path := filepath.Join(t.TempDir(), "audit.log")
			if err := db.SetAuditLog(path); err != nil {
				t.Fatal(err)
			}
			if test.disable {
				db.SetAuditIncludeUserAgent(false)
			}
			if err := db.LogAudit(AuditEvent{
				Level: "info", Category: "auth", Action: "token.revealed", ActorType: "anonymous",
				UserAgent: "Browser/1", Success: true,
			}); err != nil {
				t.Fatalf("LogAudit: %v", err)
			}
			contents, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var entry map[string]any
			if err := json.Unmarshal(contents, &entry); err != nil {
				t.Fatalf("decode audit entry: %v", err)
			}
			actor, ok := entry["actor"].(map[string]any)
			if !ok {
				t.Fatalf("JSONL audit actor = %#v, want object", entry["actor"])
			}
			userAgent, exists := actor["user_agent"]
			if exists != test.wantUserAgent || test.wantUserAgent && userAgent != "Browser/1" {
				t.Fatalf("audit actor.user_agent = %#v, exists %t, want presence %t", userAgent, exists, test.wantUserAgent)
			}
			if _, exists := entry["user_agent"]; exists {
				t.Fatalf("JSONL audit user agent was serialized at top level: %#v", entry)
			}
			logs, err := db.GetAuditLogs(10, 0)
			if err != nil || len(logs) != 1 {
				t.Fatalf("GetAuditLogs returned %d rows, %v", len(logs), err)
			}
			mirrorActor, ok := logs[0]["actor"].(map[string]interface{})
			if !ok {
				t.Fatalf("SQLite mirror actor = %#v, want object", logs[0]["actor"])
			}
			mirroredUserAgent, exists := mirrorActor["user_agent"]
			if exists != test.wantUserAgent || test.wantUserAgent && mirroredUserAgent != "Browser/1" {
				t.Fatalf("mirrored actor.user_agent = %#v, exists %t, want presence %t", mirroredUserAgent, exists, test.wantUserAgent)
			}
			if _, exists := logs[0]["user_agent"]; exists {
				t.Fatalf("SQLite mirror user agent was exposed at top level: %#v", logs[0])
			}
		})
	}
}

func TestLogAuditRedactsSensitiveDetailsInFileAndMirror(t *testing.T) {
	db := newTestDB(t)
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := db.SetAuditLog(path); err != nil {
		t.Fatal(err)
	}
	if err := db.LogAudit(AuditEvent{
		Level: "info", Category: "config", Action: "config.file_changed", ActorType: "system",
		Details: `{"changed_keys":["server.smtp.password"],"smtp_password":"mail-secret","safe":"visible"}`,
		Success: true,
	}); err != nil {
		t.Fatalf("LogAudit: %v", err)
	}
	file, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	logs, err := db.GetAuditLogs(10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 {
		t.Fatalf("audit mirror row count = %d, want 1", len(logs))
	}
	for name, contents := range map[string]string{"JSONL": string(file), "SQLite mirror": logs[0]["details"].(string)} {
		if strings.Contains(contents, "mail-secret") {
			t.Errorf("%s exposed sensitive audit detail: %s", name, contents)
		}
		if !strings.Contains(contents, "[redacted]") || !strings.Contains(contents, "visible") || !strings.Contains(contents, "server.smtp.password") {
			t.Errorf("%s did not preserve safe metadata and redact credentials: %s", name, contents)
		}
	}
}

func TestAuditEventPolicyFiltersConfiguredCategoriesAtStoreBoundary(t *testing.T) {
	db := newTestDB(t)
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := db.SetAuditLog(path); err != nil {
		t.Fatal(err)
	}
	db.SetAuditEventPolicy(map[string]bool{"security": false}, false, true)
	for _, event := range []AuditEvent{
		{Level: "warn", Category: "security", Action: "security.rate_limit_exceeded", ActorType: "anonymous", Success: false},
		{Level: "info", Category: "system", Action: "server.started", ActorType: "system", Success: true},
		{Level: "info", Category: "authentication", Action: "token.used", ActorType: "owner", Success: true},
	} {
		if err := db.LogAudit(event); err != nil {
			t.Fatalf("LogAudit(%s): %v", event.Action, err)
		}
	}
	logs, err := db.GetAuditLogs(10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 || logs[0]["action"] != "server.started" {
		t.Fatalf("audit mirror actions = %#v, want only server.started", logs)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(contents), "security.rate_limit_exceeded") || strings.Contains(string(contents), "token.used") || !strings.Contains(string(contents), "server.started") {
		t.Fatalf("audit file did not follow policy: %s", contents)
	}
}

func TestDisabledAuditLoggingSuppressesFileAndSQLiteMirror(t *testing.T) {
	db := newTestDB(t)
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := db.SetAuditLog(path); err != nil {
		t.Fatal(err)
	}
	db.SetAuditEventPolicy(nil, false, false)
	event := AuditEvent{Level: "info", Category: "system", Action: "server.started", ActorType: "system", Success: true}
	if err := db.LogAudit(event); err != nil {
		t.Fatalf("LogAudit while disabled: %v", err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(contents) != 0 {
		t.Fatalf("disabled audit file contains %q", contents)
	}
	logs, err := db.GetAuditLogs(10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 0 {
		t.Fatalf("disabled audit mirror contains %#v", logs)
	}
	db.SetAuditEventPolicy(nil, false, true)
	if err := db.LogAudit(event); err != nil {
		t.Fatalf("LogAudit after re-enabling: %v", err)
	}
	contents, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), event.Action) {
		t.Fatalf("re-enabled audit file omitted %q: %s", event.Action, contents)
	}
}

func TestSetAuditLogRecordsTamperingOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	writer, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Append(AuditEvent{Level: "info", Category: "system", Action: "server.started", ActorType: "system", Success: true}); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	contents = []byte(strings.Replace(string(contents), `"prev":"`+auditZeroHash+`"`, `"prev":"1`+auditZeroHash[1:]+`"`, 1))
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	db := newTestDB(t)
	if err := db.SetAuditLog(path); err != nil {
		t.Fatalf("set audit log: %v", err)
	}
	if err := db.LogAudit(AuditEvent{Level: "info", Category: "system", Action: "server.started", ActorType: "system", Success: true}); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	var alerts int
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var entry AuditEntry
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			t.Fatal(err)
		}
		if entry.Event == "security.audit_chain_broken" {
			alerts++
			if entry.Severity != "critical" || entry.Details["reason"] != "anchor_missing" {
				t.Fatalf("chain alert = %#v", entry)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if alerts != 1 {
		t.Fatalf("chain alerts = %d, want exactly one", alerts)
	}
}
