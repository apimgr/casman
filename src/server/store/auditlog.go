package store

import (
	"bufio"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const auditZeroHash = "0000000000000000000000000000000000000000000000000000000000000000"

var auditCrockford = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

var auditTextRedactors = []*regexp.Regexp{
	regexp.MustCompile(`(?i)["']?(password|passwd|token|secret|api[_-]?key|auth[_-]?token|authorization|credential|dsn|connection[_-]?string)["']?(\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;]+)`),
	regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*`),
	regexp.MustCompile(`(?i)\b(https?|libsql|postgres(?:ql)?|mysql)://[^/@\s]+@`),
	regexp.MustCompile(`(?i)\b(?:adm|own|mtr)_[A-Za-z0-9_-]{24,}`),
	regexp.MustCompile(`(?i)\btoken_[A-Za-z0-9_-]{8,}`),
	regexp.MustCompile(`(?i)enc:v1:[A-Za-z0-9+/=]+`),
	regexp.MustCompile(`(?s)-----BEGIN (?:PGP PRIVATE KEY BLOCK|RSA PRIVATE KEY|EC PRIVATE KEY|OPENSSH PRIVATE KEY)-----.*?-----END (?:PGP PRIVATE KEY BLOCK|RSA PRIVATE KEY|EC PRIVATE KEY|OPENSSH PRIVATE KEY)-----`),
	regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`),
}

// AuditEntry is the append-only JSONL representation of an audit event.
type AuditEntry struct {
	ID       string         `json:"id"`
	Time     string         `json:"time"`
	Event    string         `json:"event"`
	Category string         `json:"category"`
	Severity string         `json:"severity"`
	Actor    AuditActor     `json:"actor"`
	Target   *AuditTarget   `json:"target,omitempty"`
	Details  map[string]any `json:"details,omitempty"`
	Reason   string         `json:"reason,omitempty"`
	Source   string         `json:"source,omitempty"`
	Result   string         `json:"result"`
	Prev     string         `json:"prev"`
}

// AuditActor identifies the actor without storing credentials or personal names.
type AuditActor struct {
	Type      string `json:"type"`
	ID        string `json:"id,omitempty"`
	IP        string `json:"ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
}

// AuditTarget identifies the resource affected by an event.
type AuditTarget struct {
	Type string `json:"type,omitempty"`
	ID   string `json:"id,omitempty"`
}

type auditChainIssue struct {
	line   int
	reason string
}

// AuditLog appends tamper-evident JSONL records to one audit file.
type AuditLog struct {
	path     string
	anchor   string
	mode     os.FileMode
	mu       sync.Mutex
	issue    *auditChainIssue
	tailHash string
}

// OpenAuditLog opens or creates the append-only audit file and verifies its
// existing hash chain. A detected mismatch is returned by ChainIssue while
// leaving the writer available to continue appending forensic evidence.
func OpenAuditLog(path string) (*AuditLog, error) {
	return OpenAuditLogWithMode(path, 0o600)
}

// OpenAuditLogWithMode opens the audit writer with the configured sharing mode.
// Only the private default and the read-only group mode are valid.
func OpenAuditLogWithMode(path string, mode os.FileMode) (*AuditLog, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("audit log path is required")
	}
	if mode != 0o600 && mode != 0o640 {
		return nil, errors.New("audit log mode must be 0600 or 0640")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create audit log directory: %w", err)
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit verification lock: %w", err)
	}
	defer func() { _ = lock.Close() }()
	if err := lock.Chmod(0o600); err != nil {
		return nil, fmt.Errorf("protect audit verification lock: %w", err)
	}
	if err := lockAuditFile(lock); err != nil {
		return nil, fmt.Errorf("lock audit verification: %w", err)
	}
	defer func() { _ = unlockAuditFile(lock) }()
	anchor, anchorExists, err := readAuditAnchor(auditAnchorPath(path))
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, mode)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("protect audit log: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, fmt.Errorf("close audit log after verification setup: %w", err)
	}
	tailHash, err := lastAuditLineHash(path)
	if err != nil {
		return nil, err
	}
	writer := &AuditLog{path: path, anchor: anchor, mode: mode, tailHash: tailHash}
	issue, err := verifyAuditChain(path, anchor, anchorExists)
	if err != nil {
		return nil, err
	}
	writer.issue = issue
	return writer, nil
}

// ChainIssue returns the first invalid line number, if startup verification
// found an edited, removed, reordered, malformed, or incomplete record.
func (l *AuditLog) ChainIssue() (int, bool) {
	if l == nil || l.issue == nil {
		return 0, false
	}
	return l.issue.line, true
}

// RecordChainIssue appends the startup integrity alert once, without exposing
// any content from the damaged entry.
func (l *AuditLog) RecordChainIssue(filename string) error {
	if l == nil || l.issue == nil {
		return nil
	}
	issue := l.issue
	_, err := l.Append(AuditEvent{
		Level: "critical", Category: "security", Action: "security.audit_chain_broken",
		ActorType: "system", TargetType: "file", TargetID: filepath.Base(filename),
		Details: auditChainIssueDetails(issue), Success: false,
	})
	if err != nil {
		return err
	}
	l.issue = nil
	return nil
}

func auditChainIssueDetails(issue *auditChainIssue) string {
	if issue == nil {
		return `{}`
	}
	if issue.reason != "" {
		return fmt.Sprintf(`{"reason":%q}`, issue.reason)
	}
	return fmt.Sprintf(`{"line":%d}`, issue.line)
}

// Append writes one fully synchronized JSONL entry and returns the exact entry
// stored in the authoritative file.
func (l *AuditLog) Append(event AuditEvent) (AuditEntry, error) {
	if l == nil {
		return AuditEntry{}, errors.New("audit log is unavailable")
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	lock, err := os.OpenFile(l.path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return AuditEntry{}, fmt.Errorf("open audit writer lock: %w", err)
	}
	defer func() { _ = lock.Close() }()
	if err := lock.Chmod(0o600); err != nil {
		return AuditEntry{}, fmt.Errorf("protect audit writer lock: %w", err)
	}
	if err := lockAuditFile(lock); err != nil {
		return AuditEntry{}, fmt.Errorf("lock audit writer: %w", err)
	}
	defer func() { _ = unlockAuditFile(lock) }()

	anchor, anchorExists, err := readAuditAnchor(auditAnchorPath(l.path))
	if err != nil {
		return AuditEntry{}, err
	}
	anchorValid := anchorExists && validAuditHash(anchor)
	if anchorValid {
		l.anchor = anchor
	} else {
		l.anchor = ""
	}
	if l.issue == nil {
		currentTail, err := lastAuditLineHash(l.path)
		if err != nil {
			return AuditEntry{}, err
		}
		rotated := currentTail == auditZeroHash && anchorValid && anchor == l.tailHash
		if currentTail != l.tailHash && !rotated {
			issue, err := verifyAuditChain(l.path, l.anchor, anchorExists)
			if err != nil {
				return AuditEntry{}, err
			}
			if issue != nil || !auditHasSuccessor(l.path, l.tailHash) {
				l.issue = &auditChainIssue{line: 1, reason: "tail_changed"}
				alert := AuditEvent{
					Level: "critical", Category: "security", Action: "security.audit_chain_broken",
					ActorType: "system", TargetType: "file", TargetID: filepath.Base(l.path),
					Details: auditChainIssueDetails(l.issue), Success: false,
				}
				if _, err := appendAuditEntry(l, alert, l.tailHash); err != nil {
					return AuditEntry{}, err
				}
				l.issue = nil
			} else {
				l.tailHash = currentTail
			}
		}
	}
	previous, err := lastAuditLineHash(l.path)
	if err != nil {
		return AuditEntry{}, err
	}
	if previous == auditZeroHash && anchorValid {
		previous = anchor
	}
	return appendAuditEntry(l, event, previous)
}

func appendAuditEntry(l *AuditLog, event AuditEvent, previous string) (AuditEntry, error) {
	entry, err := auditEntry(event, previous, time.Now().UTC())
	if err != nil {
		return AuditEntry{}, err
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return AuditEntry{}, fmt.Errorf("encode audit entry: %w", err)
	}
	file, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return AuditEntry{}, fmt.Errorf("open audit log for append: %w", err)
	}
	if err := ensureAuditLineBoundary(l.path, file); err != nil {
		_ = file.Close()
		return AuditEntry{}, fmt.Errorf("separate prior audit line: %w", err)
	}
	if err := writeAuditLine(file, line); err != nil {
		_ = file.Close()
		return AuditEntry{}, fmt.Errorf("append audit entry: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return AuditEntry{}, fmt.Errorf("sync audit entry: %w", err)
	}
	if err := file.Close(); err != nil {
		return AuditEntry{}, fmt.Errorf("close audit log after append: %w", err)
	}
	digest := sha256.Sum256(line)
	l.tailHash = hex.EncodeToString(digest[:])
	return entry, nil
}

func auditHasSuccessor(path, hash string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 10*1024*1024)
	for scanner.Scan() {
		var entry struct {
			Prev string `json:"prev"`
		}
		if json.Unmarshal(scanner.Bytes(), &entry) == nil && entry.Prev == hash {
			return true
		}
	}
	return false
}

// Rotate closes the current audit file, persists its final hash as an anchor,
// and starts a new file whose first record continues that chain.
func (l *AuditLog) Rotate(now time.Time, keep string, compress bool) error {
	if l == nil {
		return errors.New("audit log is unavailable")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	lock, err := os.OpenFile(l.path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open audit writer lock: %w", err)
	}
	defer func() { _ = lock.Close() }()
	if err := lock.Chmod(0o600); err != nil {
		return fmt.Errorf("protect audit writer lock: %w", err)
	}
	if err := lockAuditFile(lock); err != nil {
		return fmt.Errorf("lock audit writer: %w", err)
	}
	defer func() { _ = unlockAuditFile(lock) }()

	anchor, anchorExists, err := readAuditAnchor(auditAnchorPath(l.path))
	if err != nil {
		return err
	}
	if anchorExists {
		l.anchor = anchor
	} else {
		l.anchor = ""
	}
	info, err := os.Stat(l.path)
	if err != nil {
		return fmt.Errorf("stat audit log before rotation: %w", err)
	}
	if info.Size() == 0 {
		return nil
	}
	if issue, err := verifyAuditChain(l.path, l.anchor, l.anchor != ""); err != nil {
		return err
	} else if issue != nil {
		return fmt.Errorf("refusing to rotate broken audit chain at line %d", issue.line)
	}
	lastHash, err := lastAuditLineHash(l.path)
	if err != nil {
		return err
	}
	anchorPath := auditAnchorPath(l.path)
	if err := writeAuditAnchor(anchorPath, lastHash); err != nil {
		return err
	}
	archivePath := ""
	if keep != "none" {
		archivePath, err = nextAuditArchivePath(l.path, now.UTC(), compress)
		if err != nil {
			return err
		}
		if err := os.Rename(l.path, archivePath); err != nil {
			return fmt.Errorf("archive audit log: %w", err)
		}
		if compress {
			if err := compressAuditArchive(archivePath); err != nil {
				return err
			}
		}
	} else if err := os.Remove(l.path); err != nil {
		return fmt.Errorf("remove rotated audit log: %w", err)
	}
	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_EXCL|os.O_APPEND|os.O_WRONLY, l.mode)
	if err != nil {
		return fmt.Errorf("create new audit log after rotation: %w", err)
	}
	if err := file.Chmod(l.mode); err != nil {
		_ = file.Close()
		return fmt.Errorf("set new audit log permissions after rotation: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync new audit log: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close new audit log: %w", err)
	}
	l.anchor = lastHash
	l.tailHash = auditZeroHash
	if keep != "none" && keep != "forever" {
		if err := pruneAuditArchives(filepath.Dir(l.path), filepath.Base(l.path), now.UTC(), keep); err != nil {
			return err
		}
	}
	return nil
}

func writeAuditAnchor(path, hash string) error {
	temp, err := os.CreateTemp(filepath.Dir(path), ".audit.anchor-*")
	if err != nil {
		return fmt.Errorf("create audit anchor: %w", err)
	}
	tempPath := temp.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return fmt.Errorf("protect audit anchor: %w", err)
	}
	if _, err := io.WriteString(temp, hash+"\n"); err != nil {
		_ = temp.Close()
		return fmt.Errorf("write audit anchor: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("sync audit anchor: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close audit anchor: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("install audit anchor: %w", err)
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open audit directory: %w", err)
	}
	defer func() { _ = directory.Close() }()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("sync audit directory: %w", err)
	}
	return nil
}

func auditAnchorPath(logPath string) string {
	filename := filepath.Base(logPath)
	stem := strings.TrimSuffix(filename, filepath.Ext(filename))
	return filepath.Join(filepath.Dir(logPath), stem+".anchor")
}

func nextAuditArchivePath(path string, now time.Time, compress bool) (string, error) {
	suffix := now.Format("2006-01-02")
	base := path + "." + suffix
	for index := 0; ; index++ {
		candidate := base
		if index > 0 {
			candidate = fmt.Sprintf("%s.%d", path+"."+suffix, index)
		}
		_, baseErr := os.Lstat(candidate)
		_, compressedErr := os.Lstat(candidate + ".gz")
		if errors.Is(baseErr, os.ErrNotExist) && (!compress || errors.Is(compressedErr, os.ErrNotExist)) {
			return candidate, nil
		}
		if baseErr != nil && !errors.Is(baseErr, os.ErrNotExist) {
			return "", baseErr
		}
		if compressedErr != nil && !errors.Is(compressedErr, os.ErrNotExist) {
			return "", compressedErr
		}
	}
}

func compressAuditArchive(path string) error {
	input, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open audit archive for compression: %w", err)
	}
	defer func() { _ = input.Close() }()
	output, err := os.OpenFile(path+".gz", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create compressed audit archive: %w", err)
	}
	writer := gzip.NewWriter(output)
	_, copyErr := io.Copy(writer, input)
	closeErr := writer.Close()
	syncErr := output.Sync()
	fileErr := output.Close()
	if err := errors.Join(copyErr, closeErr, syncErr, fileErr); err != nil {
		_ = os.Remove(path + ".gz")
		return fmt.Errorf("compress audit archive: %w", err)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove uncompressed audit archive: %w", err)
	}
	return nil
}

func pruneAuditArchives(dir, filename string, now time.Time, keep string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("list audit archives: %w", err)
	}
	archives := make([]os.DirEntry, 0)
	for _, entry := range entries {
		if !entry.IsDir() && isAuditArchive(filename, entry.Name()) {
			archives = append(archives, entry)
		}
	}
	if count, err := strconv.Atoi(keep); err == nil {
		if count < 0 {
			return fmt.Errorf("invalid audit retention %q", keep)
		}
		sort.Slice(archives, func(i, j int) bool {
			leftDate, leftIndex, _ := auditArchiveSequence(filename, archives[i].Name())
			rightDate, rightIndex, _ := auditArchiveSequence(filename, archives[j].Name())
			if !leftDate.Equal(rightDate) {
				return leftDate.Before(rightDate)
			}
			return leftIndex < rightIndex
		})
		for len(archives) > count {
			entry := archives[0]
			if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove excess audit archive %s: %w", entry.Name(), err)
			}
			archives = archives[1:]
		}
		return nil
	}
	deadline, err := auditRetentionDeadline(now, keep)
	if err != nil {
		return err
	}
	for _, entry := range archives {
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("stat audit archive %s: %w", entry.Name(), err)
		}
		if info.ModTime().Before(deadline) {
			if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil {
				return fmt.Errorf("remove expired audit archive %s: %w", entry.Name(), err)
			}
		}
	}
	return nil
}

func isAuditArchive(filename, name string) bool {
	_, _, ok := auditArchiveSequence(filename, name)
	return ok
}

func auditArchiveSequence(filename, name string) (time.Time, int, bool) {
	suffix := strings.TrimPrefix(name, filename+".")
	if suffix == name {
		return time.Time{}, 0, false
	}
	suffix = strings.TrimSuffix(suffix, ".gz")
	index := 0
	dateValue := suffix
	if dot := strings.LastIndexByte(suffix, '.'); dot >= 0 {
		parsed, err := strconv.Atoi(suffix[dot+1:])
		if err != nil || parsed < 1 {
			return time.Time{}, 0, false
		}
		index = parsed
		dateValue = suffix[:dot]
	}
	date, err := time.Parse("2006-01-02", dateValue)
	if err != nil {
		return time.Time{}, 0, false
	}
	return date, index, true
}

func auditRetentionDeadline(now time.Time, keep string) (time.Time, error) {
	if keep == "forever" {
		return time.Time{}, nil
	}
	unit := keep[len(keep)-1]
	amount, err := strconv.Atoi(strings.TrimSuffix(keep, string(unit)))
	if err != nil || amount < 0 {
		return time.Time{}, fmt.Errorf("invalid audit retention %q", keep)
	}
	switch unit {
	case 'd':
		return now.AddDate(0, 0, -amount), nil
	case 'w':
		return now.AddDate(0, 0, -7*amount), nil
	case 'm':
		return now.AddDate(0, -amount, 0), nil
	default:
		return time.Time{}, fmt.Errorf("invalid audit retention %q", keep)
	}
}

func auditEntry(event AuditEvent, previous string, now time.Time) (AuditEntry, error) {
	details, err := auditDetails(event.Details)
	if err != nil {
		return AuditEntry{}, err
	}
	details = sanitizeAuditDetails(details, event.Action)
	id, err := newAuditULID(now)
	if err != nil {
		return AuditEntry{}, err
	}
	entry := AuditEntry{
		ID:       id,
		Time:     now.UTC().Format("2006-01-02T15:04:05.000Z"),
		Event:    event.Action,
		Category: event.Category,
		Severity: auditSeverity(event.Level),
		Actor: AuditActor{
			Type: auditActorType(event.ActorType),
			ID:   sanitizeAuditText(event.ActorID),
			IP:   sanitizeAuditText(event.ActorIP),
		},
		Details: details,
		Result:  "success",
		Prev:    previous,
	}
	if entry.Actor.Type == "system" || entry.Actor.Type == "anonymous" {
		entry.Actor.ID = ""
	}
	if entry.Actor.Type == "system" {
		entry.Actor.IP = ""
	}
	if event.TargetType != "" || event.TargetID != "" {
		entry.Target = &AuditTarget{Type: sanitizeAuditText(event.TargetType), ID: sanitizeAuditText(event.TargetID)}
	}
	if !event.Success {
		entry.Result = "failure"
	}
	if reason, ok := details["reason"].(string); ok {
		entry.Reason = reason
	}
	entry.Source = event.Source
	if entry.Actor.Type != "system" {
		entry.Actor.UserAgent = sanitizeAuditUserAgent(event.UserAgent)
	}
	if !validAuditSource(entry.Source) {
		entry.Source = ""
		if source, ok := details["source"].(string); ok && validAuditSource(source) {
			entry.Source = source
		}
	}
	return entry, nil
}

func sanitizeAuditUserAgent(value string) string {
	value = strings.Map(func(char rune) rune {
		if unicode.IsControl(char) {
			return ' '
		}
		return char
	}, value)
	value = sanitizeAuditText(strings.Join(strings.Fields(value), " "))
	if len(value) > 256 {
		limit := 256
		for limit > 0 && !utf8.ValidString(value[:limit]) {
			limit--
		}
		value = value[:limit]
	}
	return value
}

func sanitizeAuditDetails(details map[string]any, event string) map[string]any {
	cleaned := sanitizeAuditValue(details, event, "").(map[string]any)
	return cleaned
}

func sanitizeAuditValue(value any, event, field string) any {
	switch typed := value.(type) {
	case map[string]any:
		cleaned := make(map[string]any, len(typed))
		for key, item := range typed {
			if auditSensitiveField(key) && !auditSafeField(event, key, item) {
				cleaned[key] = "[redacted]"
				continue
			}
			cleaned[key] = sanitizeAuditValue(item, event, key)
		}
		return cleaned
	case []any:
		cleaned := make([]any, len(typed))
		for index, item := range typed {
			cleaned[index] = sanitizeAuditValue(item, event, field)
		}
		return cleaned
	case string:
		return sanitizeAuditText(typed)
	default:
		return value
	}
}

func sanitizeAuditText(value string) string {
	for _, redactor := range auditTextRedactors {
		value = redactor.ReplaceAllString(value, "[redacted]")
	}
	return value
}

func auditSensitiveField(field string) bool {
	normalized := strings.ToLower(strings.NewReplacer("_", "", "-", "", ".", "").Replace(field))
	for _, marker := range []string{
		"secret", "password", "token", "credential", "key", "smtp", "dsn", "connectionstring",
		"email", "creditcard", "cardnumber", "financial",
	} {
		if strings.Contains(normalized, marker) {
			return true
		}
	}
	return false
}

func auditSafeField(event, field string, value any) bool {
	if field == "key" && event == "config.secret_generated" {
		return true
	}
	if field == "changed_keys" && strings.HasPrefix(event, "config.") {
		return true
	}
	if field == "token_prefix_sha256" {
		prefix, ok := value.(string)
		return ok && len(prefix) <= 8
	}
	return false
}

func validAuditSource(source string) bool {
	switch source {
	case "web", "api", "mcp", "cli", "scheduler", "config_file":
		return true
	default:
		return false
	}
}

func auditDetails(raw string) (map[string]any, error) {
	details := make(map[string]any)
	if strings.TrimSpace(raw) == "" {
		return details, nil
	}
	if err := json.Unmarshal([]byte(raw), &details); err == nil && details != nil {
		return details, nil
	}
	var value any
	if err := json.Unmarshal([]byte(raw), &value); err == nil {
		return map[string]any{"value": "[redacted: audit details must be an object]"}, nil
	}
	return map[string]any{"value": "[redacted: invalid audit details]"}, nil
}

func auditSeverity(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "warning", "warn":
		return "warn"
	case "error":
		return "error"
	case "critical", "security":
		return "critical"
	default:
		return "info"
	}
}

func auditActorType(actorType string) string {
	switch strings.ToLower(strings.TrimSpace(actorType)) {
	case "owner":
		return "owner"
	case "operator", "admin", "api_key":
		return "operator"
	case "anonymous":
		return "anonymous"
	case "scheduler":
		return "scheduler"
	default:
		return "system"
	}
}

func newAuditULID(now time.Time) (string, error) {
	var raw [16]byte
	millis := uint64(now.UnixMilli())
	raw[0] = byte(millis >> 40)
	raw[1] = byte(millis >> 32)
	raw[2] = byte(millis >> 24)
	raw[3] = byte(millis >> 16)
	raw[4] = byte(millis >> 8)
	raw[5] = byte(millis)
	if _, err := rand.Read(raw[6:]); err != nil {
		return "", fmt.Errorf("generate audit ID: %w", err)
	}
	encoded := auditCrockford.EncodeToString(raw[:])
	return strings.Repeat("0", 26-len(encoded)) + encoded, nil
}

func verifyAuditChain(path, anchor string, anchorExists bool) (*auditChainIssue, error) {
	if anchorExists && !validAuditHash(anchor) {
		return &auditChainIssue{reason: "anchor_mismatch"}, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read audit log for verification: %w", err)
	}
	defer func() { _ = file.Close() }()
	previous := auditZeroHash
	lineNumber := 0
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 10*1024*1024)
	for scanner.Scan() {
		lineNumber++
		line := scanner.Bytes()
		var entry struct {
			Prev string `json:"prev"`
		}
		if err := json.Unmarshal(line, &entry); err != nil {
			return &auditChainIssue{line: lineNumber}, nil
		}
		if lineNumber == 1 {
			if anchorExists {
				previous = anchor
				if entry.Prev != anchor {
					return &auditChainIssue{line: lineNumber, reason: "anchor_mismatch"}, nil
				}
			} else if entry.Prev != auditZeroHash {
				return &auditChainIssue{line: lineNumber, reason: "anchor_missing"}, nil
			}
		}
		if entry.Prev != previous {
			return &auditChainIssue{line: lineNumber}, nil
		}
		digest := sha256.Sum256(line)
		previous = hex.EncodeToString(digest[:])
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("verify audit log: %w", err)
	}
	return nil, nil
}

// VerifyAuditLog reports the current JSONL entry count and first chain issue
// without creating or changing the audit log or its anchor.
func VerifyAuditLog(path string) (int, int, error) {
	anchor, anchorExists, err := readAuditAnchor(auditAnchorPath(path))
	if err != nil {
		return 0, 0, err
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		if anchorExists {
			return 0, 1, nil
		}
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 10*1024*1024)
	entries := 0
	for scanner.Scan() {
		entries++
	}
	if err := scanner.Err(); err != nil {
		return entries, 0, err
	}
	issue, err := verifyAuditChain(path, anchor, anchorExists)
	if err != nil {
		return entries, 0, err
	}
	if issue != nil {
		return entries, issue.line, nil
	}
	return entries, 0, nil
}

func validAuditHash(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && strings.ToLower(value) == value
}

func readAuditAnchor(path string) (string, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("read audit anchor: %w", err)
	}
	value := strings.TrimSpace(string(data))
	return value, true, nil
}

func lastAuditLineHash(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return auditZeroHash, nil
		}
		return "", fmt.Errorf("open audit log tail: %w", err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return "", fmt.Errorf("stat audit log: %w", err)
	}
	size := info.Size()
	if size == 0 {
		return auditZeroHash, nil
	}
	start := size - 1
	for start >= 0 {
		buffer := []byte{0}
		if _, err := file.ReadAt(buffer, start); err != nil {
			return "", fmt.Errorf("read audit log tail: %w", err)
		}
		if buffer[0] == '\n' {
			start--
		} else {
			break
		}
	}
	if start < 0 {
		return auditZeroHash, nil
	}
	lineStart := start
	for lineStart >= 0 {
		buffer := []byte{0}
		if _, err := file.ReadAt(buffer, lineStart); err != nil {
			return "", fmt.Errorf("read audit log line boundary: %w", err)
		}
		if buffer[0] == '\n' {
			lineStart++
			break
		}
		lineStart--
	}
	if lineStart < 0 {
		lineStart = 0
	}
	line := make([]byte, start-lineStart+1)
	if _, err := file.ReadAt(line, lineStart); err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read last audit line: %w", err)
	}
	digest := sha256.Sum256(line)
	return hex.EncodeToString(digest[:]), nil
}

func writeAuditLine(file *os.File, line []byte) error {
	line = append(line, '\n')
	for len(line) > 0 {
		written, err := file.Write(line)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		line = line[written:]
	}
	return nil
}

func ensureAuditLineBoundary(path string, appendFile *os.File) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if info.Size() == 0 {
		return nil
	}
	last := []byte{0}
	if _, err := file.ReadAt(last, info.Size()-1); err != nil {
		return err
	}
	if last[0] == '\n' {
		return nil
	}
	_, err = appendFile.Write([]byte{'\n'})
	return err
}

func auditMirrorDetails(details map[string]any, auditID string) string {
	details["audit_id"] = auditID
	encoded, err := json.Marshal(details)
	if err != nil {
		return `{"audit_id":"` + auditID + `"}`
	}
	return string(encoded)
}
