// Package email provides the embedded and operator-overridable notification
// templates required by AI.md PART 17.
package email

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/apimgr/casman/src/common/i18n"
)

//go:embed *.txt
var embedded embed.FS

var variablePattern = regexp.MustCompile(`\{([a-z][a-z0-9_]*)\}`)
var variableNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
var placeholderPattern = regexp.MustCompile(`\{([^{}]*)\}`)

var knownVariables = map[string]struct{}{
	"app_name": {}, "app_url": {}, "fqdn": {}, "onion_url": {},
	"onion_address": {}, "i2p_url": {}, "i2p_address": {},
	"notification_reply_to": {}, "timestamp": {}, "year": {},
	"filename": {}, "size": {}, "error": {}, "domain": {}, "mode": {},
	"days_left": {}, "task_name": {}, "version": {}, "reason": {},
	"path": {}, "ip": {}, "used_percent": {}, "free_space": {}, "threshold": {},
	"current_version": {}, "new_version": {}, "channel": {},
	"previous_version": {}, "staged_version": {}, "recovery_time": {}, "recovery_cause": {},
	"status": {}, "tracking_id": {}, "status_url": {}, "cve_id": {},
	"outage_duration": {}, "replayed_writes": {}, "conflicts": {},
	"event": {}, "details": {}, "next_retry": {}, "expires_in": {},
	"expiry_date": {}, "valid_until": {}, "hostname": {}, "free": {}, "threshold_percent": {},
	"localized_subject": {}, "localized_body": {},
}

// Names returns the complete set of embedded template identifiers.
func Names() ([]string, error) {
	entries, err := fs.Glob(embedded, "*.txt")
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, strings.TrimSuffix(filepath.Base(entry), ".txt"))
	}
	return names, nil
}

// Load returns an operator override when present, otherwise its embedded
// default. Invalid overrides are rejected so callers can keep using defaults.
func Load(directory, name string) (string, error) {
	if !validName(name) {
		return "", fmt.Errorf("unknown email template %q", name)
	}
	if directory != "" {
		path := filepath.Join(directory, name+".txt")
		if content, err := os.ReadFile(path); err == nil {
			if err := Validate(string(content)); err != nil {
				return embeddedDefault(name)
			}
			return string(content), nil
		} else if !os.IsNotExist(err) {
			return embeddedDefault(name)
		}
	}
	return embeddedDefault(name)
}

// LoadForPreview returns the exact override when it exists, including invalid
// content so callers can report every validation error without sending mail.
func LoadForPreview(directory, name string) (string, error) {
	if !validName(name) {
		return "", fmt.Errorf("unknown email template %q", name)
	}
	if directory != "" {
		content, err := os.ReadFile(filepath.Join(directory, name+".txt"))
		if err == nil {
			return string(content), nil
		}
		if !os.IsNotExist(err) {
			return "", err
		}
	}
	return embeddedDefault(name)
}

// LoadLocalized returns valid operator overrides verbatim. Embedded defaults,
// including the fallback for invalid overrides, are localized before render.
func LoadLocalized(directory, name, lang string, values map[string]string) (string, error) {
	if !validName(name) {
		return "", fmt.Errorf("unknown email template %q", name)
	}
	if directory != "" {
		if content, err := os.ReadFile(filepath.Join(directory, name+".txt")); err == nil {
			if Validate(string(content)) == nil {
				return string(content), nil
			}
		} else if !os.IsNotExist(err) {
			return embeddedDefault(name)
		}
	}
	return LocalizeDefault(name, lang, values)
}

// IsValidOverride reports whether a valid operator-authored override is active.
func IsValidOverride(directory, name string) bool {
	if directory == "" || !validName(name) {
		return false
	}
	content, err := os.ReadFile(filepath.Join(directory, name+".txt"))
	return err == nil && Validate(string(content)) == nil
}

// LocalizeDefault resolves the embedded template's translation keys into the
// plain values consumed by Render.
func LocalizeDefault(name, lang string, values map[string]string) (string, error) {
	source, err := embeddedDefault(name)
	if err != nil {
		return "", err
	}
	args := make(map[string]string, len(values))
	for key, value := range values {
		args[key] = value
	}
	values["localized_subject"] = i18n.TranslateFormat(lang, "email."+name+"_subject", args)
	values["localized_body"] = i18n.TranslateFormat(lang, "email."+name+"_body", args)
	return source, nil
}

// Render substitutes a validated template using the PART 17 {variable} form.
func Render(source string, values map[string]string) (subject, body string, err error) {
	source = strings.ReplaceAll(source, "\r\n", "\n")
	if err = Validate(source); err != nil {
		return "", "", err
	}
	parts := strings.SplitN(source, "\n---\n", 2)
	subject = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(parts[0]), "Subject:"))
	body = parts[1]
	resolve := func(input string) (string, error) {
		var missing string
		output := variablePattern.ReplaceAllStringFunc(input, func(token string) string {
			key := token[1 : len(token)-1]
			value, ok := values[key]
			if !ok {
				missing = key
				return token
			}
			return value
		})
		if missing != "" {
			return "", fmt.Errorf("missing template value {%s}", missing)
		}
		return output, nil
	}
	if subject, err = resolve(subject); err != nil {
		return "", "", err
	}
	if body, err = resolve(body); err != nil {
		return "", "", err
	}
	return subject, body, nil
}

// Validate checks the syntax, required subject and body, and variable names.
func Validate(source string) error {
	parts := strings.SplitN(strings.ReplaceAll(source, "\r\n", "\n"), "\n---\n", 2)
	if len(parts) != 2 {
		return fmt.Errorf("invalid template syntax at line %d", lineNumber(source, len(source)))
	}
	if !strings.HasPrefix(parts[0], "Subject:") {
		return fmt.Errorf("invalid template syntax at line 1")
	}
	if strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(parts[0]), "Subject:")) == "" {
		return fmt.Errorf("subject cannot be empty")
	}
	if strings.TrimSpace(parts[1]) == "" {
		return fmt.Errorf("body cannot be empty")
	}
	for _, indexes := range placeholderPattern.FindAllStringSubmatchIndex(source, -1) {
		name := source[indexes[2]:indexes[3]]
		if !variableNamePattern.MatchString(name) {
			return fmt.Errorf("invalid template syntax at line %d", lineNumber(source, indexes[0]))
		}
		if _, ok := knownVariables[name]; !ok {
			if suggestion := suggestVariable(name); suggestion != "" {
				return fmt.Errorf("unknown variable: {%s}. Did you mean {%s}?", name, suggestion)
			}
			return fmt.Errorf("unknown variable: {%s}", name)
		}
	}
	withoutPlaceholders := placeholderPattern.ReplaceAllString(source, "")
	if unmatched := strings.IndexAny(withoutPlaceholders, "{}"); unmatched >= 0 {
		return fmt.Errorf("invalid template syntax at line %d", lineNumber(withoutPlaceholders, unmatched))
	}
	return nil
}

// Warnings reports non-blocking template quality guidance from PART 17.
func Warnings(name, source string) []string {
	parts := strings.SplitN(strings.ReplaceAll(source, "\r\n", "\n"), "\n---\n", 2)
	if len(parts) != 2 {
		return nil
	}
	subject := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(parts[0]), "Subject:"))
	body := strings.ToLower(parts[1])
	var warnings []string
	if utf8.RuneCountInString(subject) > 78 {
		warnings = append(warnings, "subject exceeds 78 characters")
	}
	if name == "security_alert" && !strings.Contains(body, "contact") {
		warnings = append(warnings, "recommended contact information is missing")
	}
	return warnings
}

func lineNumber(source string, offset int) int {
	if offset < 0 || offset > len(source) {
		return 1
	}
	return strings.Count(source[:offset], "\n") + 1
}

func suggestVariable(unknown string) string {
	candidates := make([]string, 0, len(knownVariables))
	for candidate := range knownVariables {
		candidates = append(candidates, candidate)
	}
	sort.Strings(candidates)
	best, bestDistance := "", 3
	for _, candidate := range candidates {
		if distance := editDistance(unknown, candidate); distance < bestDistance {
			best, bestDistance = candidate, distance
		}
	}
	return best
}

func editDistance(left, right string) int {
	previous := make([]int, len(right)+1)
	for index := range previous {
		previous[index] = index
	}
	for leftIndex, leftRune := range left {
		current := make([]int, len(right)+1)
		current[0] = leftIndex + 1
		for rightIndex, rightRune := range right {
			cost := 0
			if leftRune != rightRune {
				cost = 1
			}
			current[rightIndex+1] = min(current[rightIndex]+1, previous[rightIndex+1]+1, previous[rightIndex]+cost)
		}
		previous = current
	}
	return previous[len(right)]
}

func embeddedDefault(name string) (string, error) {
	content, err := embedded.ReadFile(name + ".txt")
	if err != nil {
		return "", err
	}
	return string(content), nil
}

func validName(name string) bool {
	if name == "" || strings.ContainsAny(name, `/\\`) || strings.Contains(name, "..") {
		return false
	}
	_, err := embedded.ReadFile(name + ".txt")
	return err == nil
}
