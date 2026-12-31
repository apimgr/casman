// Package i18n loads the translation catalogue shared by the server and CLI.
package i18n

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"golang.org/x/text/feature/plural"
	"golang.org/x/text/language"
)

//go:embed locales/*.json
var localeFS embed.FS

type Locale struct {
	Code       string
	Name       string
	NativeName string
	Direction  string
	Tag        language.Tag
	PluralKeys []string
	Required   bool
}

// LocalizedError exposes translated text while keeping its underlying cause available.
type LocalizedError struct {
	message string
	cause   error
}

// NewLocalizedError creates a translated error that can still be inspected with errors.Is or errors.As.
func NewLocalizedError(message string, cause error) *LocalizedError {
	return &LocalizedError{message: message, cause: cause}
}

func (e *LocalizedError) Error() string { return e.message }

func (e *LocalizedError) Unwrap() error { return e.cause }

var registry = []Locale{
	{Code: "en", Name: "English", NativeName: "English", Direction: "ltr", Tag: language.English, PluralKeys: []string{"one", "other"}, Required: true},
	{Code: "es", Name: "Spanish", NativeName: "Español", Direction: "ltr", Tag: language.Spanish, PluralKeys: []string{"one", "other"}, Required: true},
	{Code: "fr", Name: "French", NativeName: "Français", Direction: "ltr", Tag: language.French, PluralKeys: []string{"one", "other"}, Required: true},
	{Code: "de", Name: "German", NativeName: "Deutsch", Direction: "ltr", Tag: language.German, PluralKeys: []string{"one", "other"}, Required: true},
	{Code: "it", Name: "Italian", NativeName: "Italiano", Direction: "ltr", Tag: language.Italian, PluralKeys: []string{"one", "many", "other"}, Required: true},
	{Code: "ar", Name: "Arabic", NativeName: "العربية", Direction: "rtl", Tag: language.Arabic, PluralKeys: []string{"zero", "one", "two", "few", "many", "other"}, Required: true},
}

var translations = loadTranslations()

type requestLanguageKey struct{}
type requestLanguageFallbackKey struct{}

type requestLanguageFallback struct {
	language  string
	available []string
}

// WithRequestLanguage records a previously resolved language for server page
// renderers that do not receive configuration directly.
func WithRequestLanguage(ctx context.Context, lang string) context.Context {
	return context.WithValue(ctx, requestLanguageKey{}, lang)
}

// WithRequestLanguageFallback records server language defaults without
// overriding a language selected by the request.
func WithRequestLanguageFallback(ctx context.Context, language string, available []string) context.Context {
	return context.WithValue(ctx, requestLanguageFallbackKey{}, requestLanguageFallback{
		language:  language,
		available: append([]string(nil), available...),
	})
}

func loadTranslations() map[string]map[string]any {
	result := make(map[string]map[string]any, len(registry))
	for _, locale := range registry {
		data, err := localeFS.ReadFile("locales/" + locale.Code + ".json")
		if err != nil {
			panic(fmt.Errorf("read locale %s: %w", locale.Code, err))
		}
		if err := validateUniqueJSONKeys(data); err != nil {
			panic(fmt.Errorf("decode locale %s: %w", locale.Code, err))
		}
		var document map[string]any
		if err := json.Unmarshal(data, &document); err != nil {
			panic(fmt.Errorf("decode locale %s: %w", locale.Code, err))
		}
		delete(document, "meta")
		flatten(document, "", resultMap(&result, locale.Code))
	}
	return result
}

func validateUniqueJSONKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := consumeJSONValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("unexpected trailing JSON value")
		}
		return err
	}
	return nil
}

func consumeJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, isDelimiter := token.(json.Delim)
	if !isDelimiter {
		return nil
	}
	switch delimiter {
	case '{':
		keys := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return fmt.Errorf("object key is not a string")
			}
			if _, exists := keys[key]; exists {
				return fmt.Errorf("duplicate object key %q", key)
			}
			keys[key] = struct{}{}
			if err := consumeJSONValue(decoder); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	case '[':
		for decoder.More() {
			if err := consumeJSONValue(decoder); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delimiter)
	}
}

func resultMap(result *map[string]map[string]any, lang string) map[string]any {
	if (*result)[lang] == nil {
		(*result)[lang] = make(map[string]any)
	}
	return (*result)[lang]
}

func flatten(value any, prefix string, output map[string]any) {
	object, ok := value.(map[string]any)
	if !ok {
		output[prefix] = value
		return
	}
	for key, child := range object {
		name := key
		if prefix != "" {
			name = prefix + "." + key
		}
		if nested, ok := child.(map[string]any); ok {
			if name == "plurals" {
				for pluralKey, message := range nested {
					output[name+"."+pluralKey] = message
				}
				continue
			}
			flatten(nested, name, output)
			continue
		}
		output[name] = child
	}
}

// Languages returns a copy of the single supported-language registry.
func Languages() []Locale {
	result := make([]Locale, len(registry))
	copy(result, registry)
	for i := range result {
		result[i].PluralKeys = append([]string(nil), result[i].PluralKeys...)
	}
	return result
}

// LanguageCodes returns supported language codes in registry order.
func LanguageCodes() []string {
	codes := make([]string, 0, len(registry))
	for _, locale := range registry {
		codes = append(codes, locale.Code)
	}
	return codes
}

// RequiredLanguageCodes returns the minimum supported locale codes in registry order.
func RequiredLanguageCodes() []string {
	codes := make([]string, 0, len(registry))
	for _, locale := range registry {
		if locale.Required {
			codes = append(codes, locale.Code)
		}
	}
	return codes
}

// LanguagesFor returns the registry entries enabled by available. An empty
// selection means every embedded language is available.
func LanguagesFor(available []string) []Locale {
	if len(available) == 0 {
		return Languages()
	}
	enabled := make(map[string]bool, len(available))
	for _, code := range available {
		enabled[strings.ToLower(strings.TrimSpace(code))] = true
	}
	result := make([]Locale, 0, len(enabled))
	for _, locale := range registry {
		if enabled[locale.Code] {
			result = append(result, locale)
			result[len(result)-1].PluralKeys = append([]string(nil), locale.PluralKeys...)
		}
	}
	return result
}

// IsSupported reports whether lang names a registered, embedded locale.
func IsSupported(lang string) bool {
	for _, locale := range registry {
		if strings.EqualFold(lang, locale.Code) {
			return true
		}
	}
	return false
}

// NormalizeLanguage returns a supported base language or English fallback.
func NormalizeLanguage(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || value == "c" || value == "posix" {
		return "en"
	}
	if separator := strings.IndexAny(value, "_.@"); separator >= 0 {
		value = value[:separator]
	}
	if IsSupported(value) {
		return value
	}
	tag, err := language.Parse(value)
	if err != nil {
		return "en"
	}
	base, _ := tag.Base()
	if IsSupported(base.String()) {
		return base.String()
	}
	return "en"
}

// Direction returns the writing direction for a supported locale.
func Direction(lang string) string {
	for _, locale := range registry {
		if strings.EqualFold(lang, locale.Code) {
			return locale.Direction
		}
	}
	return "ltr"
}

// NativeName returns the registry's native language label.
func NativeName(lang string) string {
	for _, locale := range registry {
		if strings.EqualFold(lang, locale.Code) {
			return locale.NativeName
		}
	}
	return registry[0].NativeName
}

// LangFromRequest resolves query, cookie, Accept-Language, and English fallback.
func LangFromRequest(r *http.Request) string {
	return LangFromRequestWithFallback(r, "en", nil)
}

// LangFromRequestWithFallback resolves request preferences against the
// configured language set, then uses the configured default and English.
func LangFromRequestWithFallback(r *http.Request, defaultLanguage string, available []string) string {
	if r == nil {
		return fallbackLanguage(defaultLanguage, available)
	}
	if lang, ok := r.Context().Value(requestLanguageKey{}).(string); ok && IsSupported(lang) {
		return strings.ToLower(lang)
	}
	if configured, ok := r.Context().Value(requestLanguageFallbackKey{}).(requestLanguageFallback); ok {
		defaultLanguage = configured.language
		available = configured.available
	}
	allowed := make(map[string]bool, len(available))
	if len(available) == 0 {
		for _, locale := range registry {
			allowed[locale.Code] = true
		}
	} else {
		for _, code := range available {
			code = strings.ToLower(strings.TrimSpace(code))
			if IsSupported(code) {
				allowed[code] = true
			}
		}
	}
	if value := r.URL.Query().Get("lang"); value != "" {
		value = strings.ToLower(strings.TrimSpace(value))
		if code := configuredLanguage(value, allowed); code != "" {
			return code
		}
		return "en"
	}
	if cookie, err := r.Cookie("lang"); err == nil && cookie.Value != "" {
		value := strings.ToLower(strings.TrimSpace(cookie.Value))
		if code := configuredLanguage(value, allowed); code != "" {
			return code
		}
	}
	if header := r.Header.Get("Accept-Language"); header != "" {
		accepted, _, err := language.ParseAcceptLanguage(header)
		if err == nil {
			tags := make([]language.Tag, 0, len(allowed))
			codes := make([]string, 0, len(allowed))
			for _, locale := range registry {
				if allowed[locale.Code] {
					tags = append(tags, locale.Tag)
					codes = append(codes, locale.Code)
				}
			}
			if len(tags) > 0 {
				_, index, confidence := language.NewMatcher(tags).Match(accepted...)
				if confidence != language.No && index < len(codes) {
					return codes[index]
				}
			}
		}
	}
	return fallbackLanguage(defaultLanguage, available)
}

func configuredLanguage(value string, allowed map[string]bool) string {
	if IsSupported(value) && allowed[value] {
		return value
	}
	tag, err := language.Parse(value)
	if err != nil {
		return ""
	}
	base, _ := tag.Base()
	code := strings.ToLower(base.String())
	if IsSupported(code) && allowed[code] {
		return code
	}
	return ""
}

func fallbackLanguage(defaultLanguage string, available []string) string {
	defaultLanguage = strings.ToLower(strings.TrimSpace(defaultLanguage))
	if IsSupported(defaultLanguage) {
		for _, locale := range LanguagesFor(available) {
			if locale.Code == defaultLanguage {
				return defaultLanguage
			}
		}
	}
	return "en"
}

// Translate returns a localized message, falling back to English and then a
// localized generic message when a key is unavailable.
func Translate(lang, key string) string {
	if !IsSupported(lang) {
		lang = "en"
	}
	if value, ok := translations[lang][key].(string); ok {
		return value
	}
	if value, ok := translations["en"][key].(string); ok {
		return value
	}
	return missingTranslation(lang)
}

// HasTranslation reports whether a key resolves in lang or English fallback.
func HasTranslation(lang, key string) bool {
	if !IsSupported(lang) {
		lang = "en"
	}
	if _, ok := translations[lang][key].(string); ok {
		return true
	}
	_, ok := translations["en"][key].(string)
	return ok
}

// HealthCheckLabel resolves a check-specific translation before its open-ended
// category label, keeping check identifiers out of presentation text.
func HealthCheckLabel(lang, check string) string {
	key := "health.check." + check
	if HasTranslation(lang, key) {
		return Translate(lang, key)
	}
	kind, id, found := strings.Cut(check, "_")
	categoryKey := "health.check_kind." + kind
	if found && id != "" && HasTranslation(lang, categoryKey) {
		return TranslateFormat(lang, categoryKey, map[string]string{"id": id})
	}
	return TranslateFormat(lang, "health.check.unknown", map[string]string{"key": check})
}

func missingTranslation(lang string) string {
	if value, ok := translations[lang]["common.translation_unavailable"].(string); ok && value != "" {
		return value
	}
	if value, ok := translations["en"]["common.translation_unavailable"].(string); ok && value != "" {
		return value
	}
	return "Translation unavailable"
}

// TranslateFormat performs literal replacement of named interpolation values.
func TranslateFormat(lang, key string, args map[string]string) string {
	return interpolate(Translate(lang, key), args)
}

// TranslatePlural applies the locale's CLDR cardinal plural rule.
func TranslatePlural(lang, key string, count int) string {
	return TranslatePluralFormat(lang, key, count, nil)
}

// TranslatePluralFormat selects the CLDR message and replaces named values.
func TranslatePluralFormat(lang, key string, count int, args map[string]string) string {
	if !IsSupported(lang) {
		lang = "en"
	}
	texts, ok := translations[lang][key].(map[string]any)
	if !ok {
		texts, _ = translations["en"][key].(map[string]any)
	}
	if text, ok := texts["zero"].(string); ok && count == 0 {
		return interpolate(text, withCount(args, count, lang))
	}
	locale := registry[0]
	for _, item := range registry {
		if item.Code == lang {
			locale = item
			break
		}
	}
	forms := map[plural.Form]string{plural.Zero: "zero", plural.One: "one", plural.Two: "two", plural.Few: "few", plural.Many: "many", plural.Other: "other"}
	if text, ok := texts[forms[plural.Cardinal.MatchPlural(locale.Tag, count, 0, 0, 0, 0)]].(string); ok {
		args = withCount(args, count, lang)
		return interpolate(text, args)
	}
	if text, ok := texts["other"].(string); ok {
		args = withCount(args, count, lang)
		return interpolate(text, args)
	}
	return missingTranslation(lang)
}

func withCount(args map[string]string, count int, lang string) map[string]string {
	result := make(map[string]string, len(args)+1)
	for name, value := range args {
		result[name] = value
	}
	result["count"] = FormatInteger(count, lang)
	return result
}

func interpolate(message string, args map[string]string) string {
	for name, value := range args {
		message = strings.ReplaceAll(message, "{"+name+"}", value)
	}
	return message
}

// LocaleJSON returns an embedded locale document for the browser.
func LocaleJSON(lang string) ([]byte, bool) {
	if !IsSupported(lang) {
		return nil, false
	}
	data, err := localeFS.ReadFile("locales/" + strings.ToLower(lang) + ".json")
	return data, err == nil
}
