package i18n

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"sort"
	"testing"
)

var forbiddenTranslationPlaceholder = regexp.MustCompile(`%[sd]|\{[0-9]+\}`)

func TestKeyConsistency(t *testing.T) {
	if len(Languages()) < 6 {
		t.Fatalf("registered %d languages, want at least six", len(Languages()))
	}
	english := translations["en"]
	files, err := localeFS.ReadDir("locales")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != len(registry) {
		t.Fatalf("embedded locale count %d differs from registry count %d", len(files), len(registry))
	}
	registered := make(map[string]bool, len(registry))
	for _, locale := range registry {
		registered[locale.Code+".json"] = true
	}
	for _, file := range files {
		if file.IsDir() || !registered[file.Name()] {
			t.Errorf("embedded locale %q is not registered", file.Name())
		}
	}
	for _, locale := range registry {
		t.Run(locale.Code, func(t *testing.T) {
			data, ok := LocaleJSON(locale.Code)
			if !ok {
				t.Fatal("registered locale is not embedded")
			}
			var document map[string]any
			if err := json.Unmarshal(data, &document); err != nil {
				t.Fatal(err)
			}
			meta := document["meta"].(map[string]any)
			if meta["language"] != locale.Code || meta["direction"] != locale.Direction || meta["name"] != locale.Name || meta["native_name"] != locale.NativeName || meta["version"] == "" {
				t.Fatalf("metadata does not match registry: %+v", meta)
			}
			for _, key := range []string{"date", "time", "datetime", "am", "pm", "digits"} {
				value, ok := translations[locale.Code]["format."+key].(string)
				if !ok || value == "" {
					t.Errorf("locale formatting field %q is missing", key)
				}
			}
			digits, _ := translations[locale.Code]["format.digits"].(string)
			if len([]rune(digits)) != 10 {
				t.Errorf("locale digit set has %d runes, want 10", len([]rune(digits)))
			}
			if !reflect.DeepEqual(messageKeys(translations[locale.Code]), messageKeys(english)) {
				t.Fatal("message keys differ from English")
			}
			checkMessageValues(t, locale.Code, english, translations[locale.Code])
			pluralMessages, ok := translations[locale.Code]["plurals.items"].(map[string]any)
			if !ok {
				t.Fatal("plural message is missing")
			}
			categories := make([]string, 0, len(pluralMessages))
			for category, message := range pluralMessages {
				if _, ok := message.(string); !ok {
					t.Errorf("plural category %q is not text", category)
				}
				categories = append(categories, category)
			}
			sort.Strings(categories)
			wantCategories := append([]string(nil), locale.PluralKeys...)
			sort.Strings(wantCategories)
			if !reflect.DeepEqual(categories, wantCategories) {
				t.Errorf("plural categories = %v, want %v", categories, wantCategories)
			}
		})
	}
}

func TestRequiredLocaleMinimum(t *testing.T) {
	want := []string{"en", "es", "fr", "de", "it", "ar"}
	if got := RequiredLanguageCodes(); !reflect.DeepEqual(got, want) {
		t.Fatalf("required locale codes = %#v, want %#v", got, want)
	}
}

func TestManSearchHeadingsAreLocalized(t *testing.T) {
	for _, locale := range []string{"es", "fr", "de", "it", "ar"} {
		for _, key := range []string{"frontend.apropos_results_title", "frontend.whatis_title"} {
			if got := Translate(locale, key); got == Translate("en", key) {
				t.Errorf("%s translation for %q is unchanged from English", locale, key)
			}
		}
	}
}

func TestLocalesFS(t *testing.T) {
	files, err := localeFS.ReadDir("locales")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != len(registry) {
		t.Fatalf("embedded locale count %d differs from registry count %d", len(files), len(registry))
	}
	for _, locale := range registry {
		if _, ok := LocaleJSON(locale.Code); !ok {
			t.Errorf("locale %q is registered but not embedded", locale.Code)
		}
	}
}

func checkMessageValues(t *testing.T, lang string, english, localized map[string]any) {
	t.Helper()
	placeholderPattern := regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)\}`)
	placeholders := func(message string) []string {
		matches := placeholderPattern.FindAllStringSubmatch(message, -1)
		result := make([]string, 0, len(matches))
		for _, match := range matches {
			result = append(result, match[1])
		}
		sort.Strings(result)
		return result
	}
	for key, englishValue := range english {
		localizedValue, ok := localized[key]
		if !ok {
			continue
		}
		englishPlural, plural := englishValue.(map[string]any)
		if !plural {
			englishMessage, englishOK := englishValue.(string)
			localizedMessage, localizedOK := localizedValue.(string)
			if !englishOK || !localizedOK {
				t.Errorf("%s message %q has an invalid value type", lang, key)
				continue
			}
			if englishMessage == "" || localizedMessage == "" {
				t.Errorf("%s message %q is empty", lang, key)
			}
			checkForbiddenTranslationPlaceholders(t, lang, key, localizedMessage)
			if !reflect.DeepEqual(placeholders(englishMessage), placeholders(localizedMessage)) {
				t.Errorf("%s message %q interpolation variables differ from English", lang, key)
			}
			continue
		}
		localizedPlural, ok := localizedValue.(map[string]any)
		if !ok {
			t.Errorf("%s plural message %q has an invalid value type", lang, key)
			continue
		}
		englishOther, _ := englishPlural["other"].(string)
		want := placeholders(englishOther)
		want = withoutCount(want)
		for category, value := range localizedPlural {
			message, ok := value.(string)
			if !ok || message == "" {
				t.Errorf("%s plural message %q category %q is empty or invalid", lang, key, category)
				continue
			}
			checkForbiddenTranslationPlaceholders(t, lang, key, message)
			got := withoutCount(placeholders(message))
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s plural message %q category %q interpolation variables = %v, want %v", lang, key, category, got, want)
			}
		}
	}
}

func checkForbiddenTranslationPlaceholders(t *testing.T, lang, key, message string) {
	t.Helper()
	if match := forbiddenTranslationPlaceholder.FindString(message); match != "" {
		t.Errorf("%s message %q contains forbidden placeholder %q", lang, key, match)
	}
}

func TestForbiddenTranslationPlaceholders(t *testing.T) {
	for _, value := range []string{"%s", "%d", "{0}", "{12}"} {
		if !forbiddenTranslationPlaceholder.MatchString(value) {
			t.Errorf("placeholder %q was not rejected", value)
		}
	}
	for _, value := range []string{"100%", "{name}", "{count}"} {
		if forbiddenTranslationPlaceholder.MatchString(value) {
			t.Errorf("valid literal or named token %q was rejected", value)
		}
	}
}

func withoutCount(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value != "count" {
			result = append(result, value)
		}
	}
	return result
}

func TestLocaleJSONRejectsDuplicateKeys(t *testing.T) {
	if err := validateUniqueJSONKeys([]byte(`{"nav":{"help":"Help","help":"Help"}}`)); err == nil {
		t.Fatal("duplicate locale key was accepted")
	}
	if err := validateUniqueJSONKeys([]byte(`{"nav":{"help":"Help"},"list":[{"label":"one"}]}`)); err != nil {
		t.Fatalf("valid locale JSON was rejected: %v", err)
	}
}

func TestTranslationFallbackFormattingAndPluralRules(t *testing.T) {
	if got := Translate("xx", "common.save"); got != "Save" {
		t.Fatalf("unsupported language fallback = %q", got)
	}
	if got := Translate("es", "missing.key"); got != "Traducción no disponible" {
		t.Fatalf("missing key fallback = %q", got)
	}
	if got := TranslateFormat("en", "plurals.items", map[string]string{"name": "reader"}); got != "Translation unavailable" {
		t.Fatalf("non-string plural translation = %q", got)
	}
	if got := TranslatePlural("en", "missing.plural", 2); got != "Translation unavailable" {
		t.Fatalf("missing plural fallback = %q", got)
	}
	if got := TranslatePlural("en", "plurals.items", 2); got != "2 items" {
		t.Fatalf("plural translation = %q", got)
	}
	if got := TranslatePlural("ar", "plurals.items", 0); got != "لا عناصر" {
		t.Fatalf("Arabic zero plural = %q", got)
	}
	if got := TranslatePlural("ar", "plurals.items", 3); got != "٣ عناصر" {
		t.Fatalf("Arabic plural count = %q, want Arabic-Indic digits", got)
	}
	if got := TranslatePluralFormat("en", "plurals.items", 2, map[string]string{"name": "reader"}); got != "2 items" {
		t.Fatalf("plural interpolation = %q", got)
	}
}

func TestHasTranslationUsesTheTranslateFallbackChain(t *testing.T) {
	if !HasTranslation("es", "common.save") {
		t.Fatal("supported locale key was not found")
	}
	if !HasTranslation("xx", "common.save") {
		t.Fatal("English fallback key was not found for an unsupported locale")
	}
	if HasTranslation("es", "missing.key") {
		t.Fatal("missing key was reported as available")
	}
}

func TestHealthCheckLabelUsesSpecificAndCategoryTranslations(t *testing.T) {
	if got := HealthCheckLabel("en", "data_man"); got != "📄 Manual pages" {
		t.Fatalf("built-in check label = %q", got)
	}
	if got := HealthCheckLabel("fr", "blocklist_firehol_level1"); got != "🛡️ Liste de blocage : firehol_level1" {
		t.Fatalf("open-ended check label = %q", got)
	}
	if got := HealthCheckLabel("en", "unknown_check"); got != "Check: unknown_check" {
		t.Fatalf("unknown check label = %q", got)
	}
}

func TestLangFromRequestPriorityAndFallback(t *testing.T) {
	request := httptest.NewRequest("GET", "/?lang=fr", nil)
	request.AddCookie(&http.Cookie{Name: "lang", Value: "de"})
	request.Header.Set("Accept-Language", "it")
	if got := LangFromRequest(request); got != "fr" {
		t.Fatalf("query language = %q", got)
	}
	request = httptest.NewRequest("GET", "/", nil)
	request.AddCookie(&http.Cookie{Name: "lang", Value: "de"})
	request.Header.Set("Accept-Language", "it")
	if got := LangFromRequest(request); got != "de" {
		t.Fatalf("cookie language = %q", got)
	}
	request = httptest.NewRequest("GET", "/", nil)
	request.Header.Set("Accept-Language", "es-MX,es;q=0.9")
	if got := LangFromRequest(request); got != "es" {
		t.Fatalf("header language = %q", got)
	}
	request = httptest.NewRequest("GET", "/?lang=unsupported", nil)
	if got := LangFromRequest(request); got != "en" {
		t.Fatalf("unsupported query language = %q", got)
	}
}

func TestConfiguredLanguageResolution(t *testing.T) {
	request := httptest.NewRequest("GET", "/?lang=fr-CA", nil)
	if got := LangFromRequestWithFallback(request, "en", []string{"en", "fr"}); got != "fr" {
		t.Fatalf("regional explicit language = %q, want fr", got)
	}
	request = httptest.NewRequest("GET", "/", nil)
	request.Header.Set("Accept-Language", "de;q=0.2,fr-CA;q=0.9,en;q=0.1")
	if got := LangFromRequestWithFallback(request, "es", []string{"en", "fr", "es"}); got != "fr" {
		t.Fatalf("configured regional language match = %q, want fr", got)
	}
	request = httptest.NewRequest("GET", "/", nil)
	request.Header.Set("Accept-Language", "de")
	if got := LangFromRequestWithFallback(request, "es", []string{"en", "es"}); got != "es" {
		t.Fatalf("configured fallback = %q, want es", got)
	}
	request = httptest.NewRequest("GET", "/?lang=de", nil)
	request.Header.Set("Accept-Language", "es")
	if got := LangFromRequestWithFallback(request, "es", []string{"en", "es"}); got != "en" {
		t.Fatalf("unavailable explicit language = %q, want en", got)
	}
	request = httptest.NewRequest("GET", "/", nil)
	request = request.WithContext(WithRequestLanguage(request.Context(), "fr"))
	if got := LangFromRequestWithFallback(request, "es", []string{"en", "es"}); got != "fr" {
		t.Fatalf("resolved context language = %q, want fr", got)
	}
	request = httptest.NewRequest("GET", "/", nil)
	request = request.WithContext(WithRequestLanguageFallback(request.Context(), "es", []string{"en", "es"}))
	if got := LangFromRequest(request); got != "es" {
		t.Fatalf("configured request fallback = %q, want es", got)
	}
	request = httptest.NewRequest("GET", "/", nil)
	request.Header.Set("Accept-Language", "fr")
	request = request.WithContext(WithRequestLanguageFallback(request.Context(), "es", []string{"en", "es", "fr"}))
	if got := LangFromRequest(request); got != "fr" {
		t.Fatalf("request language over configured fallback = %q, want fr", got)
	}
}

func TestLanguagesFor(t *testing.T) {
	languages := LanguagesFor([]string{"fr", "unknown", "fr", "ar"})
	if len(languages) != 2 || languages[0].Code != "fr" || languages[1].Code != "ar" {
		t.Fatalf("filtered language registry = %#v", languages)
	}
	languages[0].PluralKeys[0] = "mutated"
	if Languages()[2].PluralKeys[0] == "mutated" {
		t.Fatal("filtered languages exposed registry plural keys")
	}
}

func TestNormalizeLanguage(t *testing.T) {
	for input, want := range map[string]string{
		"fr-CA": "fr", "it_IT.UTF-8": "it", "C": "en", "POSIX": "en", "unsupported": "en",
	} {
		if got := NormalizeLanguage(input); got != want {
			t.Errorf("NormalizeLanguage(%q) = %q, want %q", input, got, want)
		}
	}
}

func messageKeys(values map[string]any) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
