package config

import (
	"reflect"
	"testing"

	"github.com/apimgr/casman/src/common/i18n"
)

func TestI18NConfigDefaultsAndValidation(t *testing.T) {
	defaults := defaultConfig(PathConfig{}).Server.I18N
	wantLanguages := i18n.LanguageCodes()
	if defaults.DefaultLanguage != "en" || !reflect.DeepEqual(defaults.AvailableLanguages, wantLanguages) {
		t.Fatalf("default I18N config = %#v", defaults)
	}

	custom := I18NConfig{
		DefaultLanguage:    " FR ",
		AvailableLanguages: []string{"ar", "fr", "unknown", "ar"},
	}
	validateI18NConfig(&custom, "test.yml")
	wantCustomLanguages := []string{}
	for _, locale := range i18n.Languages() {
		if locale.Required || locale.Code == "fr" || locale.Code == "ar" {
			wantCustomLanguages = append(wantCustomLanguages, locale.Code)
		}
	}
	if custom.DefaultLanguage != "fr" || !reflect.DeepEqual(custom.AvailableLanguages, wantCustomLanguages) {
		t.Fatalf("normalized I18N config = %#v", custom)
	}

	invalid := I18NConfig{DefaultLanguage: "xx", AvailableLanguages: []string{"fr"}}
	validateI18NConfig(&invalid, "test.yml")
	if invalid.DefaultLanguage != "en" || !reflect.DeepEqual(invalid.AvailableLanguages, i18n.RequiredLanguageCodes()) {
		t.Fatalf("invalid I18N config = %#v", invalid)
	}
}

func TestI18NConfigChangesAreHotReloadable(t *testing.T) {
	for _, key := range []string{"server.i18n.default_language", "server.i18n.available_languages"} {
		if got := configChangeClass(key); got != "hot" {
			t.Errorf("configChangeClass(%q) = %q, want hot", key, got)
		}
	}
}
