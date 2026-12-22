//go:build gui && (linux || darwin || windows)

package gui

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/client/api"
	"github.com/apimgr/casman/src/common/theme"
)

func TestCommandOptionsMatchCLIHelpOrder(t *testing.T) {
	got := make([]string, 0, len(commandOptions("en")))
	for _, command := range commandOptions("en") {
		got = append(got, command.name)
	}
	want := []string{"man", "search", "list", "whatis", "apropos", "stats", "sections", "platforms", "health"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("GUI command order = %v, want %v", got, want)
	}
}

func TestEveryGUICommandHasItsOwnScreenAndCorrectInputRequirement(t *testing.T) {
	commands := commandOptions("en")
	if len(commands) != 9 {
		t.Fatalf("GUI screen count = %d, want 9 server-backed commands", len(commands))
	}
	for _, command := range commands {
		if command.name == "" || command.label == "" {
			t.Errorf("GUI command screen has empty name or label: %+v", command)
		}
		wantInput := command.name == "man" || command.name == "search" || command.name == "list" || command.name == "whatis" || command.name == "apropos"
		if got := commandNeedsInput(command.name); got != wantInput {
			t.Errorf("commandNeedsInput(%q) = %t, want %t", command.name, got, wantInput)
		}
	}
}

func TestExecuteListUsesRequestedPage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/browse" || r.URL.Query().Get("page") != "2" {
			t.Errorf("browse request = %s?%s, want /api/v1/browse?page=2", r.URL.Path, r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode(api.BrowseResponse{
			Pages: []api.ManPageSummary{{Name: "ls", Section: "1", Title: "list files", Platform: "linux"}},
			Total: 51, Page: 2, Limit: 50,
		})
	}))
	defer server.Close()
	output, err := execute(api.New(server.URL, ""), "list", "2", "en")
	if err != nil {
		t.Fatalf("execute list: %v", err)
	}
	if !strings.Contains(output, "Page 2 of 2") || !strings.Contains(output, "ls(1) [linux] — list files") {
		t.Fatalf("list output omitted page data: %q", output)
	}
}

func TestGUIStartsWithSetupOnlyWhenServerIsMissing(t *testing.T) {
	for _, test := range []struct {
		serverURL string
		wantSetup bool
	}{
		{"", true},
		{"   ", true},
		{"https://man.example.test", false},
	} {
		if got := guiNeedsSetup(test.serverURL); got != test.wantSetup {
			t.Errorf("guiNeedsSetup(%q) = %t, want %t", test.serverURL, got, test.wantSetup)
		}
	}
}

func TestGUIEntersCommandMenuOnlyAfterSuccessfulSetup(t *testing.T) {
	for _, test := range []struct {
		showingSetup bool
		setupSuccess bool
		want         bool
	}{
		{true, false, false},
		{false, true, false},
		{true, true, true},
	} {
		if got := shouldEnterCommandMenu(test.showingSetup, test.setupSuccess); got != test.want {
			t.Errorf("shouldEnterCommandMenu(%t, %t) = %t, want %t", test.showingSetup, test.setupSuccess, got, test.want)
		}
	}
}

func TestGUIThemeUsesSharedPalette(t *testing.T) {
	for _, name := range []theme.ThemeName{theme.ThemeDark, theme.ThemeLight} {
		var want uint32
		if _, err := fmt.Sscanf(strings.TrimPrefix(theme.GetPalette(name).Primary, "#"), "%06x", &want); err != nil {
			t.Fatalf("parse %s primary color: %v", name, err)
		}
		if got := paletteSeed(name); got != want {
			t.Errorf("%s seed = %#x, want shared palette seed %#x", name, got, want)
		}
	}
	for _, name := range []theme.ThemeName{theme.ThemeDark, theme.ThemeLight} {
		var red, green, blue uint8
		if _, err := fmt.Sscanf(strings.TrimPrefix(theme.GetPalette(name).Background, "#"), "%02x%02x%02x", &red, &green, &blue); err != nil {
			t.Fatalf("parse %s background color: %v", name, err)
		}
		if got := paletteColor(name); got.R != float32(red)/255 || got.G != float32(green)/255 || got.B != float32(blue)/255 || got.A != 1 {
			t.Errorf("%s GUI background = %+v, want opaque shared palette color", name, got)
		}
	}
}

func TestGUIThemeFollowsConfiguredAndLiveSystemPreference(t *testing.T) {
	if got := configuredTheme("", false); got != theme.ThemeDark {
		t.Errorf("default GUI theme = %q, want dark", got)
	}
	if got := configuredTheme("light", true); got != theme.ThemeLight {
		t.Errorf("explicit light GUI theme = %q, want light", got)
	}
	if got := configuredTheme("system", true); got != theme.ThemeDark {
		t.Errorf("system dark GUI theme = %q, want dark", got)
	}
	if got := configuredTheme("system", false); got != theme.ThemeLight {
		t.Errorf("system light GUI theme = %q, want light", got)
	}
}

func TestParseManQuery(t *testing.T) {
	for _, test := range []struct{ input, name, section string }{
		{"ls", "ls", ""}, {"passwd(5)", "passwd", "5"}, {"5 passwd", "passwd", "5"},
	} {
		name, section := parseManQuery(test.input)
		if name != test.name || section != test.section {
			t.Errorf("parseManQuery(%q) = %q, %q; want %q, %q", test.input, name, section, test.name, test.section)
		}
	}
}

func TestValidateServerURL(t *testing.T) {
	for _, test := range []struct {
		value string
		valid bool
	}{
		{"https://man.example.org", true},
		{"http://127.0.0.1:8080/base", true},
		{"", false},
		{"ftp://man.example.org", false},
		{"https:///missing-host", false},
		{"https://user@man.example.org", false},
	} {
		if got := validateServerURL(test.value, "en") == ""; got != test.valid {
			t.Errorf("validateServerURL(%q) valid = %t, want %t", test.value, got, test.valid)
		}
	}
}

func TestGUICommandLabelsAndValidationUseSelectedLanguage(t *testing.T) {
	for _, test := range []struct {
		language, command, validation string
	}{
		{"en", "View manual page", "A server URL is required."},
		{"es", "Ver página de manual", "Se requiere la URL del servidor."},
		{"fr", "Afficher une page de manuel", "L’URL du serveur est requise."},
		{"de", "Handbuchseite anzeigen", "Eine Server-URL ist erforderlich."},
		{"it", "Visualizza una pagina del manuale", "È necessario l’URL del server."},
		{"ar", "عرض صفحة الدليل", "عنوان الخادم مطلوب."},
	} {
		commands := commandOptions(test.language)
		if commands[0].label != test.command {
			t.Errorf("%s man command label = %q, want %q", test.language, commands[0].label, test.command)
		}
		if got := validateServerURL("", test.language); got != test.validation {
			t.Errorf("%s server validation = %q, want %q", test.language, got, test.validation)
		}
	}
}

func TestExecuteSearchRendersLocalizedResultRows(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(api.SearchResponse{
			Query:   "ls",
			Total:   1,
			Results: []api.SearchResult{{Name: "ls", Section: "1", Title: "list files"}},
		})
	}))
	defer server.Close()

	client := api.New(server.URL, "")
	got, err := execute(client, "search", "ls", "es")
	if err != nil {
		t.Fatalf("execute search: %v", err)
	}
	if !strings.Contains(got, "Se encontraron 1 resultados para 'ls':") || !strings.Contains(got, "ls(1) — list files") || strings.HasPrefix(got, "{") {
		t.Fatalf("search result was not rendered as localized text: %q", got)
	}
}

func TestExecuteSearchFormatsResultCountForLocale(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(api.SearchResponse{
			Query:   "ls",
			Total:   1234,
			Results: []api.SearchResult{{Name: "ls", Section: "1", Title: "list files"}},
		})
	}))
	defer server.Close()

	client := api.New(server.URL, "")
	got, err := execute(client, "search", "ls", "es")
	if err != nil {
		t.Fatalf("execute search: %v", err)
	}
	if !strings.Contains(got, "Se encontraron 1.234 resultados para 'ls':") {
		t.Fatalf("search result count was not formatted for Spanish: %q", got)
	}
}

func TestRenderGUIStatsUsesLocalizedAndStableSections(t *testing.T) {
	got := renderGUIStats("es", &api.Stats{
		TotalPages: 1234,
		BySection:  map[string]int{"8": 1, "1": 2},
	})
	first, second := strings.Index(got, "Sección 1: 2 páginas"), strings.Index(got, "Sección 8: 1 páginas")
	if !strings.Contains(got, "Estadísticas de la base de datos:") || !strings.Contains(got, "Total de páginas: 1.234") || first < 0 || second < 0 || first >= second {
		t.Fatalf("statistics output is not localized or stable: %q", got)
	}
}
