package tui

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/apimgr/casman/src/client/api"
	"github.com/apimgr/casman/src/common/i18n"
)

func newTestModel() model {
	ti := textinput.New()
	delegate := list.NewDefaultDelegate()
	l := list.New([]list.Item{}, delegate, 80, 20)
	home := list.New(commandMenuItems("en"), list.NewDefaultDelegate(), 80, 20)
	vp := viewport.New(80, 20)
	return model{
		client:      api.New("http://example.com", ""),
		serverURL:   "http://example.com",
		state:       viewSearch,
		searchInput: ti,
		homeList:    home,
		resultsList: l,
		viewport:    vp,
	}
}

func TestCommandMenuCoversCLICommands(t *testing.T) {
	items := commandMenuItems("en")
	want := []string{"Man page", "Search", "List pages", "Whatis", "Apropos", "Statistics", "Sections", "Platforms", "Health"}
	if len(items) != len(want) {
		t.Fatalf("menu has %d commands, want %d", len(items), len(want))
	}
	for i, item := range items {
		got, ok := item.(commandItem)
		if !ok || got.Title() != want[i] {
			t.Errorf("menu item %d = %#v, want %q", i, item, want[i])
		}
	}
}

func TestCommandMenuUsesConfiguredLanguage(t *testing.T) {
	items := commandMenuItems("es")
	first, ok := items[0].(commandItem)
	if !ok || first.action != "man page" || first.Title() != "Página man" || !strings.Contains(first.Description(), "Ver una página") {
		t.Fatalf("Spanish menu item = %#v", first)
	}
	if got := items[1].(commandItem).Title(); got != "Buscar" {
		t.Fatalf("Spanish search label = %q, want Buscar", got)
	}
}

func TestRunWithPreferencesLocalizesLoggerErrors(t *testing.T) {
	client := api.New("http://example.com", "")
	client.Language = "es"
	err := RunWithPreferences(client, Preferences{LogFile: t.TempDir()})
	want := i18n.Translate("es", "cli.client_config.logger_setup_failed")
	if err == nil || err.Error() != want {
		t.Fatalf("logger setup error = %v, want %q", err, want)
	}
	if errors.Unwrap(err) == nil {
		t.Fatalf("logger setup error did not preserve its cause: %v", err)
	}
}

func TestTUIListLoadsRequestedPage(t *testing.T) {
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
	m := newTestModel()
	m.client = api.New(server.URL, "")
	m.language = "en"
	m.queryAction = "list"
	message := m.doQuery("2")()
	result, ok := message.(searchResultMsg)
	if !ok || result.err != nil || len(result.results) != 1 || !strings.Contains(result.heading, "Page 2 of 2") {
		t.Fatalf("list page message = %#v", message)
	}
}

func TestTUIListBlankInputLoadsFirstPage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/browse" || r.URL.Query().Get("page") != "1" {
			t.Errorf("browse request = %s?%s, want /api/v1/browse?page=1", r.URL.Path, r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode(api.BrowseResponse{
			Pages: []api.ManPageSummary{{Name: "ls", Section: "1", Title: "list files", Platform: "linux"}},
			Total: 51, Page: 1, Limit: 50,
		})
	}))
	defer server.Close()
	m := newTestModel()
	m.client = api.New(server.URL, "")
	m.language = "en"
	m.queryAction = "list"
	m.searchInput.SetValue("")
	_, command := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if command == nil {
		t.Fatal("blank list submission did not request page 1")
	}
	message := command()
	result, ok := message.(searchResultMsg)
	if !ok || result.err != nil || len(result.results) != 1 || !strings.Contains(result.heading, "Page 1 of 2") {
		t.Fatalf("blank list submission = %#v", message)
	}
}

func TestParseManQuery(t *testing.T) {
	for _, test := range []struct{ input, name, section string }{
		{"ls", "ls", ""},
		{"ls(1)", "ls", "1"},
		{"5 passwd", "passwd", "5"},
	} {
		name, section := parseManQuery(test.input)
		if name != test.name || section != test.section {
			t.Errorf("parseManQuery(%q) = %q, %q; want %q, %q", test.input, name, section, test.name, test.section)
		}
	}
}

func TestResultItem(t *testing.T) {
	i := resultItem{name: "ls", section: "1", title: "list files"}
	if i.Title() != "ls(1)" {
		t.Errorf("Title() = %q, want ls(1)", i.Title())
	}
	if i.Description() != "list files" {
		t.Errorf("Description() = %q, want list files", i.Description())
	}
	i.platform = "linux"
	if i.Description() != "[linux] list files" {
		t.Errorf("Description() with platform = %q, want [linux] list files", i.Description())
	}
	if i.FilterValue() != "ls" {
		t.Errorf("FilterValue() = %q, want ls", i.FilterValue())
	}
}

func TestStripBasicHTML(t *testing.T) {
	cases := map[string]string{
		"<p>Hello <b>world</b></p>":         "Hello world",
		"no tags":                           "no tags",
		"a &amp; b &lt;c&gt; &quot;q&quot;": "a & b <c> \"q\"",
		"":                                  "",
		"<unclosed":                         "<unclosed",
	}
	for in, want := range cases {
		if got := stripBasicHTML(in); got != want {
			t.Errorf("stripBasicHTML(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestModelInit(t *testing.T) {
	m := newTestModel()
	if m.Init() == nil {
		t.Error("Init() returned nil cmd")
	}
}

func TestFormatManPage(t *testing.T) {
	m := newTestModel()

	page := &api.ManPage{
		Name: "ls", Section: "1", Title: "list files",
		Platform:    "linux",
		ContentText: "usage: ls",
		SeeAlso: []api.SeeAlsoEntry{
			{Name: "dir", Section: "1"},
			{Name: "vdir"},
		},
	}
	out := m.formatManPage(page)
	if !strings.Contains(out, "usage: ls") {
		t.Errorf("missing content: %q", out)
	}
	if !strings.Contains(out, "Platform: linux") {
		t.Errorf("missing platform: %q", out)
	}
	if !strings.Contains(out, "dir(1)") || !strings.Contains(out, "vdir") {
		t.Errorf("missing see-also entries: %q", out)
	}
}

func TestFormatManPage_MarkdownFallback(t *testing.T) {
	m := newTestModel()
	page := &api.ManPage{Name: "ls", Section: "1", ContentMarkdown: "# usage"}
	out := m.formatManPage(page)
	if !strings.Contains(out, "# usage") {
		t.Errorf("missing markdown content: %q", out)
	}
}

func TestFormatManPage_HTMLFallback(t *testing.T) {
	m := newTestModel()
	page := &api.ManPage{Name: "ls", Section: "1", ContentHTML: "<p>usage</p>"}
	out := m.formatManPage(page)
	if !strings.Contains(out, "usage") {
		t.Errorf("missing stripped html content: %q", out)
	}
}

func TestViewSearch(t *testing.T) {
	m := newTestModel()
	out := m.viewSearch()
	if !strings.Contains(out, "Enter a command name") {
		t.Errorf("unexpected viewSearch: %q", out)
	}

	m.searching = true
	out = m.viewSearch()
	if !strings.Contains(out, "Searching...") {
		t.Errorf("unexpected viewSearch while searching: %q", out)
	}
}

func TestInteractiveTUIViewUsesConfiguredLanguage(t *testing.T) {
	m := newTestModel()
	m.language = "es"
	if got := m.viewSearch(); !strings.Contains(got, "Buscar páginas man") || !strings.Contains(got, "Introduce un nombre de comando") {
		t.Fatalf("Spanish search view = %q", got)
	}
	if got := m.viewHelp(); !strings.Contains(got, "Intro: ejecutar") || strings.Contains(got, "enter: run") {
		t.Fatalf("Spanish search help = %q", got)
	}
	m.state = viewHome
	m.homeList.Title = tuiText(m.language, "home_title")
	m.homeList.SetItems(commandMenuItems(m.language))
	if got := m.View(); !strings.Contains(got, "CASMAN") || !strings.Contains(got, "Buscar") || !strings.Contains(got, "📡 Servidor: http://example.com") || strings.Contains(got, "📡  Servidor: http://example.com") || strings.Contains(got, "Server: http://example.com") {
		t.Fatalf("Spanish home view = %q", got)
	}
}

func TestViewResults_Empty(t *testing.T) {
	m := newTestModel()
	out := m.viewResults()
	if !strings.Contains(out, "No results found") {
		t.Errorf("unexpected viewResults: %q", out)
	}
}

func TestViewResults_WithItems(t *testing.T) {
	m := newTestModel()
	m.results = []api.SearchResult{{Name: "ls", Section: "1"}}
	out := m.viewResults()
	if out == "" {
		t.Error("viewResults returned empty string with items present")
	}
}

func TestViewManPage_Loading(t *testing.T) {
	m := newTestModel()
	out := m.viewManPage()
	if !strings.Contains(out, "Loading...") {
		t.Errorf("unexpected viewManPage: %q", out)
	}
}

func TestViewManPage_WithPage(t *testing.T) {
	m := newTestModel()
	m.manPage = &api.ManPage{Name: "ls"}
	m.viewport.SetContent("usage: ls")
	out := m.viewManPage()
	if !strings.Contains(out, "usage: ls") {
		t.Errorf("unexpected viewManPage: %q", out)
	}
}

func TestViewHelp(t *testing.T) {
	m := newTestModel()
	cases := []struct {
		state viewState
		want  string
	}{
		{viewHome, "navigate"},
		{viewSearch, "enter: run"},
		{viewResults, "navigate"},
		{viewManPage, "scroll"},
	}
	for _, c := range cases {
		m.state = c.state
		if got := m.viewHelp(); !strings.Contains(got, c.want) {
			t.Errorf("viewHelp(state=%v) = %q, want to contain %q", c.state, got, c.want)
		}
	}
}

func TestView_Quitting(t *testing.T) {
	m := newTestModel()
	m.quitting = true
	if got := m.View(); got != "" {
		t.Errorf("View() while quitting = %q, want empty", got)
	}
}

func TestView_WithError(t *testing.T) {
	m := newTestModel()
	newModel, _ := m.Update(searchResultMsg{err: errTest("boom")})
	updated := newModel.(model)
	if updated.state != viewSearch {
		t.Fatalf("error changed the active view to %v, want the search view to retain focus", updated.state)
	}
	out := updated.View()
	helpIndex := strings.LastIndex(out, updated.viewHelp())
	errorIndex := strings.LastIndex(out, "Error: boom")
	if errorIndex < helpIndex || errorIndex < 0 {
		t.Errorf("View() error is not in the bottom status line: %q", out)
	}
}

func TestResultOperationNameUsesKnownTranslationKeys(t *testing.T) {
	for _, test := range []struct{ operation, want string }{
		{"man", "Man page"},
		{"search", "Search"},
		{"whatis", "Whatis"},
		{"apropos", "Apropos"},
	} {
		if got := resultOperationName("en", test.operation); got != test.want {
			t.Errorf("resultOperationName(%q) = %q, want %q", test.operation, got, test.want)
		}
	}
	if got := resultOperationName("en", "unexpected"); got != "Translation unavailable" {
		t.Errorf("unknown result operation = %q, want a safe translated fallback", got)
	}
}

type errTest string

func (e errTest) Error() string { return string(e) }

func TestUpdate_WindowSize(t *testing.T) {
	m := newTestModel()
	newM, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	mm := newM.(model)
	if mm.width != 100 || mm.height != 40 {
		t.Errorf("width/height = %d/%d, want 100/40", mm.width, mm.height)
	}
}

func TestUpdate_QuitFromSearch(t *testing.T) {
	m := newTestModel()
	newM, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	mm := newM.(model)
	if !mm.quitting {
		t.Error("expected quitting = true")
	}
	if cmd == nil {
		t.Error("expected tea.Quit cmd")
	}
}

func TestUpdate_QBackFromResults(t *testing.T) {
	m := newTestModel()
	m.state = viewResults
	newM, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	mm := newM.(model)
	if mm.state != viewHome {
		t.Errorf("state = %v, want viewHome", mm.state)
	}
}

func TestUpdate_EscFromResults(t *testing.T) {
	m := newTestModel()
	m.state = viewResults
	newM, _ := m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	mm := newM.(model)
	if mm.state != viewHome {
		t.Errorf("state = %v, want viewHome", mm.state)
	}
}

func TestUpdate_EscFromManPage(t *testing.T) {
	m := newTestModel()
	m.state = viewManPage
	newM, _ := m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	mm := newM.(model)
	if mm.state != viewHome {
		t.Errorf("state = %v, want viewHome", mm.state)
	}
}

func TestUpdate_EnterSearchEmptyQuery(t *testing.T) {
	m := newTestModel()
	newM, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	mm := newM.(model)
	if mm.searching {
		t.Error("should not start searching on empty query")
	}
	_ = cmd
}

func TestUpdate_EnterSearchWithQuery(t *testing.T) {
	m := newTestModel()
	m.searchInput.SetValue("ls")
	newM, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	mm := newM.(model)
	if !mm.searching {
		t.Error("expected searching = true")
	}
	if cmd == nil {
		t.Error("expected doSearch cmd")
	}
}

func TestUpdate_SearchResultMsg_Error(t *testing.T) {
	m := newTestModel()
	newM, _ := m.Update(searchResultMsg{err: errTest("failed")})
	mm := newM.(model)
	if mm.err == nil {
		t.Error("expected err to be set")
	}
	if mm.searching {
		t.Error("searching should be false after result")
	}
}

func TestUpdate_SearchResultMsg_Success(t *testing.T) {
	m := newTestModel()
	newM, _ := m.Update(searchResultMsg{results: []api.SearchResult{{Name: "ls", Section: "1"}}})
	mm := newM.(model)
	if mm.state != viewResults {
		t.Errorf("state = %v, want viewResults", mm.state)
	}
	if len(mm.results) != 1 {
		t.Errorf("results len = %d, want 1", len(mm.results))
	}
}

func TestUpdate_ManPageMsg_Error(t *testing.T) {
	m := newTestModel()
	newM, _ := m.Update(manPageMsg{err: errTest("failed")})
	mm := newM.(model)
	if mm.err == nil {
		t.Error("expected err to be set")
	}
}

func TestUpdate_ManPageMsg_Success(t *testing.T) {
	m := newTestModel()
	newM, _ := m.Update(manPageMsg{page: &api.ManPage{Name: "ls", ContentText: "usage: ls"}})
	mm := newM.(model)
	if mm.state != viewManPage {
		t.Errorf("state = %v, want viewManPage", mm.state)
	}
	if mm.manPage == nil {
		t.Fatal("manPage not set")
	}
}

func TestDoSearch(t *testing.T) {
	m := newTestModel()
	cmd := m.doSearch("ls")
	if cmd == nil {
		t.Fatal("doSearch returned nil cmd")
	}
	msg := cmd()
	if _, ok := msg.(searchResultMsg); !ok {
		t.Errorf("cmd() returned %T, want searchResultMsg", msg)
	}
}

func TestFetchManPage(t *testing.T) {
	m := newTestModel()
	cmd := m.fetchManPage("ls", "1")
	if cmd == nil {
		t.Fatal("fetchManPage returned nil cmd")
	}
	msg := cmd()
	if _, ok := msg.(manPageMsg); !ok {
		t.Errorf("cmd() returned %T, want manPageMsg", msg)
	}
}
