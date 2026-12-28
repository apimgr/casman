// Package cmd implements CLI commands for the casman client.
package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/apimgr/casman/src/client/api"
	"github.com/apimgr/casman/src/client/logging"
	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/common/theme"
	"golang.org/x/term"
)

// Config holds the CLI configuration.
type Config struct {
	ServerURL     string
	Token         string
	ConfigPath    string
	Format        string
	PagerMode     string
	Color         bool
	Emoji         bool
	EmojiSet      bool
	Quiet         bool
	Verbose       bool
	TUIEnabled    bool
	DisplayMode   string
	TUITheme      string
	TUIMouse      bool
	TUIUnicode    bool
	CacheDir      string
	CacheEnabled  bool
	CacheTTL      time.Duration
	CacheMaxBytes int64
	LogFile       string
	LogLevel      string
	LogRotate     string
	LogKeep       string
	Language      string
	Debug         bool
	APIVersion    string
	Timeout       time.Duration
	Retries       int
	RetryDelay    time.Duration
	Limit         int
	AutoUpdate    bool
}

// Runner handles CLI commands.
type Runner struct {
	client  *api.Client
	config  *Config
	initErr error
	logger  *logging.Logger
}

// New creates a new command runner.
func New(cfg *Config) *Runner {
	if cfg == nil {
		cfg = &Config{}
	}
	if cfg.Format == "" {
		cfg.Format = "table"
	}
	if cfg.Limit <= 0 {
		cfg.Limit = 20
	}
	client := api.NewConfigured(cfg.ServerURL, cfg.Token, cfg.APIVersion, cfg.Timeout, cfg.Retries, cfg.RetryDelay)
	client.SearchLimit = cfg.Limit
	client.Language = cfg.Language
	if cfg.CacheEnabled {
		if err := client.ConfigureResponseCache(cfg.CacheDir, true, cfg.CacheTTL, cfg.CacheMaxBytes); err != nil {
			return &Runner{client: client, config: cfg, initErr: err}
		}
	}
	var logger *logging.Logger
	if cfg.LogFile != "" {
		var err error
		logger, err = logging.New(cfg.LogFile, cfg.LogLevel, cfg.LogRotate, cfg.LogKeep)
		if err != nil {
			return &Runner{client: client, config: cfg, initErr: err}
		}
	}
	return &Runner{
		client: client,
		config: cfg,
		logger: logger,
	}
}

// InitError returns an initialization error such as an unusable configured cache path.
func (r *Runner) InitError() error { return r.initErr }

// Close releases the CLI logger.
func (r *Runner) Close() error {
	if r.logger == nil {
		return nil
	}
	return r.logger.Close()
}

// LogCommand records a command without credentials or request arguments.
func (r *Runner) LogCommand(command, server string) {
	if r.logger != nil {
		r.logger.Debug("command started", "command", command, "server", server)
	}
}

// LogError records a command failure without including request headers.
func (r *Runner) LogError(err error) {
	if r.logger != nil && err != nil {
		r.logger.Error("command failed", "error", err.Error())
	}
}

func (r *Runner) translate(key string, values map[string]string) string {
	return i18n.TranslateFormat(r.config.Language, "cli.client_output."+key, values)
}

// Man displays a man page.
func (r *Runner) Man(name string, section string) error {
	var page *api.ManPage
	var err error

	if section != "" {
		page, err = r.client.GetManPageSection(section, name)
	} else {
		page, err = r.client.GetManPage(name)
	}

	if err != nil {
		return fmt.Errorf("%s: %w", r.translate("fetch_man_failed", nil), err)
	}

	// Choose content format
	content := page.ContentText
	if content == "" {
		// Fall back to cleaning HTML
		content = stripHTML(page.ContentHTML)
	}
	if content == "" {
		content = page.ContentMarkdown
	}
	if content == "" {
		return fmt.Errorf("%s", r.translate("no_content", map[string]string{"name": name}))
	}

	// Format header
	header := ""
	if !r.config.Quiet {
		header = fmt.Sprintf("%s(%s) - %s\n\n", page.Name, page.Section, page.Title)
	}

	return r.writeResult(page, header+content)
}

// Search searches for man pages.
func (r *Runner) Search(query string, section, platform string) error {
	resp, err := r.client.Search(query, section, platform, 1)
	if err != nil {
		return fmt.Errorf("%s: %w", r.translate("search_failed", nil), err)
	}

	var table strings.Builder
	if len(resp.Results) == 0 {
		table.WriteString(r.translate("no_results", map[string]string{"query": query}))
		return r.writeResult(resp, table.String())
	}
	if !r.config.Quiet {
		table.WriteString(r.translate("found_results", map[string]string{"count": i18n.FormatInteger(resp.Total, r.config.Language), "query": query}))
	}
	for _, result := range resp.Results {
		fmt.Fprintf(&table, "  %s\n", r.translate("result_item", map[string]string{
			"name": result.Name, "section": result.Section, "title": result.Title,
		}))
		if !r.config.Quiet && result.Snippet != "" {
			// Clean up snippet
			snippet := strings.ReplaceAll(result.Snippet, "<mark>", "")
			snippet = strings.ReplaceAll(snippet, "</mark>", "")
			fmt.Fprintf(&table, "    %s\n", snippet)
		}
		table.WriteByte('\n')
	}

	if !r.config.Quiet && resp.Total > len(resp.Results) {
		table.WriteString(r.translate("more_results", map[string]string{"count": i18n.FormatInteger(resp.Total-len(resp.Results), r.config.Language)}))
	}
	return r.writeResult(resp, table.String())
}

// List displays one page of the available catalog entries.
func (r *Runner) List(page int) error {
	response, err := r.client.Browse(page)
	if err != nil {
		return fmt.Errorf("%s: %w", r.translate("list_failed", nil), err)
	}
	var table strings.Builder
	fmt.Fprintln(&table, r.translate("list_heading", nil))
	for _, item := range response.Pages {
		fmt.Fprintln(&table, r.translate("list_item", map[string]string{
			"name": item.Name, "section": item.Section, "platform": item.Platform, "title": item.Title,
		}))
	}
	if response.Limit > 0 {
		pages := (response.Total + response.Limit - 1) / response.Limit
		if pages > 0 {
			fmt.Fprintln(&table, r.translate("list_page", map[string]string{
				"page":  i18n.FormatInteger(response.Page, r.config.Language),
				"pages": i18n.FormatInteger(pages, r.config.Language),
			}))
		}
	}
	if len(response.Pages) == 0 {
		table.WriteString(r.translate("list_empty", nil))
	}
	return r.writeResult(response, table.String())
}

// Whatis displays one-line descriptions.
func (r *Runner) Whatis(name string) error {
	results, err := r.client.Whatis(name)
	if err != nil {
		return fmt.Errorf("%s: %w", r.translate("whatis_failed", nil), err)
	}

	if len(results) == 0 {
		return r.writeResult(results, r.translate("nothing_appropriate", map[string]string{"term": name}))
	}
	var table strings.Builder
	for _, result := range results {
		fmt.Fprintln(&table, r.translate("result_item", map[string]string{
			"name": result.Name, "section": result.Section, "title": result.Title,
		}))
	}
	return r.writeResult(results, table.String())
}

// Apropos searches descriptions.
func (r *Runner) Apropos(query string) error {
	results, err := r.client.Apropos(query)
	if err != nil {
		return fmt.Errorf("%s: %w", r.translate("apropos_failed", nil), err)
	}

	if len(results) == 0 {
		return r.writeResult(results, r.translate("nothing_appropriate", map[string]string{"term": query}))
	}
	var table strings.Builder
	for _, result := range results {
		fmt.Fprintln(&table, r.translate("result_item", map[string]string{
			"name": result.Name, "section": result.Section, "title": result.Title,
		}))
	}
	return r.writeResult(results, table.String())
}

// Stats displays database statistics.
func (r *Runner) Stats() error {
	stats, err := r.client.GetStats()
	if err != nil {
		return fmt.Errorf("%s: %w", r.translate("stats_failed", nil), err)
	}

	var table strings.Builder
	fmt.Fprintln(&table, r.translate("stats_heading", nil))
	fmt.Fprintln(&table, r.translate("stats_pages", map[string]string{"count": i18n.FormatInteger(stats.TotalPages, r.config.Language)}))
	fmt.Fprintln(&table, r.translate("stats_sections", map[string]string{"count": i18n.FormatInteger(stats.TotalSections, r.config.Language)}))
	fmt.Fprintln(&table, r.translate("stats_platforms", map[string]string{"count": i18n.FormatInteger(stats.TotalPlatforms, r.config.Language)}))
	fmt.Fprintln(&table, r.translate("stats_languages", map[string]string{"count": i18n.FormatInteger(stats.TotalLanguages, r.config.Language)}))

	if len(stats.BySection) > 0 {
		fmt.Fprintln(&table, "\n"+r.translate("by_section", nil))
		for section, count := range stats.BySection {
			fmt.Fprintln(&table, r.translate("section_count", map[string]string{"section": section, "count": i18n.FormatInteger(count, r.config.Language)}))
		}
	}

	if len(stats.ByPlatform) > 0 {
		fmt.Fprintln(&table, "\n"+r.translate("by_platform", nil))
		for platform, count := range stats.ByPlatform {
			fmt.Fprintln(&table, r.translate("platform_count", map[string]string{"platform": platform, "count": i18n.FormatInteger(count, r.config.Language)}))
		}
	}
	return r.writeResult(stats, table.String())
}

// Sections lists all sections.
func (r *Runner) Sections() error {
	sections, err := r.client.GetSections()
	if err != nil {
		return fmt.Errorf("%s: %w", r.translate("sections_failed", nil), err)
	}

	var table strings.Builder
	fmt.Fprintln(&table, r.translate("sections_heading", nil))
	for _, s := range sections {
		if s.Count > 0 {
			fmt.Fprintf(&table, "  %s  %-30s %s\n", s.ID, s.Name, r.translate("item_count", map[string]string{"count": i18n.FormatInteger(s.Count, r.config.Language)}))
		} else {
			fmt.Fprintf(&table, "  %s  %s\n", s.ID, s.Name)
		}
	}
	return r.writeResult(sections, table.String())
}

// Platforms lists all platforms.
func (r *Runner) Platforms() error {
	platforms, err := r.client.GetPlatforms()
	if err != nil {
		return fmt.Errorf("%s: %w", r.translate("platforms_failed", nil), err)
	}

	var table strings.Builder
	fmt.Fprintln(&table, r.translate("platforms_heading", nil))
	for _, p := range platforms {
		if p.Count > 0 {
			fmt.Fprintf(&table, "  %-12s %s %s\n", p.ID, p.Name, r.translate("item_count", map[string]string{"count": i18n.FormatInteger(p.Count, r.config.Language)}))
		} else {
			fmt.Fprintf(&table, "  %-12s %s\n", p.ID, p.Name)
		}
	}
	return r.writeResult(platforms, table.String())
}

// HealthCheck checks server health.
func (r *Runner) HealthCheck() error {
	healthy, err := r.client.HealthCheck()
	if err != nil {
		return fmt.Errorf("%s: %w", r.translate("health_check_failed", nil), err)
	}

	if healthy {
		return r.writeResult(map[string]string{"status": "healthy"}, r.translate("health_healthy", nil))
	}
	if err := r.writeResult(map[string]string{"status": "degraded"}, r.translate("health_degraded", nil)); err != nil {
		return err
	}
	return fmt.Errorf("%s", r.translate("health_check_unhealthy", nil))
}

func (r *Runner) writeResult(value any, table string) error {
	output, err := formatOutput(value, table, r.config.Format, r.config.Language)
	if err != nil {
		return err
	}
	content := string(output)
	if r.config.Verbose {
		fmt.Fprint(os.Stderr, r.translate("verbose_request", map[string]string{"server": r.client.ServerURL}))
	}
	if r.config.Color && r.config.Format == "table" {
		content = colorizeFirstLine(content)
		output = []byte(content)
	}
	if r.shouldUsePager(content) {
		return r.displayWithPager(content)
	}
	_, err = os.Stdout.Write(output)
	return err
}

func (r *Runner) shouldUsePager(content string) bool {
	stdoutTerminal := term.IsTerminal(int(os.Stdout.Fd()))
	if !stdoutTerminal {
		return false
	}
	if r.config.PagerMode == "always" {
		return true
	}
	if r.config.PagerMode != "auto" || (r.config.Format != "table" && r.config.Format != "plain" && r.config.Format != "") {
		return false
	}
	stdinTerminal := term.IsTerminal(int(os.Stdin.Fd()))
	_, height, err := term.GetSize(int(os.Stdout.Fd()))
	return err == nil && shouldPageOutput(r.config.PagerMode, content, stdinTerminal, stdoutTerminal, os.Getenv("TERM") == "dumb", height, r.config.Format)
}

func shouldPageOutput(mode, content string, stdinTerminal, stdoutTerminal, dumbTerminal bool, height int, format string) bool {
	if !stdoutTerminal {
		return false
	}
	switch mode {
	case "always":
		return true
	case "never":
		return false
	case "auto":
		if dumbTerminal || !stdinTerminal || (format != "table" && format != "plain" && format != "") {
			return false
		}
		return height > 0 && outputLineCount(content) > height
	default:
		return false
	}
}

func outputLineCount(content string) int {
	if content == "" {
		return 0
	}
	lines := strings.Count(content, "\n")
	if !strings.HasSuffix(content, "\n") {
		lines++
	}
	return lines
}

func colorizeFirstLine(content string) string {
	color := theme.TerminalPaletteDark.Primary
	if index := strings.IndexByte(content, '\n'); index >= 0 {
		return "\033[38;5;" + color + "m" + content[:index] + "\033[0m" + content[index:]
	}
	return "\033[38;5;" + color + "m" + content + "\033[0m"
}

func formatOutput(value any, table, format string, languages ...string) ([]byte, error) {
	language := "en"
	if len(languages) > 0 {
		language = i18n.NormalizeLanguage(languages[0])
	}
	switch format {
	case "table", "plain", "":
		return []byte(table), nil
	case "json":
		encoded, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			return nil, errors.New(i18n.TranslateFormat(language, "cli.client_config.json_encoding_failed", map[string]string{"error": err.Error()}))
		}
		return append(encoded, '\n'), nil
	default:
		return nil, errors.New(i18n.TranslateFormat(language, "cli.client_config.unsupported_format", map[string]string{"format": format}))
	}
}

func (r *Runner) displayWithPager(content string) error {
	configured := os.Getenv("PAGER")
	var candidates [][]string
	if configured != "" {
		fields := strings.Fields(configured)
		if len(fields) > 0 {
			candidates = append(candidates, fields)
		}
	} else {
		candidates = append(candidates, []string{"less"}, []string{"more"})
	}

	for _, args := range candidates {
		path, err := exec.LookPath(args[0])
		if err != nil {
			continue
		}
		cmd := exec.Command(path, args[1:]...)
		cmd.Stdin = strings.NewReader(content)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if filepath.Base(args[0]) == "less" && isEnvUnset("LESS") {
			cmd.Env = append(os.Environ(), "LESS=FRX")
		}
		if err := cmd.Start(); err != nil {
			continue
		}
		_ = cmd.Wait()
		return nil
	}
	_, err := os.Stdout.Write([]byte(content))
	return err
}

func isEnvUnset(name string) bool {
	for _, entry := range os.Environ() {
		key, _, ok := strings.Cut(entry, "=")
		if ok && key == name {
			return false
		}
	}
	return true
}

// stripHTML removes HTML tags from content.
func stripHTML(html string) string {
	// Remove script and style content (separate regexes - Go doesn't support backreferences)
	reScript := regexp.MustCompile(`(?is)<script[^>]*>.*?</script>`)
	html = reScript.ReplaceAllString(html, "")
	reStyle := regexp.MustCompile(`(?is)<style[^>]*>.*?</style>`)
	html = reStyle.ReplaceAllString(html, "")

	// Remove HTML tags
	reTags := regexp.MustCompile(`<[^>]*>`)
	text := reTags.ReplaceAllString(html, "")

	// Decode common HTML entities
	text = strings.ReplaceAll(text, "&nbsp;", " ")
	text = strings.ReplaceAll(text, "&amp;", "&")
	text = strings.ReplaceAll(text, "&lt;", "<")
	text = strings.ReplaceAll(text, "&gt;", ">")
	text = strings.ReplaceAll(text, "&quot;", "\"")
	text = strings.ReplaceAll(text, "&#39;", "'")

	// Normalize whitespace
	reSpace := regexp.MustCompile(`\s+`)
	text = reSpace.ReplaceAllString(text, " ")

	return strings.TrimSpace(text)
}
