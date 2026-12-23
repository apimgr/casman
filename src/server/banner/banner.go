// Package banner renders the server's single startup banner.
package banner

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	commonbanner "github.com/apimgr/casman/src/common/banner"
	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/common/theme"
	"github.com/apimgr/casman/src/paths"
	"github.com/apimgr/casman/src/ssl"
)

// ServerBannerInfo contains values resolved by the server startup flow.
type ServerBannerInfo struct {
	AppName         string
	Version         string
	AppMode         string
	StartupDatetime string
	URLs            []string
	OnionAddress    string
	I2PAddress      string
	SMTPAddress     string
	AdminToken      string
	ForceColor      *bool
	ForceEmoji      *bool
	Lang            string
	Debug           bool
}

// ResolveFQDN follows the startup-only FQDN priority order in AI.md.
func ResolveFQDN(mode ...string) string {
	devMode := len(mode) > 0 && (mode[0] == "development" || mode[0] == "debug")
	for _, domain := range ssl.GetAllDomains(paths.ProjectName, devMode) {
		if value := validDisplayHost(domain); value != "" {
			return value
		}
	}
	if value, err := os.Hostname(); err == nil {
		if ssl.IsValidHost(value, devMode, paths.ProjectName) {
			return value
		}
	}
	if value := strings.TrimSpace(os.Getenv("HOSTNAME")); ssl.IsValidHost(value, devMode, paths.ProjectName) {
		return value
	}
	return ssl.GetFQDN(paths.ProjectName, devMode)
}

// PublicURL constructs the public URL without substituting a guessed host.
func PublicURL(proto, fqdn, port, baseURL string) string {
	if fqdn == "" {
		return ""
	}
	host := fqdn
	if net.ParseIP(strings.Trim(host, "[]")) != nil && strings.Contains(host, ":") {
		host = "[" + strings.Trim(host, "[]") + "]"
	}
	if port != "" && (proto != "http" || port != "80") && (proto != "https" || port != "443") {
		host = net.JoinHostPort(strings.Trim(host, "[]"), port)
	}
	prefix := strings.TrimSpace(baseURL)
	if prefix == "" || prefix == "/" {
		prefix = ""
	} else {
		prefix = "/" + strings.Trim(prefix, "/")
	}
	return (&url.URL{Scheme: proto, Host: host, Path: prefix + "/"}).String()
}

// Render produces a width-aware banner as one string.
func Render(info ServerBannerInfo, width int) string {
	if info.AppName == "" {
		info.AppName = strings.ToUpper(paths.ProjectName)
	}
	if width <= 0 {
		width = 80
	}
	colorPreference := "auto"
	forceColor := false
	if info.ForceColor != nil {
		if *info.ForceColor {
			colorPreference = "yes"
			forceColor = true
		} else {
			colorPreference = "no"
		}
	}
	emojiEnabled := theme.EmojiEnabled()
	if info.ForceEmoji != nil {
		emojiEnabled = theme.EmojiEnabledWithPreference(fmt.Sprint(*info.ForceEmoji), true)
	}
	plain := !emojiEnabled || os.Getenv("NO_COLOR") != "" || strings.EqualFold(strings.TrimSpace(os.Getenv("TERM")), "dumb")
	color := theme.ColorEnabledCLI(colorPreference) && (forceColor || theme.ColorEnabled(colorPreference))
	plain = plain || !term.IsTerminal(int(os.Stdout.Fd()))
	return renderLayout(info, width, plain, color)
}

type bannerLine struct{ plain, fancy string }

func iconLine(icon, text string) bannerLine { return bannerLine{plain: text, fancy: icon + " " + text} }

func bannerGroups(info ServerBannerInfo) [][]bannerLine {
	mode := info.AppMode
	if mode == "debug" {
		mode = "development"
	}
	if info.Debug {
		mode += debugSuffix(true, info.Lang)
	}
	groups := [][]bannerLine{
		{{plain: info.AppName + " · " + info.Version, fancy: "🚀 " + info.AppName + " · 📦 " + info.Version}},
		{iconLine(modeIcon(info.AppMode), translated(info.Lang, "cli.running_in_mode_label", "Running in mode")+": "+mode)},
	}
	var overlays []bannerLine
	for _, item := range []struct{ icon, key, value string }{
		{"🧅", "cli.banner_onion_label", overlayURL(info.OnionAddress)},
		{"🔗", "cli.banner_i2p_label", overlayURL(info.I2PAddress)},
		{"📧", "cli.banner_smtp_label", info.SMTPAddress},
	} {
		if item.value != "" {
			overlays = append(overlays, iconLine(item.icon, translated(info.Lang, item.key, "")+": "+item.value))
		}
	}
	if len(overlays) > 0 {
		groups = append(groups, overlays)
	}
	var listening []bannerLine
	for _, address := range info.URLs {
		listening = append(listening, iconLine("📡", translated(info.Lang, "cli.banner_listening_label", "Listening on")+" "+address))
	}
	listening = append(listening, iconLine("✅", translated(info.Lang, "cli.banner_started_label", "Server started on")+" "+info.StartupDatetime))
	return append(groups, listening)
}

func renderLayout(info ServerBannerInfo, width int, plain, color bool) string {
	groups := bannerGroups(info)
	shared := commonbanner.Banner{Micro: info.AppName}
	if len(info.URLs) > 0 {
		shared.Micro += " " + info.URLs[0]
	}
	for _, group := range groups {
		lines := make([]commonbanner.Line, 0, len(group))
		for _, line := range group {
			p, f := line.plain, line.fancy
			if color {
				p, f = bannerColor(p, true), bannerColor(f, true)
			}
			lines = append(lines, commonbanner.Line{Plain: p, Fancy: f})
		}
		shared.Groups = append(shared.Groups, lines)
	}
	if info.AdminToken != "" {
		line := fmt.Sprintf("%s: %s", translated(info.Lang, "cli.banner_admin_token_label", "Admin token (shown once)"), info.AdminToken)
		if color {
			line = bannerColor(line, true)
		}
		shared.After = append(shared.After, line)
	}
	return commonbanner.RenderAtWidth(shared, width, plain)
}

func modeIcon(mode string) string {
	if mode == "development" || mode == "debug" {
		return "🔧"
	}
	return "🔒"
}

func debugSuffix(debug bool, lang string) string {
	if !debug {
		return ""
	}
	return " [" + translated(lang, "cli.debugging_label", "debugging") + "]"
}

func translated(lang, key, fallback string) string {
	value := i18n.Translate(lang, key)
	if value == key {
		return fallback
	}
	return value
}

func bannerColor(value string, enabled bool) string {
	if !enabled {
		return value
	}
	return "\x1b[1;36m" + value + "\x1b[0m"
}

// PrintServerStartupBanner renders and writes the banner in one operation.
func PrintServerStartupBanner(info ServerBannerInfo) {
	_ = WriteServerStartupBanner(info, stdoutBannerWriter{})
}

type stdoutBannerWriter struct{}

func (stdoutBannerWriter) WriteBanner(value []byte) error {
	_, err := os.Stdout.Write(value)
	return err
}

// WriteServerStartupBanner writes the complete banner in one operation.
func WriteServerStartupBanner(info ServerBannerInfo, writer interface{ WriteBanner([]byte) error }) error {
	if info.AppName == "" {
		info.AppName = strings.ToUpper(paths.ProjectName)
	}
	fd := int(os.Stdout.Fd())
	width, _, err := term.GetSize(fd)
	if err != nil || width <= 0 {
		width = 80
	}
	emojiEnabled := theme.EmojiEnabled()
	if info.ForceEmoji != nil {
		emojiEnabled = theme.EmojiEnabledWithPreference(fmt.Sprint(*info.ForceEmoji), true)
	}
	plain := !term.IsTerminal(fd) || os.Getenv("NO_COLOR") != "" || strings.EqualFold(strings.TrimSpace(os.Getenv("TERM")), "dumb") || !emojiEnabled
	return commonbanner.Write(toCommonBanner(info), width, plain, writer.WriteBanner)
}

func toCommonBanner(info ServerBannerInfo) commonbanner.Banner {
	if info.AppName == "" {
		info.AppName = strings.ToUpper(paths.ProjectName)
	}
	colorPreference := "auto"
	forceColor := false
	if info.ForceColor != nil {
		if *info.ForceColor {
			colorPreference, forceColor = "yes", true
		} else {
			colorPreference = "no"
		}
	}
	color := theme.ColorEnabledCLI(colorPreference) && (forceColor || theme.ColorEnabled(colorPreference))
	groups := bannerGroups(info)
	b := commonbanner.Banner{Micro: info.AppName}
	if len(info.URLs) > 0 {
		b.Micro += " " + info.URLs[0]
	}
	for _, group := range groups {
		lines := make([]commonbanner.Line, 0, len(group))
		for _, line := range group {
			plain, fancy := line.plain, line.fancy
			if color {
				plain, fancy = bannerColor(plain, true), bannerColor(fancy, true)
			}
			lines = append(lines, commonbanner.Line{Plain: plain, Fancy: fancy})
		}
		b.Groups = append(b.Groups, lines)
	}
	if info.AdminToken != "" {
		line := fmt.Sprintf("%s: %s", translated(info.Lang, "cli.banner_admin_token_label", "Admin token (shown once)"), info.AdminToken)
		if color {
			line = bannerColor(line, true)
		}
		b.After = append(b.After, line)
	}
	return b
}

// BuildInfo resolves startup-only display values from the effective config.
func BuildInfo(version, mode, proto, port, baseURL string, now time.Time) ServerBannerInfo {
	info := ServerBannerInfo{AppName: strings.ToUpper(paths.ProjectName), Version: version, AppMode: mode}
	if now.IsZero() {
		now = time.Now()
	}
	tz := strings.TrimSpace(os.Getenv("TZ"))
	if tz == "" {
		tz = "America/New_York"
	}
	location, err := time.LoadLocation(tz)
	if err != nil {
		location, _ = time.LoadLocation("America/New_York")
	}
	now = now.In(location)
	info.StartupDatetime = now.Format("January 02, 2006 at 15:04:05 MST")
	if value := PublicURL(proto, ResolveFQDN(mode), port, baseURL); value != "" {
		info.URLs = append(info.URLs, value)
	}
	return info
}

func overlayURL(address string) string {
	if address == "" || strings.Contains(address, "://") {
		return address
	}
	return "http://" + address
}

func validDisplayHost(value string) string {
	value = strings.TrimSpace(value)
	value = strings.Trim(value, "[]")
	if strings.EqualFold(value, "localhost") || net.ParseIP(value) != nil && net.ParseIP(value).IsLoopback() {
		return ""
	}
	if strings.ContainsAny(value, " /\\?#@") || value == "" {
		return ""
	}
	return value
}
