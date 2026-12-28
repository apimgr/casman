package banner

import (
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
)

func TestPublicURLUsesConfiguredBasePathAndCanonicalPorts(t *testing.T) {
	cases := []struct{ proto, host, port, base, want string }{
		{"https", "docs.example", "443", "/manual", "https://docs.example/manual/"},
		{"http", "docs.example", "8080", "/", "http://docs.example:8080/"},
		{"https", "2001:db8::1", "8443", "/manual", "https://[2001:db8::1]:8443/manual/"},
	}
	for _, test := range cases {
		if got := PublicURL(test.proto, test.host, test.port, test.base); got != test.want {
			t.Errorf("PublicURL() = %q, want %q", got, test.want)
		}
	}
	if got := PublicURL("http", "", "8080", "/"); got != "" {
		t.Errorf("unresolved host produced URL %q", got)
	}
}

func TestResolveFQDNSkipsLocalhostAndUsesNextDomain(t *testing.T) {
	t.Setenv("DOMAIN", "localhost,docs.example.test")
	if got := ResolveFQDN("development"); got != "docs.example.test" {
		t.Fatalf("ResolveFQDN() = %q, want docs.example.test", got)
	}
}

func TestBuildInfoUsesLocalizedStartupDateAndConfiguredTimezone(t *testing.T) {
	t.Setenv("TZ", "America/New_York")
	now := time.Date(2026, time.December, 1, 17, 0, 0, 0, time.UTC)

	info := BuildInfo("1.2.3", "production", "https", "443", "/", "es", now)
	want := i18n.FormatTimeInZone(now, "es", "America/New_York")
	if info.StartupDatetime != want || !strings.Contains(info.StartupDatetime, "01/12/2026") {
		t.Fatalf("Spanish startup date = %q, want localized New York date %q", info.StartupDatetime, want)
	}
	if strings.Contains(info.StartupDatetime, "December") {
		t.Fatalf("Spanish startup date contains an English month: %q", info.StartupDatetime)
	}
}

func TestRenderHonorsResponsiveWidthsAndPlainOutput(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	info := ServerBannerInfo{AppName: "CASMAN", Version: "1.2.3", AppMode: "production", URLs: []string{"https://docs.example/manual/"}}
	for _, width := range []int{80, 65, 45} {
		got := Render(info, width)
		if strings.ContainsAny(got, "🚀🌐") || !strings.Contains(got, "CASMAN · 1.2.3") || !strings.Contains(got, "Server started on") {
			t.Errorf("plain banner at width %d = %q", width, got)
		}
	}
	if got := Render(info, 30); strings.ContainsAny(got, "🚀🌐") || !strings.Contains(got, "CASMAN") {
		t.Errorf("plain micro banner = %q", got)
	}
}

func TestResponsiveBannerBreakpointsAndExtras(t *testing.T) {
	info := ServerBannerInfo{
		AppName: "CASMAN", Version: "1.2.3", AppMode: "production",
		StartupDatetime: "December 01, 2026 at 12:00:00 EST",
		URLs:            []string{"https://docs.example:8443/manual/"},
		OnionAddress:    "hidden.onion", I2PAddress: "site.b32.i2p", SMTPAddress: "mail.example:25",
	}
	full := renderLayout(info, 80, false, false)
	for _, expected := range []string{"CASMAN", "📦 1.2.3", "🚀", "🔒 Running in mode: production", "📡 Listening on https://docs.example:8443/manual/", "🧅 Tor: http://hidden.onion", "🔗 I2P: http://site.b32.i2p", "📧 SMTP: mail.example:25", "✅ Server started on"} {
		if !strings.Contains(full, expected) {
			t.Errorf("full banner missing %q: %s", expected, full)
		}
	}
	compact := renderLayout(info, 60, false, false)
	if strings.Contains(compact, "____") || !strings.Contains(compact, "🚀") || !strings.Contains(compact, "Tor: http://hidden.onion") || !strings.Contains(compact, "Server started on") {
		t.Errorf("compact layout mismatch: %s", compact)
	}
	minimal := renderLayout(info, 40, false, false)
	if strings.ContainsAny(minimal, "🚀🌐") || !strings.Contains(minimal, "hidden.onion") || !strings.Contains(minimal, "Listening on https://docs.example:8443/manual/") {
		t.Errorf("minimal layout mismatch: %s", minimal)
	}
	micro := renderLayout(info, 39, false, false)
	if strings.Contains(micro, "\n") && strings.Count(micro, "\n") != 1 || !strings.Contains(micro, "CASMAN https://docs.example:8443/manual/") {
		t.Errorf("micro layout mismatch: %s", micro)
	}
}

type captureBannerWriter struct {
	calls int
	value []byte
}

func (w *captureBannerWriter) WriteBanner(value []byte) error {
	w.calls++
	w.value = append([]byte(nil), value...)
	return nil
}

func TestWriteServerStartupBannerWritesOnceAndKeepsPlainExtras(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	info := ServerBannerInfo{
		AppName: "CASMAN", Version: "1.2.3", AppMode: "debug", Debug: true,
		StartupDatetime: "December 01, 2026 at 12:00:00 EST",
		URLs:            []string{"https://docs.example/manual/"}, OnionAddress: "hidden.onion",
		I2PAddress: "site.b32.i2p", SMTPAddress: "mail.example:25", AdminToken: "secret",
	}
	writer := &captureBannerWriter{}
	if err := WriteServerStartupBanner(info, writer); err != nil {
		t.Fatal(err)
	}
	if writer.calls != 1 {
		t.Fatalf("banner write count = %d, want 1", writer.calls)
	}
	output := string(writer.value)
	for _, expected := range []string{"CASMAN · 1.2.3", "Running in mode: development [debugging]", info.StartupDatetime, "Tor: http://hidden.onion", "I2P: http://site.b32.i2p", "Admin token (shown once): secret"} {
		if !strings.Contains(output, expected) {
			t.Errorf("banner output missing %q: %s", expected, output)
		}
	}
	for _, forbidden := range []string{"🚀", "🌐"} {
		if strings.Contains(output, forbidden) {
			t.Errorf("plain banner unexpectedly contains %q: %s", forbidden, output)
		}
	}
}

func TestBannerLocalizedListeningAndAdminTokenLabels(t *testing.T) {
	info := ServerBannerInfo{AppName: "CASMAN", Version: "1.2.3", AppMode: "production", Lang: "es", URLs: []string{"https://docs.example"}}
	if got := renderLayout(info, 80, false, false); !strings.Contains(got, "Escuchando en https://docs.example") {
		t.Fatalf("Spanish listening label missing: %s", got)
	}
	info.AdminToken = "secret"
	if got := renderLayout(info, 80, true, false); !strings.Contains(got, "Token de administrador (se muestra una sola vez): secret") {
		t.Fatalf("Spanish admin-token label missing: %s", got)
	}
}

func TestRenderUsesConfiguredLocaleForStartupLabels(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	info := ServerBannerInfo{
		AppName: "CASMAN", Version: "1.2.3", AppMode: "production", Lang: "es",
		StartupDatetime: "1 de diciembre de 2026",
	}
	output := Render(info, 80)
	for _, expected := range []string{"En ejecución en modo: production", "Servidor iniciado el 1 de diciembre de 2026"} {
		if !strings.Contains(output, expected) {
			t.Errorf("localized banner missing %q: %s", expected, output)
		}
	}
}
