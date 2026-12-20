package handler

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/model"
	"github.com/apimgr/casman/src/server/template"
)

type overlayPageTorBackend struct{ hostname string }

func (backend overlayPageTorBackend) TorAvailable() bool      { return true }
func (backend overlayPageTorBackend) TorStatus() string       { return "healthy" }
func (backend overlayPageTorBackend) TorOnionAddress() string { return backend.hostname }

func TestOverlayAccessSectionsUseLocalizedCopy(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Server.Tor = &config.TorConfig{Expose: true}
	h.cfg.Server.I2P = &config.I2PConfig{Enabled: true, Expose: true}
	h.SetI2PHealthBackend(testI2PHealthBackend{info: model.I2PInfo{
		Enabled: true, Running: true, Status: "healthy", Hostname: strings.Repeat("a", 52) + ".b32.i2p",
	}})
	previousTorBackend := torBackend
	SetTorBackend(overlayPageTorBackend{hostname: strings.Repeat("a", 56) + ".onion"})
	t.Cleanup(func() { SetTorBackend(previousTorBackend) })

	request := httptest.NewRequest("GET", "/server/help", nil)
	request.Header.Set("Accept-Language", "es")
	data := &template.ServerPageData{Request: request}
	h.appendOverlayAccessSections(data)
	if len(data.Sections) != 2 {
		t.Fatalf("overlay sections = %d, want Tor and I2P", len(data.Sections))
	}
	for _, expected := range []string{"Acceso mediante Tor", "Acceso mediante I2P", "Descargar Tor Browser", "Abrir la dirección I2P", "Tor oculta tu dirección IP"} {
		if !strings.Contains(data.ContentMarkdown, expected) {
			t.Errorf("localized overlay content missing %q: %s", expected, data.ContentMarkdown)
		}
	}
	if !strings.Contains(data.ContentMarkdown, "http://"+strings.Repeat("a", 52)+".b32.i2p") {
		t.Errorf("I2P address missing from overlay content: %s", data.ContentMarkdown)
	}
	for _, untranslated := range []string{"Tor Access", "I2P Access", "Download Tor Browser"} {
		if strings.Contains(data.ContentMarkdown, untranslated) {
			t.Errorf("overlay content contains untranslated text %q", untranslated)
		}
	}
}

func TestApplicationFooterShowsPublishedOverlayAddressesInOrder(t *testing.T) {
	h := newTestHandlers(t)
	onion := strings.Repeat("a", 56) + ".onion"
	i2pAddress := strings.Repeat("b", 52) + ".b32.i2p"
	h.cfg.Server.Tor = &config.TorConfig{Expose: true}
	h.cfg.Server.I2P = &config.I2PConfig{Enabled: true, Expose: true}
	h.SetI2PHealthBackend(testI2PHealthBackend{info: model.I2PInfo{Enabled: true, Running: true, Status: "healthy", Hostname: i2pAddress}})
	previousTorBackend := torBackend
	SetTorBackend(overlayPageTorBackend{hostname: onion})
	t.Cleanup(func() { SetTorBackend(previousTorBackend) })

	request := httptest.NewRequest("GET", "/", nil)
	request.Header.Set("Accept-Language", "es")
	response := httptest.NewRecorder()
	h.Home(response, request)
	body := response.Body.String()
	for _, expected := range []string{`class="footer-onion"`, `class="footer-i2p"`, `data-copy="` + onion + `"`, `data-copy="` + i2pAddress + `"`, "Acerca de", "Privacidad", "Términos", "Última actualización"} {
		if !strings.Contains(body, expected) {
			t.Errorf("application footer omitted %q", expected)
		}
	}
	positions := []int{strings.Index(body, onion), strings.Index(body, i2pAddress), strings.Index(body, `href="/server/about"`), strings.Index(body, "Hecho con"), strings.Index(body, "Última actualización")}
	for index := 1; index < len(positions); index++ {
		if positions[index-1] < 0 || positions[index] <= positions[index-1] {
			t.Fatalf("footer rows are not in AI.md order: %v", positions)
		}
	}

	h.cfg.Server.Tor.Expose = false
	h.cfg.Server.I2P.Expose = false
	hidden := httptest.NewRecorder()
	h.Home(hidden, request)
	if strings.Contains(hidden.Body.String(), onion) || strings.Contains(hidden.Body.String(), i2pAddress) {
		t.Fatal("footer published an overlay address while exposure was disabled")
	}
}

func TestHealthPageShowsPublishedI2PFeature(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Server.I2P = &config.I2PConfig{Enabled: true, Expose: true}
	i2pAddress := strings.Repeat("b", 52) + ".b32.i2p"
	h.SetI2PHealthBackend(testI2PHealthBackend{info: model.I2PInfo{Enabled: true, Running: true, Status: "healthy", Hostname: i2pAddress}})
	response := httptest.NewRecorder()
	h.Healthz(response, httptest.NewRequest("GET", "/healthz", nil))
	if response.Code != 200 || !strings.Contains(response.Body.String(), `data-copy="`+i2pAddress+`"`) || !strings.Contains(response.Body.String(), `class="status status-ok">Healthy</span>`) {
		t.Fatalf("health page omitted the published I2P feature: %d %s", response.Code, response.Body.String())
	}
	h.cfg.Server.I2P.Expose = false
	hidden := httptest.NewRecorder()
	h.Healthz(hidden, httptest.NewRequest("GET", "/healthz", nil))
	if strings.Contains(hidden.Body.String(), i2pAddress) {
		t.Fatal("health page published the I2P address while exposure was disabled")
	}
}
