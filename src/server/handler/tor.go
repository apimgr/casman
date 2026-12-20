// Package handler — Tor status plumbing used by /healthz.
package handler

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/server/model"
	"github.com/apimgr/casman/src/server/requestinfo"
	"github.com/apimgr/casman/src/server/template"
)

var (
	onionAddressPattern = regexp.MustCompile(`^[a-z2-7]{56}\.onion$`)
	i2pAddressPattern   = regexp.MustCompile(`^[a-z2-7]{52}\.b32\.i2p$`)
)

// TorBackend is the subset of the server the handler needs to report Tor
// status. Provided by src/server/server.go; nil when Tor isn't wired.
type TorBackend interface {
	TorAvailable() bool
	TorStatus() string
	TorOnionAddress() string
}

var torBackend TorBackend

// SetTorBackend wires the Tor service into the handler package. Called once
// from src/server/server.go during initialization.
func SetTorBackend(b TorBackend) { torBackend = b }

// torInfoFor builds the model.TorInfo block used in /healthz responses.
func torInfoFor(expose bool) model.TorInfo {
	if torBackend == nil {
		return model.TorInfo{Status: "disabled"}
	}
	enabled := torBackend.TorAvailable()
	status := torBackend.TorStatus()
	if !enabled {
		status = "disabled"
	}
	running := status == "healthy"
	hostname := ""
	if running && expose {
		hostname = torBackend.TorOnionAddress()
	}
	return model.TorInfo{
		Enabled:  enabled,
		Running:  running,
		Status:   status,
		Hostname: hostname,
	}
}

func torCheckStatus() string {
	switch torInfoFor(false).Status {
	case "starting", "healthy":
		return "ok"
	case "unavailable":
		return "degraded"
	default:
		return ""
	}
}

func isTorRequest(r *http.Request) bool {
	if r == nil || requestinfo.TorCircuitID(r.Context()) == "" || torBackend == nil {
		return false
	}
	onion := torBackend.TorOnionAddress()
	if onion == "" {
		return false
	}
	host, _ := splitHostPort(r.Host)
	return strings.EqualFold(host, onion)
}

func (h *Handlers) appendOverlayAccessSections(data *template.ServerPageData) {
	if h == nil || data == nil {
		return
	}
	var sections []template.ServerPageSection
	language := "en"
	if data.Request != nil {
		language = h.LanguageForRequest(data.Request)
	}
	cfg := h.ConfigSnapshot()
	torExposed := cfg != nil && cfg.Server.Tor != nil && cfg.Server.Tor.Expose
	tor := torInfoFor(torExposed)
	if torExposed && tor.Enabled && tor.Running && onionAddressPattern.MatchString(tor.Hostname) {
		sections = append(sections, template.ServerPageSection{
			ID:      "tor-access",
			Heading: i18n.Translate(language, "server_ui.overlay.tor_heading"),
			Body:    i18n.Translate(language, "server_ui.overlay.tor_body"),
			Links: []template.ServerPageLink{
				{Label: i18n.Translate(language, "server_ui.overlay.tor_address"), URL: "http://" + tor.Hostname},
				{Label: i18n.Translate(language, "server_ui.overlay.tor_download"), URL: "https://www.torproject.org/download/"},
			},
		})
	}
	i2p := h.i2pInfo()
	i2pExposed := cfg != nil && cfg.Server.I2P != nil && cfg.Server.I2P.Expose
	if i2pExposed && i2p.Enabled && i2p.Running && i2pAddressPattern.MatchString(i2p.Hostname) {
		sections = append(sections, template.ServerPageSection{
			ID:      "i2p-access",
			Heading: i18n.Translate(language, "server_ui.overlay.i2p_heading"),
			Body:    i18n.Translate(language, "server_ui.overlay.i2p_body"),
			Links: []template.ServerPageLink{
				{Label: i18n.Translate(language, "server_ui.overlay.i2p_address"), URL: "http://" + i2p.Hostname},
				{Label: i18n.Translate(language, "server_ui.overlay.i2p_install"), URL: "https://geti2p.net/en/download"},
				{Label: i18n.Translate(language, "server_ui.overlay.i2pd_install"), URL: "https://i2pd.website/"},
			},
		})
	}
	if len(sections) == 0 {
		return
	}
	data.Sections = append(data.Sections, sections...)
	for _, section := range sections {
		data.ContentMarkdown += "\n\n## " + section.Heading + "\n\n" + section.Body
		for _, link := range section.Links {
			data.ContentMarkdown += "\n\n- [" + link.Label + "](" + link.URL + ")"
		}
	}
}
