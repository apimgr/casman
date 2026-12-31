package template

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/server/model"
)

func TestHealthChecksRenderLocalizedInBackendOrder(t *testing.T) {
	templates, err := New()
	if err != nil {
		t.Fatal(err)
	}
	health := model.HealthResponse{
		Features: model.FeaturesInfo{GeoIP: "active"},
		Checks: model.ChecksInfo{
			Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok",
			Tor: "ok", I2P: "degraded", GeoIPASN: "ok", GeoIPCountry: "degraded",
			GeoIPCityIPv4: "ok", GeoIPCityIPv6: "ok",
		},
	}
	var output bytes.Buffer
	if err := templates.Render(&output, "healthz.html", HealthData{Lang: "es", Health: health}); err != nil {
		t.Fatalf("render health page: %v", err)
	}
	page := output.String()
	for _, translated := range []string{"Estado de los componentes", "Base de datos", "Programador", "ASN de GeoIP", "Degradado"} {
		if !strings.Contains(page, translated) {
			t.Errorf("rendered health page is missing translation %q", translated)
		}
	}
	componentsStart := strings.Index(page, "Estado de los componentes")
	componentsEnd := strings.Index(page[componentsStart:], "</tbody>")
	components := page[componentsStart : componentsStart+componentsEnd]
	positions := []int{
		strings.Index(components, "Base de datos"),
		strings.Index(components, "Tor</td>"),
		strings.Index(components, "I2P</td>"),
		strings.Index(components, "ASN de GeoIP"),
	}
	for index := 1; index < len(positions); index++ {
		if positions[index] < 0 || positions[index-1] < 0 || positions[index] <= positions[index-1] {
			t.Fatalf("health checks are out of order: %v", positions)
		}
	}
}

func TestHealthClusterCheckUsesLocalizedStatus(t *testing.T) {
	templates, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range []struct {
		value string
		want  string
	}{
		{value: "ok", want: "Correcto"},
		{value: "error", want: "Error"},
	} {
		var output bytes.Buffer
		if err := templates.Render(&output, "healthz.html", HealthData{
			Lang: "es",
			Health: model.HealthResponse{
				Cluster: model.ClusterInfo{Enabled: true},
				Checks:  model.ChecksInfo{Cluster: status.value},
			},
		}); err != nil {
			t.Fatalf("render cluster health page for %q: %v", status.value, err)
		}
		if !strings.Contains(output.String(), status.want+"</span>") {
			t.Errorf("cluster status %q did not render localized text %q", status.value, status.want)
		}
	}
}

func TestHealthPageRendersLocalizedTimestamp(t *testing.T) {
	templates, err := New()
	if err != nil {
		t.Fatal(err)
	}
	health := model.HealthResponse{Timestamp: time.Date(2024, time.December, 31, 23, 30, 0, 0, time.UTC)}
	var output bytes.Buffer
	if err := templates.Render(&output, "healthz.html", HealthData{
		Lang: "de", TimestampText: "01.01.2025 00:30", Health: health,
	}); err != nil {
		t.Fatalf("render health page: %v", err)
	}
	if !strings.Contains(output.String(), ">01.01.2025 00:30</time>") {
		t.Fatal("health page did not render the locale-formatted timestamp")
	}
	rendered := output.String()
	if strings.Contains(rendered, `<meta http-equiv="refresh"`) {
		t.Fatal("health page must not use meta refresh")
	}
	for _, required := range []string{
		`server/healthz`,
		`>Aktualisieren</a>`,
		`class="auto-refresh"`,
		`data-js-health-auto-refresh`,
		`__COUNTDOWN__`,
		`data-js-health-auto-refresh-pause`,
		`aria-pressed="false"`,
		">Pausieren</button>",
	} {
		if !strings.Contains(rendered, required) {
			t.Errorf("health page is missing refresh contract %q", required)
		}
	}
}

func TestHealthPageUsesGeoIPChecksForAvailability(t *testing.T) {
	templates, err := New()
	if err != nil {
		t.Fatal(err)
	}
	health := model.HealthResponse{
		Features: model.FeaturesInfo{GeoIP: "active"},
		Checks:   model.ChecksInfo{Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok"},
	}
	var output bytes.Buffer
	if err := templates.Render(&output, "healthz.html", HealthData{Lang: "en", Health: health}); err != nil {
		t.Fatalf("render health page: %v", err)
	}
	page := output.String()
	if !strings.Contains(page, "GeoIP: Disabled") {
		t.Error("health page treated features.geoip=active as dataset availability")
	}
	if strings.Contains(page, "ASN of GeoIP") {
		t.Error("health page rendered GeoIP checks when their check fields were absent")
	}
}

func TestHealthPageRendersMaintenanceGuidance(t *testing.T) {
	templates, err := New()
	if err != nil {
		t.Fatal(err)
	}
	nextAttempt := "2026-11-29T18:30:00Z"
	health := model.HealthResponse{
		Status: "maintenance",
		Maintenance: &model.MaintenanceInfo{
			Reason: "database_schema_migration", Message: "Retrying automatically.", Since: "2026-11-29T17:00:00Z",
			SelfHealing: model.SelfHealingInfo{Enabled: true, NextAttempt: &nextAttempt},
		},
	}
	var output bytes.Buffer
	if err := templates.Render(&output, "healthz.html", HealthData{
		Lang: "en", MaintenanceSinceText: "11/29/2026 12:00 PM",
		MaintenanceNextAttemptText: "11/29/2026 1:30 PM", Health: health,
	}); err != nil {
		t.Fatalf("render maintenance health page: %v", err)
	}
	page := output.String()
	for _, expected := range []string{"Maintenance", "database_schema_migration", "Retrying automatically.", "11/29/2026 12:00 PM", "11/29/2026 1:30 PM"} {
		if !strings.Contains(page, expected) {
			t.Errorf("maintenance health page is missing %q", expected)
		}
	}
}
