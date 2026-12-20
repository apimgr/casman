package i18n

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/apimgr/casman/src/common/requestinfo"
)

func TestFormatTimeUsesExplicitLocaleLayoutAndTimezone(t *testing.T) {
	value := time.Date(2024, time.December, 31, 23, 30, 0, 0, time.UTC)
	if got, want := FormatTimeInZone(value, "en", "Europe/Berlin"), "01/01/2025 12:30 AM"; got != want {
		t.Fatalf("English zoned datetime = %q, want %q", got, want)
	}
	if got, want := FormatTimeInZone(value, "de", "Europe/Berlin"), "01.01.2025 00:30"; got != want {
		t.Fatalf("German zoned datetime = %q, want %q", got, want)
	}
	if got, want := FormatDateInZone(value, "de", "Europe/Berlin"), "01.01.2025"; got != want {
		t.Fatalf("German zoned date = %q, want %q", got, want)
	}
	if got, want := FormatClockInZone(value, "de", "Europe/Berlin"), "00:30"; got != want {
		t.Fatalf("German zoned clock = %q, want %q", got, want)
	}
	if got, want := FormatTimeInZone(value, "ar", "Europe/Berlin"), "٠١/٠١/٢٠٢٥ ١٢:٣٠ ص"; got != want {
		t.Fatalf("Arabic zoned datetime = %q, want %q", got, want)
	}
	if got, want := FormatTimeInZone(value, "en", "unknown/zone"), "12/31/2024 11:30 PM"; got != want {
		t.Fatalf("invalid timezone fallback = %q, want %q", got, want)
	}
}

func TestFormatTimeUsesConfiguredZoneAndTorUTC(t *testing.T) {
	t.Setenv("TZ", "Europe/Berlin")
	value := time.Date(2024, time.December, 31, 23, 30, 0, 0, time.UTC)
	request := httptest.NewRequest("GET", "/", nil)
	if got, want := FormatTime(request, value, "en"), "01/01/2025 12:30 AM"; got != want {
		t.Fatalf("configured timezone datetime = %q, want %q", got, want)
	}
	request = request.WithContext(requestinfo.WithTorRequest(request.Context()))
	if got, want := FormatTime(request, value, "en"), "12/31/2024 11:30 PM"; got != want {
		t.Fatalf("Tor datetime = %q, want UTC %q", got, want)
	}
	if got, want := FormatClock(request, value, "en"), "11:30 PM"; got != want {
		t.Fatalf("Tor clock = %q, want UTC %q", got, want)
	}
}

func TestFormatTimeInvalidConfiguredZoneFallsBackDeterministically(t *testing.T) {
	t.Setenv("TZ", "not/a-zone")
	request := httptest.NewRequest("GET", "/", nil)
	value := time.Date(2024, time.December, 31, 23, 30, 0, 0, time.UTC)
	if got, want := FormatTime(request, value, "en"), "12/31/2024 6:30 PM"; got != want {
		t.Fatalf("invalid configured timezone fallback = %q, want %q", got, want)
	}
}

func TestFormatNumberPercentAndCurrency(t *testing.T) {
	if got, want := FormatNumber(1234.56, "en"), "1,234.56"; got != want {
		t.Fatalf("English number = %q, want %q", got, want)
	}
	if got, want := FormatNumber(1234.56, "de"), "1.234,56"; got != want {
		t.Fatalf("German number = %q, want %q", got, want)
	}
	if got, want := FormatPercent(0.455, "en"), "45.5%"; got != want {
		t.Fatalf("English percent = %q, want %q", got, want)
	}
	if got, want := FormatPercent(0.455, "de"), "45,5 %"; got != want {
		t.Fatalf("German percent = %q, want %q", got, want)
	}
	if got := FormatCurrency(1234.56, "en"); got == "" || got == "1,234.56" {
		t.Fatalf("English currency is not localized: %q", got)
	}
	if got := FormatCurrency(1234.56, "de"); got == "" || got == "1.234,56" {
		t.Fatalf("German currency is not localized: %q", got)
	}
}

func TestFormatIntegerUsesLocaleGroupingAndDigits(t *testing.T) {
	for _, test := range []struct{ language, want string }{
		{"en", "1,234"},
		{"es", "1.234"},
		{"fr", "1\u00a0234"},
		{"de", "1.234"},
		{"it", "1.234"},
		{"ar", "١٬٢٣٤"},
	} {
		if got := FormatInteger(1234, test.language); got != test.want {
			t.Errorf("FormatInteger(1234, %q) = %q, want %q", test.language, got, test.want)
		}
	}
}
