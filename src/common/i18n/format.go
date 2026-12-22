package i18n

import (
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"

	"golang.org/x/text/currency"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
	"golang.org/x/text/number"

	"github.com/apimgr/casman/src/common/requestinfo"
)

const defaultFormatTimezone = "America/New_York"

// FormatTime formats a request-facing date and time in the configured server
// timezone, except trusted Tor requests, which always use UTC.
func FormatTime(r *http.Request, value time.Time, lang string) string {
	return FormatTimeInZone(value, lang, requestTimezone(r))
}

// FormatTimeInZone formats a date and time without consulting the host timezone.
func FormatTimeInZone(value time.Time, lang, zone string) string {
	return formatDateTime(value, lang, zone, "format.datetime")
}

// FormatDateInZone formats a date without consulting the host timezone.
func FormatDateInZone(value time.Time, lang, zone string) string {
	return formatDateTime(value, lang, zone, "format.date")
}

// FormatClockInZone formats a clock time without consulting the host timezone.
func FormatClockInZone(value time.Time, lang, zone string) string {
	return formatDateTime(value, lang, zone, "format.time")
}

// FormatDate formats a request-facing date using the same timezone policy as FormatTime.
func FormatDate(r *http.Request, value time.Time, lang string) string {
	return formatDateTime(value, lang, requestTimezone(r), "format.date")
}

// FormatClock formats a request-facing time using the same timezone policy as FormatTime.
func FormatClock(r *http.Request, value time.Time, lang string) string {
	return formatDateTime(value, lang, requestTimezone(r), "format.time")
}

// FormatUptime localizes the compact duration returned by the health endpoint.
func FormatUptime(compact, lang string) string {
	parts := strings.Fields(compact)
	result := make([]string, 0, len(parts))
	units := map[byte]string{'d': "days", 'h': "hours", 'm': "minutes", 's': "seconds"}
	for _, part := range parts {
		for offset := 0; offset < len(part); {
			start := offset
			for offset < len(part) && part[offset] >= '0' && part[offset] <= '9' {
				offset++
			}
			if start == offset || offset == len(part) {
				break
			}
			amount, err := strconv.Atoi(part[start:offset])
			unit := units[part[offset]]
			offset++
			if err != nil || amount < 0 || unit == "" {
				continue
			}
			result = append(result, TranslatePlural(lang, "plurals.health_"+unit, amount))
			if len(result) == 2 {
				return strings.Join(result, " ")
			}
		}
	}
	if len(result) == 0 {
		return TranslatePlural(lang, "plurals.health_seconds", 0)
	}
	return strings.Join(result, " ")
}

// FormatNumber formats a decimal with two fractional digits for the locale.
func FormatNumber(value float64, lang string) string {
	formatted := message.NewPrinter(formatLanguage(lang)).Sprintf("%.2f", value)
	return localizeDigits(formatted, Translate(NormalizeLanguage(lang), "format.digits"))
}

// FormatDecimal formats a decimal with at most the requested fractional digits.
func FormatDecimal(value float64, maxFractionDigits int, lang string) string {
	if maxFractionDigits < 0 {
		maxFractionDigits = 0
	}
	formatted := message.NewPrinter(formatLanguage(lang)).Sprint(number.Decimal(value, number.MaxFractionDigits(maxFractionDigits)))
	return localizeDigits(formatted, Translate(NormalizeLanguage(lang), "format.digits"))
}

// FormatInteger formats an integer with locale-specific grouping and digits.
func FormatInteger(value int, lang string) string {
	return localizeDigits(message.NewPrinter(formatLanguage(lang)).Sprint(value), Translate(NormalizeLanguage(lang), "format.digits"))
}

// FormatUint formats an unsigned integer with locale-specific grouping and digits.
func FormatUint(value uint64, lang string) string {
	return localizeDigits(message.NewPrinter(formatLanguage(lang)).Sprint(value), Translate(NormalizeLanguage(lang), "format.digits"))
}

// FormatPercent formats a fraction as a locale-aware percentage with one optional decimal.
func FormatPercent(value float64, lang string) string {
	formatted := number.Percent(value, number.MaxFractionDigits(1))
	return localizeDigits(message.NewPrinter(formatLanguage(lang)).Sprint(formatted), Translate(NormalizeLanguage(lang), "format.digits"))
}

// FormatCurrency formats an amount using the currency associated with the locale.
func FormatCurrency(value float64, lang string) string {
	tag := formatLanguage(lang)
	unit, _ := currency.FromTag(tag)
	if unit == (currency.Unit{}) {
		unit = currency.USD
	}
	formatted := currency.Symbol.Default(unit).Kind(currency.Standard)(unit.Amount(value))
	return localizeDigits(message.NewPrinter(tag).Sprint(formatted), Translate(NormalizeLanguage(lang), "format.digits"))
}

func requestTimezone(r *http.Request) string {
	zone := strings.TrimSpace(os.Getenv("TZ"))
	if zone == "" {
		zone = defaultFormatTimezone
	}
	if _, err := time.LoadLocation(zone); err != nil {
		zone = defaultFormatTimezone
	}
	if r != nil && requestinfo.IsTorRequest(r.Context()) {
		return "UTC"
	}
	return zone
}

func formatDateTime(value time.Time, lang, zone, layoutKey string) string {
	zone = strings.TrimSpace(zone)
	if zone == "" {
		zone = defaultFormatTimezone
	}
	location, err := time.LoadLocation(zone)
	if err != nil {
		location = time.UTC
	}
	localized := NormalizeLanguage(lang)
	layout := Translate(localized, layoutKey)
	if layout == layoutKey {
		layout = Translate("en", layoutKey)
	}
	formatted := value.In(location).Format(layout)
	if hour := value.In(location).Hour(); hour < 12 {
		formatted = strings.ReplaceAll(formatted, "AM", Translate(localized, "format.am"))
	} else {
		formatted = strings.ReplaceAll(formatted, "PM", Translate(localized, "format.pm"))
	}
	return localizeDigits(formatted, Translate(localized, "format.digits"))
}

func formatLanguage(lang string) language.Tag {
	return language.Make(NormalizeLanguage(lang))
}

func localizeDigits(value, digits string) string {
	if len([]rune(digits)) != 10 {
		return value
	}
	var output strings.Builder
	for _, character := range value {
		if character >= '0' && character <= '9' {
			output.WriteRune([]rune(digits)[character-'0'])
		} else {
			output.WriteRune(character)
		}
	}
	return output.String()
}
