package store

import (
	"testing"
	"time"
)

func TestDatabaseTimestampScan(t *testing.T) {
	want := time.Date(2026, time.December, 2, 7, 35, 10, 123000000, time.UTC)
	tests := []struct {
		name  string
		value any
		want  time.Time
	}{
		{name: "time value", value: want, want: want},
		{name: "RFC3339 text", value: want.Format(time.RFC3339Nano), want: want},
		{name: "SQLite datetime text", value: "2026-12-02 07:35:10.123", want: want},
		{name: "byte text", value: []byte("2026-12-02 07:35:10.123"), want: want},
		{name: "integer Unix seconds", value: int64(1796196910), want: time.Unix(1796196910, 0).UTC()},
		{name: "text Unix seconds", value: "1796196910", want: time.Unix(1796196910, 0).UTC()},
		{name: "null", value: nil, want: time.Time{}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var got databaseTimestamp
			if err := got.Scan(test.value); err != nil {
				t.Fatalf("Scan(%T) error = %v", test.value, err)
			}
			if !got.Equal(test.want) {
				t.Fatalf("Scan(%v) = %s, want %s", test.value, got.Time, test.want)
			}
		})
	}
}

func TestDatabaseTimestampYear2038AndFarBoundary(t *testing.T) {
	values := []struct {
		seconds int64
		text    string
	}{
		{2147483647, "2038-01-19T03:14:07Z"},
		{2147483648, "2038-01-19T03:14:08Z"},
		{2208988800, "2040-01-01T00:00:00Z"},
		{253402207200, "9999-12-30T22:00:00Z"},
	}
	for _, test := range values {
		want := time.Unix(test.seconds, 0).UTC()
		for _, value := range []any{test.seconds, test.text, want} {
			got, err := ParseAppSecretTimestamp(value)
			if err != nil {
				t.Errorf("ParseAppSecretTimestamp(%T %v): %v", value, value, err)
				continue
			}
			if !got.Equal(want) || got.Format(time.RFC3339) != test.text {
				t.Errorf("ParseAppSecretTimestamp(%T %v) = %s, want %s", value, value, got.Format(time.RFC3339), test.text)
			}
		}
	}
}

func TestDatabaseTimestampScanRejectsInvalidTypesAndValues(t *testing.T) {
	for _, value := range []any{true, "not-a-time"} {
		var got databaseTimestamp
		if err := got.Scan(value); err == nil {
			t.Errorf("Scan(%v) succeeded, want error", value)
		}
	}
}

func TestParseAppSecretTimestamp(t *testing.T) {
	want := time.Date(2026, time.December, 24, 3, 20, 0, 125000000, time.UTC)
	tests := []struct {
		value any
		want  time.Time
	}{
		{value: "2026-12-24T03:20:00.125Z", want: want},
		{value: "2026-12-24T03:20:00Z", want: want.Truncate(time.Second)},
		{value: "2026-12-24 03:20:00", want: want.Truncate(time.Second)},
		{value: want, want: want},
	}
	for _, test := range tests {
		got, err := ParseAppSecretTimestamp(test.value)
		if err != nil || !got.Equal(test.want) {
			t.Errorf("ParseAppSecretTimestamp(%v) = %s, %v; want %s", test.value, got, err, test.want)
		}
	}
	if _, err := ParseAppSecretTimestamp("not-a-time"); err == nil {
		t.Fatal("invalid app-secret timestamp succeeded")
	}
}
