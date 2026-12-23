package store

import (
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestLibSQLDataSourceSupportsConfiguredURLForms(t *testing.T) {
	tests := []struct {
		name         string
		raw          string
		want         string
		wantHostname string
	}{
		{
			name:         "remote libsql scheme",
			raw:          "libsql://db.example.test?region=west",
			want:         "libsql://db.example.test?region=west",
			wantHostname: "db.example.test",
		},
		{
			name:         "https URL with separate token",
			raw:          "https://db.example.test",
			want:         "https://db.example.test",
			wantHostname: "db.example.test",
		},
		{
			name:         "private HTTP URL",
			raw:          "http://10.0.0.8:8080",
			want:         "http://10.0.0.8:8080",
			wantHostname: "10.0.0.8",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := libSQLDataSource(test.raw)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := url.Parse(got)
			if err != nil {
				t.Fatal(err)
			}
			if got != test.want {
				t.Fatalf("data source = %q, want %q", got, test.want)
			}
			if parsed.Hostname() != test.wantHostname {
				t.Fatalf("database hostname = %q, want %q", parsed.Hostname(), test.wantHostname)
			}
		})
	}
}

func TestLibSQLDataSourceRejectsCredentialAndTLSQueryParameters(t *testing.T) {
	for _, key := range []string{"authToken", "auth_token", "jwt", "tls"} {
		t.Run(key, func(t *testing.T) {
			if _, err := libSQLDataSource("libsql://db.example.test?" + key + "=secret-value"); err == nil {
				t.Fatalf("URL query parameter %q was accepted", key)
			} else if strings.Contains(err.Error(), "secret-value") || strings.Contains(err.Error(), "separate-token") {
				t.Fatalf("validation error exposed a credential: %v", err)
			}
		})
	}
}

func TestLibSQLDataSourceRejectsPublicHTTPAndAllowsPrivateAddresses(t *testing.T) {
	if _, err := libSQLDataSource("http://192.0.2.10:8080"); err == nil {
		t.Fatal("public HTTP address was accepted")
	}
	for _, host := range []string{"127.0.0.1", "10.0.0.2", "172.16.0.2", "192.168.0.2", "[fd00::2]"} {
		if _, err := libSQLDataSource("http://" + host + ":8080"); err != nil {
			t.Errorf("private HTTP host %q was rejected: %v", host, err)
		}
	}
}

func TestOpenLibSQLDataSourceUsesSeparateAuthToken(t *testing.T) {
	database, err := openLibSQLDataSource("libsql://db.example.test", "secret-token", nil)
	if err != nil {
		t.Fatalf("openLibSQLDataSource: %v", err)
	}
	if err := database.Close(); err != nil {
		t.Fatalf("close connector: %v", err)
	}
}

func TestLibSQLDataSourceRejectsInvalidURLWithoutEchoingCredentials(t *testing.T) {
	if _, err := libSQLDataSource("file:///secret.db?authToken=secret-token"); err == nil {
		t.Fatal("local file URL was accepted by remote-only libSQL")
	} else if strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("validation error exposed a credential: %v", err)
	}
}

func TestLibSQLConnectionLifetimeRecyclesHranaStreams(t *testing.T) {
	for _, test := range []struct {
		name       string
		configured time.Duration
		want       time.Duration
	}{
		{name: "shorter configured lifetime", configured: 3 * time.Second, want: 3 * time.Second},
		{name: "default configured lifetime", configured: 5 * time.Minute, want: 5 * time.Second},
		{name: "unlimited configured lifetime", configured: 0, want: 5 * time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := libSQLConnMaxLifetime(test.configured); got != test.want {
				t.Fatalf("libSQL connection lifetime = %s, want %s", got, test.want)
			}
		})
	}
}

func TestLibSQLConnectionPoolSerializesHranaStreams(t *testing.T) {
	configured := connectionPoolConfig{
		maxOpen:     25,
		maxIdle:     10,
		maxLifetime: time.Minute,
		maxIdleTime: time.Minute,
	}
	got := libSQLConnectionPool(configured)
	if got.maxOpen != 1 || got.maxIdle != 1 {
		t.Fatalf("libSQL pool limits = (%d open, %d idle), want (1 open, 1 idle)", got.maxOpen, got.maxIdle)
	}
	if got.maxLifetime != 5*time.Second || got.maxIdleTime != 5*time.Second {
		t.Fatalf("libSQL pool stream limits = (%s lifetime, %s idle), want (5s, 5s)", got.maxLifetime, got.maxIdleTime)
	}
}

func TestLibSQLConnectionIdleTimeRecyclesHranaStreams(t *testing.T) {
	for _, test := range []struct {
		name       string
		configured time.Duration
		want       time.Duration
	}{
		{name: "shorter configured idle time", configured: 3 * time.Second, want: 3 * time.Second},
		{name: "default configured idle time", configured: time.Minute, want: 5 * time.Second},
		{name: "unlimited configured idle time", configured: 0, want: 5 * time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := libSQLConnMaxIdleTime(test.configured); got != test.want {
				t.Fatalf("libSQL connection idle time = %s, want %s", got, test.want)
			}
		})
	}
}

func TestRedactLibSQLErrorRemovesDatabaseURLAndAuthToken(t *testing.T) {
	dsn := "libsql://db.example.test"
	err := redactLibSQLError(errors.New("connect "+dsn), dsn)
	if strings.Contains(err.Error(), dsn) || strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("redacted error still exposed the connection URL: %v", err)
	}
	if !strings.Contains(err.Error(), "[database URL]") {
		t.Fatalf("redacted error lost useful context: %v", err)
	}
}

func TestRedactLibSQLErrorPreservesMessagesWithoutDatabaseURL(t *testing.T) {
	message := "SQLite error: Response is too large"
	if got := redactLibSQLError(errors.New(message), "").Error(); got != message {
		t.Fatalf("redacted error = %q, want original message %q", got, message)
	}
}
