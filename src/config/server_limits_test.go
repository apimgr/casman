package config

import "testing"

func TestParseSizeBytes(t *testing.T) {
	tests := []struct {
		value string
		want  int64
		valid bool
	}{
		{value: "10MB", want: 10 * 1024 * 1024, valid: true},
		{value: "1.5GB", want: 1536 * 1024 * 1024, valid: true},
		{value: "512 B", want: 512, valid: true},
		{value: "0MB"},
		{value: "-1MB"},
		{value: "10"},
		{value: "10XB"},
		{value: "999999999999TB"},
	}
	for _, test := range tests {
		t.Run(test.value, func(t *testing.T) {
			got, err := parseSizeBytes(test.value)
			if test.valid {
				if err != nil || got != test.want {
					t.Fatalf("parseSizeBytes(%q) = %d, %v; want %d", test.value, got, err, test.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("parseSizeBytes(%q) = %d, want an error", test.value, got)
			}
		})
	}
}

func TestValidateServerLimitsUsesDefaultForInvalidBodySize(t *testing.T) {
	limits := RequestLimitConfig{MaxBodySize: "invalid"}
	validateRequestLimitConfig(&limits, "security.yml", map[string]string{"limit.max_body_size": "security.yml"})
	if limits.MaxBodySize != "10MB" || limits.MaxBodySizeBytes() != 10*1024*1024 {
		t.Fatalf("invalid body size was not reset: %+v", limits)
	}
}

func TestValidateRequestLimitUsesCPUDefaultAndRejectsInvalidOverride(t *testing.T) {
	limits := RequestLimitConfig{}
	validateRequestLimitConfig(&limits, "server.yml", nil)
	defaultLimit := limits.ActiveRequestLimit()
	if defaultLimit < 32 || defaultLimit > 4096 || defaultLimit%64 != 0 && defaultLimit != 32 && defaultLimit != 4096 {
		t.Fatalf("CPU-scaled active request limit = %d, outside the documented formula", defaultLimit)
	}
	limits.MaxActiveRequests = 65537
	validateRequestLimitConfig(&limits, "server.yml", map[string]string{"limit.max_active_requests": "server.yml"})
	if limits.MaxActiveRequests != nil || limits.ActiveRequestLimit() != defaultLimit {
		t.Fatalf("invalid override was not reset to CPU default: %+v", limits)
	}
	limits.MaxActiveRequests = "invalid"
	validateRequestLimitConfig(&limits, "server.yml", map[string]string{"limit.max_active_requests": "server.yml"})
	if limits.MaxActiveRequests != nil || limits.ActiveRequestLimit() != defaultLimit {
		t.Fatalf("malformed override was not reset to CPU default: %+v", limits)
	}
	limits.MaxActiveRequests = 12
	if got := limits.ActiveRequestLimit(); got != 12 {
		t.Fatalf("configured active request limit = %d, want 12", got)
	}
}

func TestTransferLimitIsFixedAtEight(t *testing.T) {
	limits := RequestLimitConfig{}
	if got := limits.TransferLimit(); got != 8 {
		t.Fatalf("default transfer limit = %d, want 8", got)
	}
}

func TestConfigChangeClassifiesBodyLimitAsHotAndTimeoutsAsGraceful(t *testing.T) {
	if got := configChangeClass("limit.max_body_size"); got != "graceful" {
		t.Fatalf("body-size change class = %q, want graceful", got)
	}
	if got := configChangeClass("limit.max_active_requests"); got != "graceful" {
		t.Fatalf("active request change class = %q, want graceful", got)
	}
	if got := configChangeClass("limit.timeout.read"); got != "graceful" {
		t.Fatalf("timeout change class = %q, want graceful", got)
	}
	if got := configChangeClass("limit.timeout.write"); got != "graceful" {
		t.Fatalf("write timeout change class = %q, want graceful", got)
	}
}

func TestWebSecurityHeaderChangesAreHotReloaded(t *testing.T) {
	for _, key := range []string{"web.hsts.enabled", "web.csp.mode", "web.headers.nel.sample_rate", "web.reports.rate_limit_per_minute", "web.csrf.enabled", "web.csrf.exempt_paths"} {
		if got := configChangeClass(key); got != "hot" {
			t.Errorf("%s change class = %q, want hot", key, got)
		}
	}
}
