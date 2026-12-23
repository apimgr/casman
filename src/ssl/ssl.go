// Package ssl provides SSL/TLS and Let's Encrypt support for casman.
// See AI.md PART 15 for details.
package ssl

import (
	"context"
	"crypto/tls"
	"log"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

var normalizedDomainLogs sync.Map

// ChallengeType represents an ACME challenge type.
type ChallengeType string

const (
	// HTTP01 is HTTP-based challenge (default, requires port 80).
	HTTP01 ChallengeType = "http-01"
	// TLSALPN01 is TLS-based challenge (requires port 443).
	TLSALPN01 ChallengeType = "tls-alpn-01"
	// DNS01 is DNS TXT record challenge (wildcard certs, no port requirements).
	DNS01 ChallengeType = "dns-01"
)

// Config holds SSL/TLS configuration.
type Config struct {
	Enabled       bool          `yaml:"enabled"`
	CertFile      string        `yaml:"cert_file"`
	KeyFile       string        `yaml:"key_file"`
	LetsEncrypt   bool          `yaml:"letsencrypt"`
	ChallengeType ChallengeType `yaml:"challenge_type"`
	Email         string        `yaml:"email"`
	DNSProvider   string        `yaml:"dns_provider"`
}

// GetHostFromRequest resolves host from HTTP request headers.
// Use this for request-time host resolution (preferred).
// See AI.md PART 15 for details.
func GetHostFromRequest(headers map[string]string, projectName string) string {
	// 1. Reverse proxy headers (highest priority - we prefer to be behind a proxy)
	for _, header := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
		if host, ok := headers[header]; ok && host != "" {
			// Strip port if present (we handle port separately)
			if h, _, err := net.SplitHostPort(host); err == nil {
				return h
			}
			return host
		}
	}

	// 2. Fall back to static resolution
	return GetFQDN(projectName)
}

// GetFQDN resolves the FQDN when no request context is available.
// Returns the first non-loopback domain from DOMAIN (comma-separated values supported).
// See AI.md PART 15 for details.
func GetFQDN(projectName string) string {
	hostname, _ := os.Hostname()
	envHostname := os.Getenv("HOSTNAME")
	if host := resolveFQDN(os.Getenv("DOMAIN"), hostname, envHostname, "", ""); host != "" {
		return host
	}
	if cachedPublicIP(6) == "" && cachedPublicIP(4) == "" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := RefreshPublicIPs(ctx); err != nil {
			log.Printf("WARN: public IP lookup failed: %v", err)
		}
		cancel()
	}
	ipv6 := cachedPublicIP(6)
	if ipv6 == "" {
		ipv6 = getGlobalIPv6()
	}
	return resolveFQDN("", hostname, envHostname, ipv6, cachedPublicIP(4))
}

func resolveFQDN(domain, hostname, envHostname, ipv6, ipv4 string) string {
	for _, candidate := range normalizeDomainEntries(domain) {
		if !isLoopback(candidate) {
			return candidate
		}
	}
	for _, host := range []string{hostname, envHostname, ipv6, ipv4} {
		if host != "" && !isLoopback(host) {
			return host
		}
	}
	return ""
}

// isLoopback checks if a host is loopback.
func isLoopback(host string) bool {
	lower := strings.ToLower(host)
	if lower == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// getGlobalIPv6 returns first public IPv6 address.
// Excludes: loopback (::1), link-local (fe80::/10), unique local (fc00::/7).
func getGlobalIPv6() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok {
			ip := ipnet.IP
			// Must be IPv6 (not IPv4), globally routable, and not private
			if ip.To4() == nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				return ip.String()
			}
		}
	}
	return ""
}

// IsPublicIP checks if an IP is publicly routable.
func IsPublicIP(ip net.IP) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
}

// GetAllDomains returns all domains from DOMAIN env var.
// Used for CORS configuration and SSL certificates.
func GetAllDomains() []string {
	return normalizeDomainEntries(os.Getenv("DOMAIN"))
}

// NormalizeDomainEntry returns a bare host name from one DOMAIN value.
func NormalizeDomainEntry(entry string) string {
	entry = strings.TrimSpace(entry)
	if entry == "" || strings.Contains(entry, "@") {
		return ""
	}
	lower := strings.ToLower(entry)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		parsed, err := url.Parse(entry)
		if err != nil || parsed.User != nil || parsed.Host == "" {
			return ""
		}
		entry = parsed.Hostname()
	} else {
		if strings.Contains(entry, "://") {
			return ""
		}
		if index := strings.IndexAny(entry, "/?#"); index >= 0 {
			entry = entry[:index]
		}
		if strings.HasPrefix(entry, "[") {
			end := strings.IndexByte(entry, ']')
			if end < 0 || net.ParseIP(entry[1:end]) == nil {
				return ""
			}
			entry = entry[1:end]
		} else if net.ParseIP(entry) == nil && strings.Count(entry, ":") == 1 {
			entry = strings.SplitN(entry, ":", 2)[0]
		}
	}
	entry = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(entry)), ".")
	if entry == "" || strings.ContainsAny(entry, " /\\?#@") {
		return ""
	}
	return entry
}

func normalizeDomainEntries(value string) []string {
	if value == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	domains := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for index, raw := range parts {
		domain := NormalizeDomainEntry(raw)
		if domain == "" {
			logDomainChange(value, index, raw, "", "invalid")
			continue
		}
		if _, exists := seen[domain]; exists {
			logDomainChange(value, index, raw, domain, "duplicate")
			continue
		}
		seen[domain] = struct{}{}
		domains = append(domains, domain)
		if strings.TrimSpace(raw) != domain {
			logDomainChange(value, index, raw, domain, "normalized")
		}
	}
	if len(domains) == 0 {
		return nil
	}
	return domains
}

func logDomainChange(value string, index int, raw, normalized, action string) {
	key := value + "\x00" + action + "\x00" + strconv.Itoa(index)
	if _, loaded := normalizedDomainLogs.LoadOrStore(key, struct{}{}); loaded {
		return
	}
	if normalized == "" {
		log.Printf("WARN: ignored invalid DOMAIN entry %q", raw)
		return
	}
	log.Printf("INFO: DOMAIN entry %q %s as %q", raw, action, normalized)
}

// DefaultTLSConfig returns a secure TLS configuration.
func DefaultTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
		},
	}
}
