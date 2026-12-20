package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/casman/src/config"
)

type proxyDNSResolver func(context.Context, string) ([]netip.Addr, error)

type TrustedProxyManager struct {
	mu          sync.RWMutex
	config      config.TrustedProxiesConfig
	listen      string
	dns         map[string][]netip.Prefix
	prefixes    []netip.Prefix
	lastRefresh time.Time
	resolve     proxyDNSResolver
}

func NewTrustedProxyManager(cfg config.TrustedProxiesConfig, listenAddress string) *TrustedProxyManager {
	return &TrustedProxyManager{
		config: cfg, listen: listenAddress, dns: map[string][]netip.Prefix{},
		resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
	}
}

func (m *TrustedProxyManager) Configure(cfg config.TrustedProxiesConfig, listenAddress string) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	m.config = cfg
	m.listen = listenAddress
	m.mu.Unlock()
	return m.Refresh(context.Background())
}

func (m *TrustedProxyManager) Refresh(ctx context.Context) error {
	if m == nil {
		return nil
	}
	if ctx == nil {
		return errors.New("trusted proxy refresh requires a context")
	}
	m.mu.RLock()
	values := append([]string(nil), m.config.Additional...)
	listen := m.listen
	previousDNS := make(map[string][]netip.Prefix, len(m.dns))
	for host, prefixes := range m.dns {
		previousDNS[host] = append([]netip.Prefix(nil), prefixes...)
	}
	resolver := m.resolve
	m.mu.RUnlock()

	nextDNS := make(map[string][]netip.Prefix)
	var failures []error
	for _, value := range values {
		if prefix, ok := trustedProxyPrefix(value); ok {
			nextDNS[value] = []netip.Prefix{prefix}
			continue
		}
		lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		addresses, err := resolver(lookupCtx, value)
		cancel()
		if err != nil {
			failures = append(failures, fmt.Errorf("resolve trusted proxy %s: %w", value, err))
			nextDNS[value] = previousDNS[value]
			continue
		}
		if len(addresses) == 0 {
			failures = append(failures, fmt.Errorf("resolve trusted proxy %s: no addresses returned", value))
			nextDNS[value] = previousDNS[value]
			continue
		}
		for _, address := range addresses {
			address = address.WithZone("").Unmap()
			if address.IsValid() {
				nextDNS[value] = append(nextDNS[value], netip.PrefixFrom(address, address.BitLen()))
			}
		}
	}

	prefixes := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fe80::/10"),
	}
	if address, ok := normalizeProxyIP(listen); ok && !address.IsUnspecified() {
		bits := 64
		if address.Is4() {
			bits = 24
		}
		prefixes = append(prefixes, netip.PrefixFrom(address, bits).Masked())
	}
	for _, resolved := range nextDNS {
		prefixes = append(prefixes, resolved...)
	}
	unique := make(map[netip.Prefix]struct{}, len(prefixes))
	result := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		if !prefix.IsValid() {
			continue
		}
		prefix = prefix.Masked()
		if _, exists := unique[prefix]; exists {
			continue
		}
		unique[prefix] = struct{}{}
		result = append(result, prefix)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].String() < result[j].String() })
	m.mu.Lock()
	m.dns = nextDNS
	m.prefixes = result
	m.lastRefresh = time.Now().UTC()
	m.mu.Unlock()
	return errors.Join(failures...)
}

func (m *TrustedProxyManager) IsTrustedPeer(peer string) bool {
	if m == nil {
		address, ok := normalizeProxyIP(peer)
		return ok && isDefaultTrustedAddress(address)
	}
	address, ok := normalizeProxyIP(peer)
	if !ok {
		return false
	}
	return m.IsTrustedAddress(address)
}

func (m *TrustedProxyManager) IsTrustedAddress(address netip.Addr) bool {
	if m == nil || !address.IsValid() {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, prefix := range m.prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func (m *TrustedProxyManager) TrustedPrefixes() []netip.Prefix {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]netip.Prefix(nil), m.prefixes...)
}

func (m *TrustedProxyManager) ClientIPHeader() string {
	if m == nil {
		return "auto"
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.config.ClientIPHeader == "" {
		return "auto"
	}
	return m.config.ClientIPHeader
}

func trustedProxyPrefix(value string) (netip.Prefix, bool) {
	if address, err := netip.ParseAddr(value); err == nil {
		address = address.WithZone("").Unmap()
		return netip.PrefixFrom(address, address.BitLen()), address.IsValid()
	}
	if prefix, err := netip.ParsePrefix(value); err == nil {
		address := prefix.Addr()
		if address.Is4In6() {
			if prefix.Bits() < 96 {
				return netip.Prefix{}, false
			}
			prefix = netip.PrefixFrom(address.Unmap(), prefix.Bits()-96)
		}
		return prefix.Masked(), true
	}
	return netip.Prefix{}, false
}

func normalizeProxyIP(value string) (netip.Addr, bool) {
	value = strings.TrimSpace(strings.Trim(value, `"`))
	if value == "" || strings.EqualFold(value, "unknown") || strings.HasPrefix(value, "_") {
		return netip.Addr{}, false
	}
	if address, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil {
		return address.WithZone("").Unmap(), true
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		if address, parseErr := netip.ParseAddr(host); parseErr == nil {
			return address.WithZone("").Unmap(), true
		}
	}
	return netip.Addr{}, false
}
