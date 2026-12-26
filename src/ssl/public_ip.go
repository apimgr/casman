package ssl

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

var publicIPState struct {
	mu          sync.RWMutex
	refresh     sync.Mutex
	ipv4        string
	ipv6        string
	lastRefresh time.Time
}

var publicIPServices = []string{
	"http://ifcfg.us/",
	"http://ifconfig.co/ip",
	"http://ifconfig.me/ip",
	"http://api.ipify.org/",
	"http://icanhazip.com/",
	"http://checkip.amazonaws.com/",
}

// PublicIPServiceURLs returns the configured public-address lookup endpoints.
func PublicIPServiceURLs() []string {
	return append([]string(nil), publicIPServices...)
}

// RefreshPublicIPs updates the public IPv4 and IPv6 addresses used when no
// configured host name or machine name resolves.
func RefreshPublicIPs(ctx context.Context) error {
	return refreshPublicIPs(ctx, nil)
}

// RefreshPublicIPsWithClient resolves the public addresses through client.
func RefreshPublicIPsWithClient(ctx context.Context, client *http.Client) error {
	if client == nil {
		return fmt.Errorf("public IP HTTP client is required")
	}
	return refreshPublicIPs(ctx, client)
}

func refreshPublicIPs(ctx context.Context, client *http.Client) error {
	publicIPState.refresh.Lock()
	defer publicIPState.refresh.Unlock()
	publicIPState.mu.RLock()
	recentlyRefreshed := time.Since(publicIPState.lastRefresh) < time.Minute && !publicIPState.lastRefresh.IsZero()
	publicIPState.mu.RUnlock()
	if recentlyRefreshed {
		return nil
	}
	type result struct {
		family int
		ip     string
		err    error
	}
	results := make(chan result, 2)
	go func() {
		ip, err := lookupPublicIPWithClient(ctx, 6, publicIPServices, client)
		results <- result{family: 6, ip: ip, err: err}
	}()
	go func() {
		ip, err := lookupPublicIPWithClient(ctx, 4, publicIPServices, client)
		results <- result{family: 4, ip: ip, err: err}
	}()
	first, second := <-results, <-results
	ipv6, ipv4 := first.ip, second.ip
	err6, err4 := first.err, second.err
	if first.family == 4 {
		ipv6, ipv4 = second.ip, first.ip
		err6, err4 = second.err, first.err
	}
	if ipv6 == "" {
		log.Printf("WARN: public IPv6 lookup unavailable: %v", err6)
	}
	if ipv4 == "" {
		log.Printf("WARN: public IPv4 lookup unavailable: %v", err4)
	}
	publicIPState.mu.Lock()
	if ipv6 != "" {
		publicIPState.ipv6 = ipv6
	}
	if ipv4 != "" {
		publicIPState.ipv4 = ipv4
	}
	if ipv6 != "" || ipv4 != "" {
		publicIPState.lastRefresh = time.Now()
	}
	publicIPState.mu.Unlock()
	if ipv6 == "" || ipv4 == "" {
		return fmt.Errorf("public IP refresh incomplete: IPv6: %v; IPv4: %v", err6, err4)
	}
	return nil
}

func lookupPublicIP(ctx context.Context, family int, services []string) (string, error) {
	return lookupPublicIPWithClient(ctx, family, services, nil)
}

func lookupPublicIPWithClient(ctx context.Context, family int, services []string, client *http.Client) (string, error) {
	network := "tcp4"
	if family == 6 {
		network = "tcp6"
	}
	var failures []string
	for _, service := range services {
		requestContext, cancel := context.WithTimeout(ctx, 4*time.Second)
		request, err := http.NewRequestWithContext(requestContext, http.MethodGet, service, nil)
		if err != nil {
			cancel()
			failures = append(failures, err.Error())
			continue
		}
		activeClient := client
		var transport *http.Transport
		if activeClient == nil {
			transport = &http.Transport{DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, address)
			}}
			activeClient = &http.Client{Transport: transport, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		}
		response, err := activeClient.Do(request)
		if err != nil {
			cancel()
			if transport != nil {
				transport.CloseIdleConnections()
			}
			failures = append(failures, err.Error())
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 65))
		closeErr := response.Body.Close()
		if transport != nil {
			transport.CloseIdleConnections()
		}
		cancel()
		if response.StatusCode != http.StatusOK {
			failures = append(failures, fmt.Sprintf("%s returned HTTP %d", service, response.StatusCode))
			continue
		}
		if readErr != nil || closeErr != nil || len(body) > 64 {
			failures = append(failures, fmt.Sprintf("%s returned an unreadable address", service))
			continue
		}
		address := strings.TrimSpace(string(body))
		ip := net.ParseIP(address)
		if ip == nil || (family == 4 && ip.To4() == nil) || (family == 6 && (ip.To4() != nil || ip.To16() == nil)) || !IsPublicIP(ip) {
			failures = append(failures, fmt.Sprintf("%s returned a non-public IPv%d address", service, family))
			continue
		}
		return ip.String(), nil
	}
	return "", fmt.Errorf("no service returned a public IPv%d address: %s", family, strings.Join(failures, "; "))
}

func cachedPublicIP(family int) string {
	publicIPState.mu.RLock()
	defer publicIPState.mu.RUnlock()
	if family == 6 {
		return publicIPState.ipv6
	}
	return publicIPState.ipv4
}
