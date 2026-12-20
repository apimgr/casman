package handler

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/apimgr/casman/src/server/securityreport"
)

func (e *contactEngine) researcherKey(value string) (*openpgp.Entity, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	if strings.HasPrefix(value, "https://") {
		armored, err := fetchResearcherKey(value)
		if err != nil {
			return nil, err
		}
		value = armored
	}
	return securityreport.ParsePublicKey(value)
}

func armoredResearcherKey(key *openpgp.Entity) (string, error) {
	if key == nil {
		return "", nil
	}
	var binary bytes.Buffer
	if err := key.Serialize(&binary); err != nil {
		return "", fmt.Errorf("serialize researcher public key: %w", err)
	}
	var armored bytes.Buffer
	writer, err := armor.Encode(&armored, openpgp.PublicKeyType, nil)
	if err != nil {
		return "", fmt.Errorf("armored researcher public key: %w", err)
	}
	if _, err := io.Copy(writer, &binary); err != nil {
		_ = writer.Close()
		return "", fmt.Errorf("write researcher public key: %w", err)
	}
	if err := writer.Close(); err != nil {
		return "", fmt.Errorf("finish researcher public key: %w", err)
	}
	return armored.String(), nil
}

func fetchResearcherKey(rawURL string) (string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return "", fmt.Errorf("researcher key URL must be an HTTPS URL without credentials or fragments")
	}
	if len(rawURL) > 2048 {
		return "", fmt.Errorf("researcher key URL exceeds its maximum length")
	}
	transport := &http.Transport{
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			for _, candidate := range ips {
				ip := candidate.IP
				if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
					continue
				}
				conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
			}
			return nil, fmt.Errorf("researcher key host has no reachable public address")
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 || req.URL.Scheme != "https" || req.URL.User != nil {
			return fmt.Errorf("researcher key URL redirect is not allowed")
		}
		return nil
	}}
	request, err := http.NewRequest(http.MethodGet, parsed.String(), nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("Accept", "application/pgp-keys, application/octet-stream, text/plain")
	response, err := client.Do(request)
	if err != nil {
		return "", fmt.Errorf("fetch researcher public key: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("researcher key server returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	if err != nil || len(body) > 16384 {
		return "", fmt.Errorf("researcher public key response is invalid or too large")
	}
	return string(body), nil
}
