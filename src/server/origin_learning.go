package server

import (
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/requestinfo"
)

type proxyOriginSample struct {
	times  []time.Time
	scheme string
}

type proxyOriginLearner struct {
	mu      sync.Mutex
	samples map[string]proxyOriginSample
	learned map[string]struct{}
}

func newProxyOriginLearner() *proxyOriginLearner {
	return &proxyOriginLearner{samples: make(map[string]proxyOriginSample), learned: make(map[string]struct{})}
}

func (l *proxyOriginLearner) observe(r *http.Request, cfg config.URLDetectionConfig) {
	if l == nil || !cfg.Learning || r == nil || !requestinfo.IsTrustedProxy(r.Context()) {
		return
	}
	hostValue := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0])
	if hostValue == "" {
		return
	}
	originURL, err := url.Parse("https://" + hostValue)
	if err != nil || originURL.Host == "" || originURL.User != nil || originURL.Path != "" || originURL.RawQuery != "" || originURL.Fragment != "" {
		return
	}
	host := strings.ToLower(strings.TrimSuffix(originURL.Host, "."))
	scheme := proxyOriginScheme(r)
	window, err := time.ParseDuration(cfg.SampleWindow)
	if err != nil || window < time.Minute || window > 24*time.Hour {
		window = 5 * time.Minute
	}
	minimum := cfg.MinSamples
	if minimum < 1 || minimum > 1000 {
		minimum = 3
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.samples == nil {
		l.samples = make(map[string]proxyOriginSample)
	}
	if l.learned == nil {
		l.learned = make(map[string]struct{})
	}
	sample := l.samples[host]
	cutoff := now.Add(-window)
	kept := sample.times[:0]
	for _, observed := range sample.times {
		if !observed.Before(cutoff) {
			kept = append(kept, observed)
		}
	}
	sample.times = append(kept, now)
	sample.scheme = scheme
	l.samples[host] = sample
	if len(sample.times) >= minimum {
		origin := scheme + "://" + host
		for learned := range l.learned {
			if strings.HasSuffix(learned, "://"+host) && learned != origin {
				delete(l.learned, learned)
			}
		}
		if _, exists := l.learned[origin]; !exists {
			l.learned[origin] = struct{}{}
			if cfg.LogChanges {
				log.Printf("INFO: learned trusted-proxy origin %s", origin)
			}
		}
	}
}

func (l *proxyOriginLearner) origins() []string {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	origins := make([]string, 0, len(l.learned))
	for origin := range l.learned {
		origins = append(origins, origin)
	}
	return origins
}

func proxyOriginScheme(r *http.Request) string {
	for _, header := range []string{"X-Forwarded-Proto", "X-Url-Scheme"} {
		value := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get(header), ",")[0]))
		if value == "http" || value == "https" {
			return value
		}
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Ssl")), "on") || strings.EqualFold(strings.TrimSpace(r.Header.Get("Front-End-Https")), "on") {
		return "https"
	}
	if r.TLS != nil {
		return "https"
	}
	return "https"
}
