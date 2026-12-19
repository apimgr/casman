package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/casapps/casman/src/config"
)

type remoteLokiSink struct {
	config          config.RemoteLokiConfig
	client          *http.Client
	clientMu        sync.RWMutex
	queue           chan remoteSyslogMessage
	warnings        chan struct{}
	secrets         []string
	stop            chan struct{}
	done            chan struct{}
	dropped         atomic.Uint64
	pending         atomic.Int64
	stateMu         sync.RWMutex
	state           string
	lastSuccessAt   *time.Time
	lastFailureCode *string
	warning         sync.Mutex
	lastWarning     time.Time
	start           chan struct{}
	startOnce       sync.Once
}

func newRemoteLokiSink(appConfig *config.Config) (*remoteLokiSink, error) {
	if appConfig == nil || !appConfig.Server.Logs.Remote.Loki.Enabled {
		return nil, nil
	}
	cfg := appConfig.Server.Logs.Remote.Loki
	if _, err := url.ParseRequestURI(cfg.PushURL); err != nil {
		return nil, fmt.Errorf("invalid Loki push URL")
	}
	interval, err := time.ParseDuration(cfg.FlushInterval)
	if err != nil {
		return nil, fmt.Errorf("invalid Loki flush interval")
	}
	sink := &remoteLokiSink{
		config:   cfg,
		queue:    make(chan remoteSyslogMessage, cfg.QueueCapacity),
		warnings: make(chan struct{}, 1),
		state:    "idle",
		secrets:  configuredSecretValues(reflect.ValueOf(appConfig), ""),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
		start:    make(chan struct{}),
	}
	if appConfig.Server.Tor == nil || !appConfig.Server.Tor.UseNetwork {
		sink.client = &http.Client{Timeout: 5 * time.Second}
		sink.startOnce.Do(func() { close(sink.start) })
	}
	go sink.run(interval)
	return sink, nil
}

func (s *remoteLokiSink) enqueue(message remoteSyslogMessage) {
	if s == nil {
		return
	}
	message.line = sanitizeLine(message.line)
	for _, secret := range s.secrets {
		message.line = strings.ReplaceAll(message.line, secret, "xxxxx")
	}
	s.pending.Add(1)
	select {
	case s.queue <- message:
	default:
		s.pending.Add(-1)
		s.dropped.Add(1)
		select {
		case s.warnings <- struct{}{}:
		default:
		}
	}
}

func (s *remoteLokiSink) warnDropped() {
	s.warning.Lock()
	defer s.warning.Unlock()
	now := time.Now()
	if now.Sub(s.lastWarning) < time.Minute {
		return
	}
	s.lastWarning = now
	_, _ = fmt.Fprintf(os.Stderr, "WARN: remote Loki delivery dropped events (total=%d)\n", s.dropped.Load())
}

func (s *remoteLokiSink) run(interval time.Duration) {
	defer close(s.done)
	select {
	case <-s.start:
	case <-s.stop:
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	batch := make([]remoteSyslogMessage, 0, s.config.BatchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		s.setState("sending", nil, nil)
		if err := s.sendBatch(batch); err != nil {
			s.dropped.Add(uint64(len(batch)))
			failureCode := "delivery_failed"
			s.setState("error", nil, &failureCode)
			select {
			case s.warnings <- struct{}{}:
			default:
			}
		} else {
			now := time.Now().UTC()
			s.setState("idle", &now, nil)
		}
		s.pending.Add(-int64(len(batch)))
		batch = batch[:0]
	}
	for {
		select {
		case <-s.stop:
			for {
				select {
				case message := <-s.queue:
					batch = append(batch, message)
				default:
					flush()
					return
				}
			}
		case message := <-s.queue:
			batch = append(batch, message)
			if len(batch) >= s.config.BatchSize {
				flush()
			}
		case <-s.warnings:
			s.warnDropped()
		case <-ticker.C:
			flush()
		}
	}
}

func (s *remoteLokiSink) setState(state string, success *time.Time, failure *string) {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	s.state = state
	if success != nil {
		copy := *success
		s.lastSuccessAt = &copy
	}
	if failure != nil {
		copy := *failure
		s.lastFailureCode = &copy
	} else if state == "idle" {
		s.lastFailureCode = nil
	}
}

// DeliveryStatus returns only the non-sensitive status allowed by AI.md.
func (s *remoteLokiSink) DeliveryStatus() (string, int, *time.Time, *string) {
	if s == nil {
		return "disabled", 0, nil, nil
	}
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	var success *time.Time
	if s.lastSuccessAt != nil {
		copy := *s.lastSuccessAt
		success = &copy
	}
	var failure *string
	if s.lastFailureCode != nil {
		copy := *s.lastFailureCode
		failure = &copy
	}
	depth := s.pending.Load()
	if depth < 0 {
		depth = 0
	}
	return s.state, int(depth), success, failure
}

type lokiStream struct {
	Stream map[string]string `json:"stream"`
	Values [][2]string       `json:"values"`
}

type lokiPushRequest struct {
	Streams []lokiStream `json:"streams"`
}

func (s *remoteLokiSink) sendBatch(messages []remoteSyslogMessage) error {
	streams := make(map[string]*lokiStream)
	for _, message := range messages {
		level := message.level
		if level == "warning" {
			level = "warn"
		}
		labels := map[string]string{
			"service":     s.config.Labels["service"],
			"environment": s.config.Labels["environment"],
			"level":       level,
		}
		key, _ := json.Marshal(labels)
		streamKey := string(key)
		stream := streams[streamKey]
		if stream == nil {
			stream = &lokiStream{Stream: labels, Values: make([][2]string, 0)}
			streams[streamKey] = stream
		}
		stamp := strconv.FormatInt(message.time.UnixNano(), 10)
		stream.Values = append(stream.Values, [2]string{stamp, sanitizeLine(message.line)})
	}
	requestBody := lokiPushRequest{Streams: make([]lokiStream, 0, len(streams))}
	for _, stream := range streams {
		requestBody.Streams = append(requestBody.Streams, *stream)
	}
	data, err := json.Marshal(requestBody)
	if err != nil {
		return err
	}
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, s.config.PushURL, bytes.NewReader(data))
		if err != nil {
			return err
		}
		request.Header.Set("Content-Type", "application/json")
		if s.config.TenantID != "" {
			request.Header.Set("X-Scope-OrgID", s.config.TenantID)
		}
		switch s.config.Auth.Type {
		case "bearer":
			request.Header.Set("Authorization", "Bearer "+s.config.Auth.BearerToken)
		case "basic":
			request.SetBasicAuth(s.config.Auth.Username, s.config.Auth.Password)
		}
		s.clientMu.RLock()
		client := s.client
		s.clientMu.RUnlock()
		response, err := client.Do(request)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
			_ = response.Body.Close()
			if response.StatusCode >= 200 && response.StatusCode < 300 {
				return nil
			}
			lastErr = fmt.Errorf("loki returned HTTP %d", response.StatusCode)
			if response.StatusCode < 500 && response.StatusCode != http.StatusTooManyRequests {
				return lastErr
			}
		} else {
			lastErr = err
		}
		if attempt < 3 {
			time.Sleep(time.Duration(1<<attempt) * 100 * time.Millisecond)
		}
	}
	return lastErr
}

func (s *remoteLokiSink) setHTTPClient(client *http.Client) {
	if s == nil || client == nil {
		return
	}
	s.clientMu.Lock()
	s.client = client
	s.clientMu.Unlock()
	if s.start != nil {
		s.startOnce.Do(func() { close(s.start) })
	}
}

func (s *remoteLokiSink) Close() {
	if s == nil {
		return
	}
	select {
	case <-s.stop:
	default:
		close(s.stop)
	}
	<-s.done
}

func (s *remoteLokiSink) Dropped() uint64 {
	if s == nil {
		return 0
	}
	return s.dropped.Load()
}
