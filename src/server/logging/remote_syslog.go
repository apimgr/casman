package logging

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apimgr/casman/src/config"
)

type remoteSyslogMessage struct {
	kind  string
	line  string
	level string
	time  time.Time
}

type remoteSyslogSink struct {
	config      config.RemoteSyslogConfig
	address     string
	tlsConfig   *tls.Config
	queue       chan remoteSyslogMessage
	warnings    chan struct{}
	secrets     []string
	stop        chan struct{}
	done        chan struct{}
	dropped     atomic.Uint64
	warningMu   sync.Mutex
	lastWarning time.Time
}

func newRemoteSyslogSink(appConfig *config.Config) (*remoteSyslogSink, error) {
	if appConfig == nil || !appConfig.Server.Logs.Remote.Syslog.Enabled {
		return nil, nil
	}
	cfg := appConfig.Server.Logs.Remote.Syslog
	sink := &remoteSyslogSink{
		config:   cfg,
		address:  cfg.Address,
		queue:    make(chan remoteSyslogMessage, 10000),
		warnings: make(chan struct{}, 1),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
		secrets:  configuredSecretValues(reflect.ValueOf(appConfig), ""),
	}
	if cfg.Transport == "tls" {
		tlsConfig, err := buildRemoteSyslogTLSConfig(cfg.TLS, appConfig.Paths.ConfigDir, cfg.Address)
		if err != nil {
			return nil, err
		}
		sink.tlsConfig = tlsConfig
	}
	go sink.run()
	return sink, nil
}

func buildRemoteSyslogTLSConfig(cfg config.RemoteSyslogTLSConfig, configDir, address string) (*tls.Config, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("resolve syslog TLS host: %w", err)
	}
	settings := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, InsecureSkipVerify: cfg.VerifyPeer != nil && !*cfg.VerifyPeer}
	if cfg.CAFile != "" {
		ca, err := readRemoteTLSFile(configDir, cfg.CAFile, false)
		if err != nil {
			return nil, fmt.Errorf("read syslog TLS CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return nil, fmt.Errorf("syslog TLS CA file contains no certificates")
		}
		settings.RootCAs = pool
	}
	if cfg.ClientCertFile != "" && cfg.ClientKeyFile != "" {
		certPath, err := resolveRemoteTLSFile(configDir, cfg.ClientCertFile)
		if err != nil {
			return nil, err
		}
		keyPath, err := resolveRemoteTLSFile(configDir, cfg.ClientKeyFile)
		if err != nil {
			return nil, err
		}
		if err := os.Chmod(keyPath, 0o600); err != nil {
			return nil, fmt.Errorf("secure syslog TLS client key: %w", err)
		}
		certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("load syslog TLS client certificate: %w", err)
		}
		settings.Certificates = []tls.Certificate{certificate}
	}
	return settings, nil
}

func resolveRemoteTLSFile(configDir, name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || filepath.IsAbs(name) || strings.ContainsAny(name, "\\\x00") {
		return "", fmt.Errorf("syslog TLS path must be relative to config/ssl")
	}
	cleaned := filepath.Clean(filepath.FromSlash(name))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("syslog TLS path must be relative to config/ssl")
	}
	root, err := filepath.Abs(filepath.Join(configDir, "ssl"))
	if err != nil {
		return "", err
	}
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return "", err
	}
	if !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("syslog TLS ssl directory must be a real directory")
	}
	path, err := filepath.Abs(filepath.Join(root, filepath.FromSlash(cleaned)))
	if err != nil {
		return "", err
	}
	if path != root && !strings.HasPrefix(path, root+string(filepath.Separator)) {
		return "", fmt.Errorf("syslog TLS path escapes config/ssl")
	}
	current := root
	for _, part := range strings.Split(strings.TrimPrefix(path, root+string(filepath.Separator)), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		component, err := os.Lstat(current)
		if err != nil {
			return "", err
		}
		if component.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("syslog TLS path must not traverse symlinks")
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("syslog TLS path is not a regular file")
	}
	return path, nil
}

func readRemoteTLSFile(configDir, name string, private bool) ([]byte, error) {
	path, err := resolveRemoteTLSFile(configDir, name)
	if err != nil {
		return nil, err
	}
	if private {
		if err := os.Chmod(path, 0o600); err != nil {
			return nil, err
		}
	}
	return os.ReadFile(path)
}

func (s *remoteSyslogSink) enqueue(message remoteSyslogMessage) {
	if s == nil {
		return
	}
	message.line = sanitizeLine(message.line)
	for _, secret := range s.secrets {
		message.line = strings.ReplaceAll(message.line, secret, "xxxxx")
	}
	select {
	case s.queue <- message:
	default:
		s.dropped.Add(1)
		select {
		case s.warnings <- struct{}{}:
		default:
		}
	}
}

func (s *remoteSyslogSink) warnDropped() {
	s.warningMu.Lock()
	defer s.warningMu.Unlock()
	now := time.Now()
	if now.Sub(s.lastWarning) < time.Minute {
		return
	}
	s.lastWarning = now
	_, _ = fmt.Fprintf(os.Stderr, "WARN: remote syslog delivery dropped events (total=%d)\n", s.dropped.Load())
}

func (s *remoteSyslogSink) run() {
	defer close(s.done)
	for {
		select {
		case <-s.stop:
			return
		case <-s.warnings:
			s.warnDropped()
		default:
		}
		select {
		case <-s.stop:
			return
		case <-s.warnings:
			s.warnDropped()
		case message := <-s.queue:
			if s.config.Transport == "udp" {
				if err := s.send(message); err != nil {
					s.dropped.Add(1)
					s.notifyDropped()
				}
				continue
			}
			delivered := false
			for attempt := 0; attempt < 4; attempt++ {
				if err := s.send(message); err == nil {
					delivered = true
					break
				}
				if attempt < 3 {
					time.Sleep(time.Duration(1<<attempt) * 100 * time.Millisecond)
				}
			}
			if !delivered {
				s.dropped.Add(1)
				s.notifyDropped()
			}
		}
	}
}

func (s *remoteSyslogSink) notifyDropped() {
	select {
	case s.warnings <- struct{}{}:
	default:
	}
}

func configuredSecretValues(value reflect.Value, fieldName string) []string {
	values := make([]string, 0)
	collectConfiguredSecrets(value, fieldName, &values)
	sort.Slice(values, func(i, j int) bool { return len(values[i]) > len(values[j]) })
	return values
}

func collectConfiguredSecrets(value reflect.Value, fieldName string, values *[]string) {
	if !value.IsValid() {
		return
	}
	for value.Kind() == reflect.Interface || value.Kind() == reflect.Pointer {
		if value.IsNil() {
			return
		}
		value = value.Elem()
	}
	switch value.Kind() {
	case reflect.Struct:
		for index := 0; index < value.NumField(); index++ {
			field := value.Type().Field(index)
			collectConfiguredSecrets(value.Field(index), field.Name, values)
		}
	case reflect.Map:
		iter := value.MapRange()
		for iter.Next() {
			collectConfiguredSecrets(iter.Value(), fieldName, values)
		}
	case reflect.Slice, reflect.Array:
		for index := 0; index < value.Len(); index++ {
			collectConfiguredSecrets(value.Index(index), fieldName, values)
		}
	case reflect.String:
		if sensitiveConfigName(fieldName) {
			secret := value.String()
			if secret != "" {
				*values = append(*values, secret)
			}
		}
	}
}

func sensitiveConfigName(name string) bool {
	name = strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(name))
	for _, marker := range []string{
		"password", "token", "secret", "credential", "private", "apikey", "auth", "key",
		"username", "dsn", "connectionstring", "url",
	} {
		if strings.Contains(name, marker) {
			return true
		}
	}
	return false
}

func (s *remoteSyslogSink) send(message remoteSyslogMessage) error {
	line := formatRFC5424(s.config, message)
	var connection net.Conn
	var err error
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	switch s.config.Transport {
	case "udp":
		connection, err = dialer.Dial("udp", s.address)
	case "tcp":
		connection, err = dialer.Dial("tcp", s.address)
	case "tls":
		connection, err = tls.DialWithDialer(dialer, "tcp", s.address, s.tlsConfig)
	default:
		return fmt.Errorf("unsupported remote syslog transport")
	}
	if err != nil {
		return err
	}
	defer func() { _ = connection.Close() }()
	if err := connection.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	if s.config.Transport == "udp" {
		_, err = connection.Write([]byte(line))
		return err
	}
	framed := strconv.Itoa(len([]byte(line))) + " " + line
	return writeSyslogTCP(connection, []byte(framed))
}

func writeSyslogTCP(connection net.Conn, data []byte) error {
	for len(data) > 0 {
		written, err := connection.Write(data)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}

func formatRFC5424(cfg config.RemoteSyslogConfig, message remoteSyslogMessage) string {
	severity := 6
	switch message.level {
	case "error":
		severity = 3
	case "warn", "warning":
		severity = 4
	case "debug", "trace":
		severity = 7
	}
	facility := syslogFacilityValue(cfg.Facility)
	pri := facility*8 + severity
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "-"
	}
	appName := cfg.AppName
	if appName == "" {
		appName = config.ProjectName
	}
	msgID := strings.ToUpper(message.kind)
	if msgID == "" {
		msgID = "APP"
	}
	line := sanitizeLine(strings.TrimRight(message.line, "\r\n"))
	structured := fmt.Sprintf(`[casman stream="%s"]`, syslogSDValue(message.kind))
	return fmt.Sprintf("<%d>1 %s %s %s %d %s %s %s\n", pri, message.time.UTC().Format(time.RFC3339Nano), syslogHeaderValue(hostname), syslogHeaderValue(appName), os.Getpid(), syslogHeaderValue(msgID), structured, line)
}

func syslogFacilityValue(value string) int {
	return map[string]int{
		"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5,
		"lpr": 6, "news": 7, "uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11,
		"local0": 16, "local1": 17, "local2": 18, "local3": 19,
		"local4": 20, "local5": 21, "local6": 22, "local7": 23,
	}[value]
}

func syslogHeaderValue(value string) string {
	if value == "" || value == "-" {
		return "-"
	}
	value = sanitizeLine(value)
	value = strings.Map(func(char rune) rune {
		if char <= 32 || char > 126 {
			return -1
		}
		return char
	}, value)
	if value == "" {
		return "-"
	}
	return value
}

func syslogSDValue(value string) string {
	value = sanitizeLine(value)
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`).Replace(value)
}

func (s *remoteSyslogSink) Close() {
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

func (s *remoteSyslogSink) Dropped() uint64 {
	if s == nil {
		return 0
	}
	return s.dropped.Load()
}
