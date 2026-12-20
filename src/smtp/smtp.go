// Package smtp implements SMTP auto-detection and email functionality.
// See AI.md PART 17 for details.
package smtp

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/netip"
	"net/smtp"
	"net/textproto"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Config holds SMTP configuration.
type Config struct {
	Host     string
	Port     int
	Username string
	Password string
	TLS      string
	FromName string
	FromAddr string
	FQDN     string
}

// DefaultConfig returns default SMTP configuration.
func DefaultConfig() Config {
	return Config{
		Port: 587,
		TLS:  "auto",
	}
}

// Client handles SMTP connections.
type Client struct {
	config    Config
	detected  bool
	available bool
	mu        sync.RWMutex
}

// New creates a new SMTP Client.
func New(cfg Config) *Client {
	logPrivateTLSVerification(cfg.Host, cfg.TLS)
	return &Client{
		config: cfg,
	}
}

// AutoDetect attempts to find a working SMTP server.
// Per PART 17, tries hosts in priority order.
func (c *Client) AutoDetect(fqdn string) (string, int, bool) {
	ports := []int{25, 465, 587}

	// Build list of hosts to try in priority order
	hosts := []string{
		"127.0.0.1",  // 1. Loopback
		"172.17.0.1", // 2. Docker bridge gateway
	}

	// 3. Default gateway IP
	if gw := getDefaultGateway(); gw != "" {
		hosts = append(hosts, gw)
	}

	// 4. FQDN
	if fqdn != "" && fqdn != "localhost" {
		hosts = append(hosts, fqdn)
	}

	// 5. Global IPv4
	if ip := getGlobalIPv4(); ip != "" {
		hosts = append(hosts, ip)
	}

	// 6-7. Common mail subdomains
	if fqdn != "" && fqdn != "localhost" {
		hosts = append(hosts, "mail."+fqdn)
		hosts = append(hosts, "smtp."+fqdn)
	}

	// Try each host/port combination
	for _, host := range hosts {
		for _, port := range ports {
			if c.testConnection(host, port) {
				c.mu.Lock()
				c.config.Host = host
				c.config.Port = port
				c.detected = true
				c.available = true
				cfg := c.config
				c.mu.Unlock()

				log.Printf("SMTP auto-detected: %s:%d", host, port)
				logPrivateTLSVerification(cfg.Host, cfg.TLS)
				return host, port, true
			}
		}
	}

	log.Printf("SMTP: No server found during auto-detection")
	return "", 0, false
}

// testConnection attempts an SMTP handshake.
func (c *Client) testConnection(host string, port int) bool {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	config := c.GetConfig()
	mode := normalizeTLSMode(config.TLS)
	implicitTLS := usesImplicitTLS(mode, port)
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if implicitTLS {
		tlsConn := tls.Client(conn, smtpTLSConfig(host))
		if err := tlsConn.Handshake(); err != nil {
			return false
		}
		conn = tlsConn
	}

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return false
	}
	defer func() { _ = client.Close() }()

	if err := client.Hello("localhost"); err != nil {
		return false
	}
	if implicitTLS || mode == "none" {
		return mode != "none" || config.Username == "" || config.Password == ""
	}
	if mode != "auto" && mode != "starttls" {
		return false
	}
	if offered, _ := client.Extension("STARTTLS"); offered {
		return client.StartTLS(smtpTLSConfig(host)) == nil
	}
	return mode == "auto" && (config.Username == "" || config.Password == "")
}

// TestConnection tests the currently configured SMTP server.
func (c *Client) TestConnection() bool {
	c.mu.RLock()
	host := c.config.Host
	port := c.config.Port
	c.mu.RUnlock()

	if host == "" {
		return false
	}

	result := c.testConnection(host, port)

	c.mu.Lock()
	c.available = result
	c.mu.Unlock()

	return result
}

// IsAvailable returns whether SMTP is configured and working.
func (c *Client) IsAvailable() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.available
}

// GetConfig returns the current SMTP configuration.
func (c *Client) GetConfig() Config {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.config
}

// SetConfig updates the SMTP configuration.
func (c *Client) SetConfig(cfg Config) {
	c.mu.Lock()
	changed := c.config != cfg
	c.config = cfg
	c.detected = false
	c.available = false
	c.mu.Unlock()
	if changed {
		logPrivateTLSVerification(cfg.Host, cfg.TLS)
	}
}

// Send sends an email.
func (c *Client) Send(to, subject, body string) error {
	cfg := c.GetConfig()
	if err := validateMessageInputs(cfg, to, "", subject, body); err != nil {
		return err
	}
	return c.send(to, buildConfiguredMessage(cfg, to, "", subject, body))
}

// SendWithReplyTo sends plain text mail with a caller-supplied Reply-To header.
func (c *Client) SendWithReplyTo(to, replyTo, subject, body string) error {
	cfg := c.GetConfig()
	if err := validateMessageInputs(cfg, to, replyTo, subject, body); err != nil {
		return err
	}
	return c.send(to, buildConfiguredMessage(cfg, to, replyTo, subject, body))
}

// SendAttachment sends a text message with one base64-encoded attachment.
func (c *Client) SendAttachment(to, subject, body, filename, contentType string, attachment []byte) error {
	cfg := c.GetConfig()
	if err := validateMessageInputs(cfg, to, "", subject, body); err != nil {
		return err
	}
	if strings.ContainsAny(filename+contentType, "\r\n") {
		return fmt.Errorf("email attachment metadata contains a line break")
	}
	if strings.TrimSpace(filename) == "" {
		return fmt.Errorf("email attachment filename is required")
	}
	if _, _, err := mime.ParseMediaType(contentType); err != nil {
		return fmt.Errorf("invalid email attachment content type")
	}
	disposition := attachmentDisposition(filename)
	if disposition == "" || len(disposition)+len("Content-Disposition: ") > 998 || len(contentType)+len("Content-Type: ") > 998 {
		return fmt.Errorf("email attachment metadata is invalid or too long")
	}
	return c.send(to, buildAttachmentMessageWithFQDN(formattedFrom(cfg), to, subject, body, filename, contentType, attachment, cfg.FQDN))
}

func attachmentDisposition(filename string) string {
	basename := path.Base(strings.ReplaceAll(filename, "\\", "/"))
	if basename == "." || basename == "/" || strings.ContainsAny(basename, "\r\n") {
		return ""
	}
	return mime.FormatMediaType("attachment", map[string]string{"filename": basename})
}

func messageFrom(cfg Config) string {
	if cfg.FromAddr != "" {
		return cfg.FromAddr
	}
	if cfg.FQDN == "" {
		return ""
	}
	return "no-reply@" + cfg.FQDN
}

func formattedFrom(cfg Config) string {
	address := messageFrom(cfg)
	if cfg.FromName == "" || address == "" {
		return address
	}
	return encodeSubject(cfg.FromName) + " <" + address + ">"
}

func validateMessageInputs(cfg Config, to, replyTo, subject, body string) error {
	if strings.TrimSpace(cfg.FQDN) == "" {
		return fmt.Errorf("SMTP FQDN is required")
	}
	if len(cfg.FQDN) > 253 {
		return fmt.Errorf("SMTP FQDN is too long")
	}
	if _, err := mail.ParseAddress("message-id@" + cfg.FQDN); err != nil {
		return fmt.Errorf("SMTP FQDN is invalid")
	}
	for _, value := range []string{cfg.FromName, cfg.FromAddr, cfg.FQDN, to, replyTo, subject} {
		if strings.ContainsAny(value, "\r\n") {
			return fmt.Errorf("email header contains a line break")
		}
		if !utf8.ValidString(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return fmt.Errorf("email header contains an invalid control character or encoding")
		}
	}
	if !utf8.ValidString(body) {
		return fmt.Errorf("email body must be valid UTF-8")
	}
	if len(formattedFrom(cfg)) > 900 || len(to) > 900 || len(replyTo) > 900 {
		return fmt.Errorf("email address header is too long")
	}
	for label, value := range map[string]string{"sender": messageFrom(cfg), "recipient": to} {
		if value == "" {
			return fmt.Errorf("email %s address is required", label)
		}
		parsed, err := mail.ParseAddress(value)
		if err != nil || parsed.Address != value {
			return fmt.Errorf("invalid email %s address", label)
		}
	}
	if replyTo != "" {
		parsed, err := mail.ParseAddress(replyTo)
		if err != nil || parsed.Address != replyTo {
			return fmt.Errorf("invalid email reply-to address")
		}
	}
	if strings.TrimSpace(subject) == "" {
		return fmt.Errorf("email subject is required")
	}
	if strings.TrimSpace(body) == "" {
		return fmt.Errorf("email body is required")
	}
	return nil
}

func (c *Client) send(to string, msg []byte) error {
	c.mu.RLock()
	cfg := c.config
	available := c.available
	c.mu.RUnlock()

	if !available {
		return fmt.Errorf("SMTP not available")
	}

	if cfg.Host == "" {
		return fmt.Errorf("SMTP not configured")
	}

	from := messageFrom(cfg)

	// Determine auth
	var auth smtp.Auth
	if cfg.Username != "" && cfg.Password != "" {
		auth = smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)
	}

	// Determine TLS mode
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))

	mode := normalizeTLSMode(cfg.TLS)
	if usesImplicitTLS(mode, cfg.Port) {
		return sendWithTLS(addr, cfg.Host, auth, from, to, msg)
	}
	switch mode {
	case "starttls":
		return sendWithSTARTTLS(addr, cfg.Host, auth, from, to, msg)
	case "none":
		if auth != nil {
			return fmt.Errorf("SMTP authentication requires TLS")
		}
		return smtp.SendMail(addr, auth, from, []string{to}, msg)
	default:
		return sendWithAuto(addr, cfg.Host, auth, from, to, msg)
	}
}

func normalizeTLSMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "auto", "starttls", "tls", "none":
		return strings.ToLower(strings.TrimSpace(mode))
	default:
		return "auto"
	}
}

func usesImplicitTLS(mode string, port int) bool {
	return mode == "tls" || mode == "auto" && port == 465
}

func buildAttachmentMessage(from, to, subject, body, filename, contentType string, attachment []byte) []byte {
	return buildAttachmentMessageWithFQDN(from, to, subject, body, filename, contentType, attachment, "")
}

func buildAttachmentMessageWithFQDN(from, to, subject, body, filename, contentType string, attachment []byte, fqdn string) []byte {
	var message bytes.Buffer
	writer := multipart.NewWriter(&message)
	boundary := writer.Boundary()
	writeMessageHeaders(&message, from, to, "", subject, fmt.Sprintf("multipart/mixed; boundary=%q", boundary), fqdn)
	alternativeBoundary := multipart.NewWriter(io.Discard).Boundary()
	textHeader := textproto.MIMEHeader{}
	textHeader.Set("Content-Type", fmt.Sprintf("multipart/alternative; boundary=%q", alternativeBoundary))
	textPart, _ := writer.CreatePart(textHeader)
	writeAlternativeBody(textPart, alternativeBoundary, body)
	attachmentHeader := textproto.MIMEHeader{}
	attachmentHeader.Set("Content-Type", contentType)
	attachmentHeader.Set("Content-Disposition", attachmentDisposition(filename))
	attachmentHeader.Set("Content-Transfer-Encoding", "base64")
	part, _ := writer.CreatePart(attachmentHeader)
	lineWriter := &base64LineWriter{writer: part}
	encoder := base64.NewEncoder(base64.StdEncoding, lineWriter)
	_, _ = encoder.Write(attachment)
	_ = encoder.Close()
	_ = lineWriter.flush()
	_ = writer.Close()
	return message.Bytes()
}

type base64LineWriter struct {
	writer io.Writer
	column int
}

func (w *base64LineWriter) Write(data []byte) (int, error) {
	originalLength := len(data)
	writtenTotal := 0
	for len(data) > 0 {
		if w.column == 76 {
			if _, err := io.WriteString(w.writer, "\r\n"); err != nil {
				return writtenTotal, err
			}
			w.column = 0
		}
		chunkLength := 76 - w.column
		if chunkLength > len(data) {
			chunkLength = len(data)
		}
		written, err := w.writer.Write(data[:chunkLength])
		w.column += written
		writtenTotal += written
		data = data[written:]
		if err != nil {
			return writtenTotal, err
		}
		if written != chunkLength {
			return writtenTotal, io.ErrShortWrite
		}
	}
	if writtenTotal != originalLength {
		return writtenTotal, io.ErrShortWrite
	}
	return writtenTotal, nil
}

func (w *base64LineWriter) flush() error {
	if w.column == 0 {
		return nil
	}
	if _, err := io.WriteString(w.writer, "\r\n"); err != nil {
		return err
	}
	w.column = 0
	return nil
}

// buildMessage creates an email message.
func buildMessage(from, to, subject, body string) []byte {
	return buildMessageWithReplyTo(from, to, "", subject, body)
}

func buildMessageWithReplyTo(from, to, replyTo, subject, body string) []byte {
	return buildConfiguredMessage(Config{FromAddr: from}, to, replyTo, subject, body)
}

func buildConfiguredMessage(cfg Config, to, replyTo, subject, body string) []byte {
	var message bytes.Buffer
	writer := multipart.NewWriter(&message)
	boundary := writer.Boundary()
	writeMessageHeaders(&message, formattedFrom(cfg), to, replyTo, subject, fmt.Sprintf("multipart/alternative; boundary=%q", boundary), cfg.FQDN)
	writeAlternativeParts(writer, body)
	_ = writer.Close()
	return message.Bytes()
}

func writeAlternativeBody(destination io.Writer, boundary, body string) {
	writer := multipart.NewWriter(destination)
	_ = writer.SetBoundary(boundary)
	writeAlternativeParts(writer, body)
	_ = writer.Close()
}

func writeAlternativeParts(writer *multipart.Writer, body string) {
	textHeader := textproto.MIMEHeader{}
	textHeader.Set("Content-Type", "text/plain; charset=UTF-8")
	textHeader.Set("Content-Transfer-Encoding", "quoted-printable")
	textPart, _ := writer.CreatePart(textHeader)
	textWriter := quotedprintable.NewWriter(textPart)
	_, _ = io.WriteString(textWriter, body)
	_ = textWriter.Close()
	htmlHeader := textproto.MIMEHeader{}
	htmlHeader.Set("Content-Type", "text/html; charset=UTF-8")
	htmlHeader.Set("Content-Transfer-Encoding", "quoted-printable")
	htmlPart, _ := writer.CreatePart(htmlHeader)
	htmlWriter := quotedprintable.NewWriter(htmlPart)
	_, _ = io.WriteString(htmlWriter, "<!doctype html><html><body><pre>"+html.EscapeString(body)+"</pre></body></html>")
	_ = htmlWriter.Close()
}

func writeMessageHeaders(message *bytes.Buffer, from, to, replyTo, subject, contentType, fqdn string) {
	messageID := make([]byte, 16)
	if _, err := rand.Read(messageID); err != nil {
		// rand.Read failure is exceptionally rare; the timestamp remains unique enough
		// to avoid emitting an invalid empty Message-ID.
		messageID = []byte(fmt.Sprintf("%x", time.Now().UnixNano()))
	}
	domain := strings.TrimSpace(fqdn)
	if domain == "" {
		address, err := mail.ParseAddress(from)
		domain = "localhost"
		if err == nil {
			if _, candidate, found := strings.Cut(address.Address, "@"); found && candidate != "" {
				domain = candidate
			}
		}
	}
	encodedSubject := encodeSubject(subject)
	fmt.Fprintf(message, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\nAuto-Submitted: auto-generated\r\nContent-Type: %s\r\n",
		from, to, encodedSubject, time.Now().Format(time.RFC1123Z), hex.EncodeToString(messageID), domain, contentType)
	if replyTo != "" {
		fmt.Fprintf(message, "Reply-To: %s\r\n", replyTo)
	}
	message.WriteString("\r\n")
}

func encodeSubject(subject string) string {
	runes := []rune(subject)
	words := make([]string, 0, len(runes)/12+1)
	for len(runes) > 0 {
		end, size := 0, 0
		for end < len(runes) {
			runeSize := len(string(runes[end]))
			if size+runeSize > 18 {
				break
			}
			size += runeSize
			end++
		}
		words = append(words, "=?UTF-8?B?"+base64.StdEncoding.EncodeToString([]byte(string(runes[:end])))+"?=")
		runes = runes[end:]
	}
	return strings.Join(words, "\r\n ")
}

// sendWithTLS sends email over direct TLS connection.
func sendWithTLS(addr, host string, auth smtp.Auth, from, to string, msg []byte) error {
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	tlsConn := tls.Client(conn, smtpTLSConfig(host))
	if err := tlsConn.Handshake(); err != nil {
		return err
	}

	client, err := smtp.NewClient(tlsConn, host)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()

	return transmit(client, auth, from, to, msg)
}

// sendWithSTARTTLS sends email with STARTTLS upgrade.
func sendWithSTARTTLS(addr, host string, auth smtp.Auth, from, to string, msg []byte) error {
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()

	if ok, _ := client.Extension("STARTTLS"); !ok {
		return fmt.Errorf("SMTP server does not offer STARTTLS")
	}
	if err = client.StartTLS(smtpTLSConfig(host)); err != nil {
		return err
	}
	return transmit(client, auth, from, to, msg)
}

func sendWithAuto(addr, host string, auth smtp.Auth, from, to string, msg []byte) error {
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	if ok, _ := client.Extension("STARTTLS"); ok {
		if err = client.StartTLS(smtpTLSConfig(host)); err != nil {
			return err
		}
	} else if auth != nil {
		return fmt.Errorf("SMTP authentication requires STARTTLS")
	}
	return transmit(client, auth, from, to, msg)
}

func transmit(client *smtp.Client, auth smtp.Auth, from, to string, msg []byte) error {
	if auth != nil {
		if err := client.Auth(auth); err != nil {
			return err
		}
	}
	if err := client.Mail(from); err != nil {
		return err
	}
	if err := client.Rcpt(to); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err = w.Write(msg); err != nil {
		return err
	}
	if err = w.Close(); err != nil {
		return err
	}
	return client.Quit()
}

func smtpTLSConfig(host string) *tls.Config {
	config := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return config
	}
	shared := netip.MustParsePrefix("100.64.0.0/10")
	if address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || shared.Contains(address) {
		// AI.md allows relaxed certificate verification only for configured private IP literals.
		config.InsecureSkipVerify = true
	}
	return config
}

func logPrivateTLSVerification(host, mode string) {
	if normalizeTLSMode(mode) == "none" || !smtpTLSConfig(host).InsecureSkipVerify {
		return
	}
	log.Printf("SMTP host %s is a private address: TLS certificate verification skipped", host)
}

// getDefaultGateway returns the default gateway IP.
func getDefaultGateway() string {
	// Try to determine default gateway
	// This is platform-specific; for simplicity, we'll skip this
	// In a real implementation, you'd parse /proc/net/route on Linux
	return ""
}

// getGlobalIPv4 returns the machine's global IPv4 address.
func getGlobalIPv4() string {
	// Get all interfaces
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}

	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if ipnet.IP.To4() != nil {
				ip := ipnet.IP.String()
				// Skip private IPs for global
				if !isPrivateIP(ip) {
					return ip
				}
			}
		}
	}
	return ""
}

// isPrivateIP checks if an IP is in a private range.
func isPrivateIP(ip string) bool {
	private := []string{
		"10.",
		"172.16.", "172.17.", "172.18.", "172.19.",
		"172.20.", "172.21.", "172.22.", "172.23.",
		"172.24.", "172.25.", "172.26.", "172.27.",
		"172.28.", "172.29.", "172.30.", "172.31.",
		"192.168.",
	}
	for _, prefix := range private {
		if strings.HasPrefix(ip, prefix) {
			return true
		}
	}
	return false
}

// LoadFromEnv loads SMTP config from environment variables.
func LoadFromEnv(cfg *Config) {
	if host := os.Getenv("SMTP_HOST"); host != "" {
		cfg.Host = host
	}
	if port := os.Getenv("SMTP_PORT"); port != "" {
		if p, err := strconv.Atoi(port); err == nil {
			cfg.Port = p
		}
	}
	if user := os.Getenv("SMTP_USERNAME"); user != "" {
		cfg.Username = user
	}
	if pass := os.Getenv("SMTP_PASSWORD"); pass != "" {
		cfg.Password = pass
	}
	if tlsMode := os.Getenv("SMTP_TLS"); tlsMode != "" {
		cfg.TLS = tlsMode
	}
	if name := os.Getenv("SMTP_FROM_NAME"); name != "" {
		cfg.FromName = name
	}
	if email := os.Getenv("SMTP_FROM_EMAIL"); email != "" {
		cfg.FromAddr = email
	}
}
