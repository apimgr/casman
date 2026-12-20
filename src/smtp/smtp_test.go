package smtp

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	stdsmtp "net/smtp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBuildMessage(t *testing.T) {
	msg := buildMessage("from@example.com", "to@example.com", "Hello", "Body text")
	s := string(msg)
	for _, header := range []string{"From: from@example.com", "To: to@example.com", "Subject: =?UTF-8?B?SGVsbG8=?=", "Date:", "Message-ID: <", "MIME-Version: 1.0", "Auto-Submitted: auto-generated", "multipart/alternative"} {
		if !strings.Contains(s, header) {
			t.Errorf("missing %q", header)
		}
	}
	if !strings.Contains(s, "Body text") {
		t.Error("missing plain-text body")
	}
	if !strings.Contains(s, "Content-Type: text/html; charset=UTF-8") {
		t.Error("missing HTML alternative")
	}
}

func TestBuildMessageWithReplyTo(t *testing.T) {
	message := string(buildMessageWithReplyTo("from@example.test", "to@example.test", "researcher@example.test", "Report", "body"))
	for _, expected := range []string{"From: from@example.test", "To: to@example.test", "Reply-To: researcher@example.test", "Subject: =?UTF-8?B?UmVwb3J0?="} {
		if !strings.Contains(message, expected) {
			t.Errorf("message missing %q", expected)
		}
	}
}

func TestDefaultSenderUsesFQDNAndNeverFallsBackToLocalhost(t *testing.T) {
	if got := messageFrom(Config{FromName: "casman"}); got != "" {
		t.Fatalf("sender without an FQDN = %q, want no sender", got)
	}
	if got := messageFrom(Config{FQDN: "manuals.example.test"}); got != "no-reply@manuals.example.test" {
		t.Fatalf("default sender = %q", got)
	}
	client := New(Config{Host: "127.0.0.1", Port: 1, FromName: "casman", FromAddr: "sender@example.test"})
	if err := client.Send("person@example.test", "subject", "body"); err == nil || !strings.Contains(err.Error(), "SMTP FQDN is required") {
		t.Fatalf("Send without FQDN error = %v", err)
	}
}

func TestSendRequiresValidFQDNForMessageID(t *testing.T) {
	for _, fqdn := range []string{"", "not a domain", strings.Repeat("a", 254)} {
		client := New(Config{Host: "127.0.0.1", Port: 1, FromAddr: "sender@example.test", FQDN: fqdn})
		if err := client.Send("person@example.test", "subject", "body"); err == nil {
			t.Errorf("Send accepted invalid FQDN %q", fqdn)
		}
	}
}

func TestMessageIDUsesConfiguredFQDN(t *testing.T) {
	first := buildConfiguredMessage(Config{FQDN: "mail.example.test", FromAddr: "sender@other.example.test"}, "person@example.test", "", "subject", "body")
	second := buildConfiguredMessage(Config{FQDN: "mail.example.test", FromAddr: "sender@other.example.test"}, "person@example.test", "", "subject", "body")
	firstMessage, err := mail.ReadMessage(strings.NewReader(string(first)))
	if err != nil {
		t.Fatal(err)
	}
	secondMessage, err := mail.ReadMessage(strings.NewReader(string(second)))
	if err != nil {
		t.Fatal(err)
	}
	firstID := firstMessage.Header.Get("Message-ID")
	secondID := secondMessage.Header.Get("Message-ID")
	if !strings.HasSuffix(firstID, "@mail.example.test>") || firstID == secondID {
		t.Fatalf("Message-ID values = %q and %q", firstID, secondID)
	}
}

func TestBuildConfiguredMessageUsesWellFormedAlternativeAndEncodedHeaders(t *testing.T) {
	message := buildConfiguredMessage(Config{FromName: "Café Service", FromAddr: "service@example.test"}, "person@example.test", "", "Résumé received", "receipt\nstatus")
	parsed, err := mail.ReadMessage(strings.NewReader(string(message)))
	if err != nil {
		t.Fatal(err)
	}
	from, err := mail.ParseAddress(parsed.Header.Get("From"))
	if err != nil || from.Name != "Café Service" {
		t.Fatalf("decoded From = %#v, %v", from, err)
	}
	if subject, err := new(mime.WordDecoder).DecodeHeader(parsed.Header.Get("Subject")); err != nil || subject != "Résumé received" {
		t.Fatalf("decoded Subject = %q, %v", subject, err)
	}
	if parsed.Header.Get("Date") == "" || parsed.Header.Get("Message-ID") == "" || parsed.Header.Get("Auto-Submitted") != "auto-generated" {
		t.Fatalf("missing required delivery headers: %#v", parsed.Header)
	}
	if _, err := mail.ParseDate(parsed.Header.Get("Date")); err != nil {
		t.Fatalf("invalid RFC 5322 Date header: %v", err)
	}
	if _, err := mail.ParseAddress(parsed.Header.Get("From")); err != nil {
		t.Fatalf("invalid From mailbox: %v", err)
	}
	if _, err := mail.ParseAddress(parsed.Header.Get("To")); err != nil {
		t.Fatalf("invalid To mailbox: %v", err)
	}
	mediaType, params, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/alternative" {
		t.Fatalf("Content-Type = %q, %v", mediaType, err)
	}
	reader := multipart.NewReader(parsed.Body, params["boundary"])
	var plain, htmlPart bool
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(part)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(part.Header.Get("Content-Type"), "text/plain;") && len(strings.TrimSpace(string(data))) > 0 {
			plain = true
		}
		normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
		if strings.HasPrefix(part.Header.Get("Content-Type"), "text/html;") && strings.Contains(normalized, "<pre>receipt\nstatus</pre>") {
			htmlPart = true
		}
	}
	if !plain || !htmlPart {
		t.Fatalf("missing nonempty plain or HTML alternative: plain=%t html=%t", plain, htmlPart)
	}
	if strings.Contains(strings.ReplaceAll(string(message), "\r\n", ""), "\n") {
		t.Fatal("message contains a bare LF instead of CRLF")
	}
	longSubject := strings.Repeat("Résumé for the service ", 30)
	longMessage := string(buildConfiguredMessage(Config{FromAddr: "service@example.test"}, "person@example.test", "", longSubject, "body"))
	longParsed, err := mail.ReadMessage(strings.NewReader(longMessage))
	if err != nil {
		t.Fatal(err)
	}
	decodedSubject, err := new(mime.WordDecoder).DecodeHeader(longParsed.Header.Get("Subject"))
	if err != nil || decodedSubject != longSubject {
		t.Fatalf("long subject round-trip = %q, %v", decodedSubject, err)
	}
	for _, line := range strings.Split(longMessage, "\r\n") {
		if len(line) > 998 {
			t.Errorf("message line has %d octets, exceeds 998", len(line))
		}
	}
	longName := strings.Repeat("Café Service ", 30)
	nameMessage := string(buildConfiguredMessage(Config{FromName: longName, FromAddr: "service@example.test"}, "person@example.test", "", "Subject", "body"))
	nameParsed, err := mail.ReadMessage(strings.NewReader(nameMessage))
	if err != nil {
		t.Fatal(err)
	}
	nameAddress, err := mail.ParseAddress(nameParsed.Header.Get("From"))
	if err != nil || nameAddress.Name != longName {
		t.Fatalf("long display name round-trip = %q, %v", nameAddress.Name, err)
	}
	for _, line := range strings.Split(nameMessage, "\r\n") {
		if len(line) > 998 {
			t.Errorf("display-name message line has %d octets, exceeds 998", len(line))
		}
	}
}

func TestSendRejectsHeaderInjectionAndInvalidHeadersBeforeConnecting(t *testing.T) {
	c := New(Config{Host: "127.0.0.1", Port: 1, FromAddr: "service@example.test", FQDN: "example.test"})
	for _, test := range []struct{ to, subject string }{
		{"person@example.test\r\nBcc: victim@example.test", "safe"},
		{"person@example.test", "safe\nBcc: victim@example.test"},
		{"person@example.test", "invalid\x00subject"},
		{"person@example.test", string([]byte{0xff})},
		{"not-an-address", "safe"},
		{"person@example.test", "  "},
	} {
		if err := c.Send(test.to, test.subject, "body"); err == nil {
			t.Errorf("Send(%q, %q) unexpectedly passed validation", test.to, test.subject)
		}
	}
	withName := New(Config{Host: "127.0.0.1", Port: 1, FromAddr: "service@example.test", FromName: "Safe\r\nBcc: victim@example.test", FQDN: "example.test"})
	if err := withName.Send("person@example.test", "safe", "body"); err == nil {
		t.Fatal("Send accepted a CR/LF in the display name")
	}
	withReplyTo := New(Config{Host: "127.0.0.1", Port: 1, FromAddr: "service@example.test", FQDN: "example.test"})
	if err := withReplyTo.SendWithReplyTo("person@example.test", "researcher@example.test\nBcc: victim@example.test", "safe", "body"); err == nil {
		t.Fatal("SendWithReplyTo accepted a CR/LF in Reply-To")
	}
	if err := c.Send("person@example.test", "safe", string([]byte{0xff})); err == nil {
		t.Fatal("Send accepted an invalid UTF-8 body")
	}
}

func TestAttachmentMessageHasRequiredHeaders(t *testing.T) {
	attachment := bytes.Repeat([]byte("ciphertext"), 1000)
	message := buildAttachmentMessage("from@example.test", "to@example.test", "Security report", "Encrypted report attached.", "report.enc", "application/octet-stream", attachment)
	parsed, err := mail.ReadMessage(strings.NewReader(string(message)))
	if err != nil {
		t.Fatal(err)
	}
	for _, header := range []string{"From", "To", "Subject", "Date", "Message-ID", "MIME-Version", "Auto-Submitted", "Content-Type"} {
		if parsed.Header.Get(header) == "" {
			t.Errorf("attachment message missing %s header", header)
		}
	}
	if parsed.Header.Get("Auto-Submitted") != "auto-generated" || parsed.Header.Get("MIME-Version") != "1.0" {
		t.Fatalf("attachment message headers are invalid: %#v", parsed.Header)
	}
	if strings.Contains(strings.ReplaceAll(string(message), "\r\n", ""), "\n") {
		t.Fatal("attachment message contains a bare LF instead of CRLF")
	}
	mediaType, params, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/mixed" {
		t.Fatalf("attachment Content-Type = %q, %v", mediaType, err)
	}
	outer := multipart.NewReader(parsed.Body, params["boundary"])
	bodyPart, err := outer.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	bodyType, bodyParams, err := mime.ParseMediaType(bodyPart.Header.Get("Content-Type"))
	if err != nil || bodyType != "multipart/alternative" {
		t.Fatalf("attachment body part type = %q, %v", bodyType, err)
	}
	alternatives := multipart.NewReader(bodyPart, bodyParams["boundary"])
	plain, err := alternatives.NextPart()
	if err != nil || plain.Header.Get("Content-Type") != "text/plain; charset=UTF-8" {
		t.Fatalf("attachment text alternative = %#v, %v", plain, err)
	}
	plainBody, err := io.ReadAll(plain)
	if err != nil || len(bytes.TrimSpace(plainBody)) == 0 {
		t.Fatalf("attachment plain text is empty or unreadable: %v", err)
	}
	htmlPart, err := alternatives.NextPart()
	if err != nil || htmlPart.Header.Get("Content-Type") != "text/html; charset=UTF-8" {
		t.Fatalf("attachment HTML alternative = %#v, %v", htmlPart, err)
	}
	attachmentPart, err := outer.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	attachmentDisposition, attachmentParams, dispositionErr := mime.ParseMediaType(attachmentPart.Header.Get("Content-Disposition"))
	if attachmentPart.Header.Get("Content-Transfer-Encoding") != "base64" || dispositionErr != nil || attachmentDisposition != "attachment" || attachmentParams["filename"] != "report.enc" {
		t.Fatalf("attachment headers = %#v", attachmentPart.Header)
	}
	encoded, err := io.ReadAll(attachmentPart)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(encoded)), "\r\n") {
		if len(line) > 76 {
			t.Errorf("base64 attachment line has %d characters", len(line))
		}
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(encoded)), ""))
	if err != nil || !bytes.Equal(decoded, attachment) {
		t.Fatalf("decoded attachment mismatch: %v", err)
	}
}

func TestAttachmentMetadataRejectsInvalidValues(t *testing.T) {
	c := New(Config{Host: "127.0.0.1", Port: 1, FromAddr: "service@example.test", FQDN: "example.test"})
	if err := c.SendAttachment("person@example.test", "subject", "body", "report.enc", "bad content type", []byte("data")); err == nil {
		t.Fatal("SendAttachment accepted an invalid content type")
	}
	if err := c.SendAttachment("person@example.test", "subject", "body", "report\r\nBcc: victim", "application/octet-stream", []byte("data")); err == nil {
		t.Fatal("SendAttachment accepted header injection in filename")
	}
	got := attachmentDisposition(`C:\private\report.enc`)
	mediaType, params, err := mime.ParseMediaType(got)
	if err != nil || mediaType != "attachment" || params["filename"] != "report.enc" {
		t.Fatalf("attachment disposition = %q, %v", got, err)
	}
}

func TestImplicitTLSModeUsesPortAndExplicitPolicy(t *testing.T) {
	cases := []struct {
		mode string
		port int
		want bool
	}{
		{mode: "auto", port: 25, want: false},
		{mode: "auto", port: 587, want: false},
		{mode: "auto", port: 465, want: true},
		{mode: "tls", port: 25, want: true},
		{mode: "starttls", port: 465, want: false},
		{mode: "none", port: 465, want: false},
		{mode: normalizeTLSMode("ssl"), port: 465, want: true},
	}
	for _, test := range cases {
		if got := usesImplicitTLS(test.mode, test.port); got != test.want {
			t.Errorf("usesImplicitTLS(%q, %d) = %t, want %t", test.mode, test.port, got, test.want)
		}
	}
}

func TestAutoSMTPDoesNotSendAuthWithoutSTARTTLS(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	commands := make(chan string, 8)
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		reader := bufio.NewReader(conn)
		_, _ = io.WriteString(conn, "220 test SMTP ready\r\n")
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			commands <- strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(strings.ToUpper(line), "EHLO "), strings.HasPrefix(strings.ToUpper(line), "HELO "):
				_, _ = io.WriteString(conn, "250 test.local\r\n")
			case strings.HasPrefix(strings.ToUpper(line), "QUIT"):
				_, _ = io.WriteString(conn, "221 bye\r\n")
				return
			default:
				_, _ = io.WriteString(conn, "250 unexpected\r\n")
			}
		}
	}()
	address := listener.Addr().String()
	err = sendWithAuto(address, "127.0.0.1", stdsmtp.PlainAuth("", "user", "password", "127.0.0.1"), "from@example.test", "to@example.test", []byte("message"))
	if err == nil || !strings.Contains(err.Error(), "requires STARTTLS") {
		t.Fatalf("sendWithAuto error = %v", err)
	}
	<-serverDone
	close(commands)
	for command := range commands {
		upper := strings.ToUpper(command)
		if strings.HasPrefix(upper, "AUTH") || strings.HasPrefix(upper, "MAIL FROM:") {
			t.Fatalf("cleartext command sent before STARTTLS: %q", command)
		}
	}
}

func TestAutoSMTPUpgradesWithSTARTTLSBeforeSending(t *testing.T) {
	certificateSource := httptest.NewTLSServer(http.NotFoundHandler())
	certificate := certificateSource.TLS.Certificates[0]
	certificateSource.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		reader := bufio.NewReader(conn)
		if _, err := io.WriteString(conn, "220 test SMTP ready\r\n"); err != nil {
			serverDone <- err
			return
		}
		line, err := reader.ReadString('\n')
		if err != nil || !strings.HasPrefix(strings.ToUpper(line), "EHLO ") {
			serverDone <- fmt.Errorf("initial SMTP greeting command = %q: %w", strings.TrimSpace(line), err)
			return
		}
		if _, err := io.WriteString(conn, "250-test.local\r\n250-STARTTLS\r\n250 HELP\r\n"); err != nil {
			serverDone <- err
			return
		}
		line, err = reader.ReadString('\n')
		if err != nil || strings.TrimSpace(strings.ToUpper(line)) != "STARTTLS" {
			serverDone <- fmt.Errorf("expected STARTTLS before message commands, got %q: %w", strings.TrimSpace(line), err)
			return
		}
		if _, err := io.WriteString(conn, "220 begin TLS\r\n"); err != nil {
			serverDone <- err
			return
		}
		secured := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{certificate}})
		if err := secured.Handshake(); err != nil {
			serverDone <- err
			return
		}
		reader = bufio.NewReader(secured)
		for {
			line, err = reader.ReadString('\n')
			if err != nil {
				serverDone <- err
				return
			}
			switch {
			case strings.HasPrefix(strings.ToUpper(line), "EHLO "):
				_, err = io.WriteString(secured, "250 test.local\r\n")
			case strings.HasPrefix(strings.ToUpper(line), "MAIL FROM:"), strings.HasPrefix(strings.ToUpper(line), "RCPT TO:"):
				_, err = io.WriteString(secured, "250 accepted\r\n")
			case strings.HasPrefix(strings.ToUpper(line), "DATA"):
				_, err = io.WriteString(secured, "354 continue\r\n")
				if err == nil {
					for {
						var dataLine string
						dataLine, err = reader.ReadString('\n')
						if err != nil || dataLine == ".\r\n" {
							break
						}
					}
					if err == nil {
						_, err = io.WriteString(secured, "250 queued\r\n")
					}
				}
			case strings.HasPrefix(strings.ToUpper(line), "QUIT"):
				_, err = io.WriteString(secured, "221 bye\r\n")
				serverDone <- err
				return
			default:
				err = fmt.Errorf("unexpected SMTP command after TLS: %s", strings.TrimSpace(line))
			}
			if err != nil {
				serverDone <- err
				return
			}
		}
	}()

	address, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	client := New(Config{Host: address, Port: port, TLS: "auto", FromAddr: "from@example.test", FQDN: "example.test"})
	client.available = true
	if err := client.Send("to@example.test", "STARTTLS test", "hello"); err != nil {
		t.Fatalf("auto-TLS send failed: %v", err)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("SMTP server negotiation failed: %v", err)
	}
}

func TestImplicitTLSHandshakePrecedesSMTPHello(t *testing.T) {
	certificateSource := httptest.NewTLSServer(http.NotFoundHandler())
	certificate := certificateSource.TLS.Certificates[0]
	certificateSource.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		secured := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{certificate}})
		if err := secured.Handshake(); err != nil {
			serverDone <- err
			return
		}
		reader := bufio.NewReader(secured)
		_, _ = io.WriteString(secured, "220 test SMTP ready\r\n")
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				serverDone <- err
				return
			}
			switch {
			case strings.HasPrefix(strings.ToUpper(line), "EHLO "), strings.HasPrefix(strings.ToUpper(line), "HELO "):
				_, _ = io.WriteString(secured, "250 test.local\r\n")
			case strings.HasPrefix(strings.ToUpper(line), "MAIL FROM:"), strings.HasPrefix(strings.ToUpper(line), "RCPT TO:"):
				_, _ = io.WriteString(secured, "250 accepted\r\n")
			case strings.HasPrefix(strings.ToUpper(line), "DATA"):
				_, _ = io.WriteString(secured, "354 continue\r\n")
				for {
					dataLine, readErr := reader.ReadString('\n')
					if readErr != nil {
						serverDone <- readErr
						return
					}
					if dataLine == ".\r\n" {
						break
					}
				}
				_, _ = io.WriteString(secured, "250 queued\r\n")
			case strings.HasPrefix(strings.ToUpper(line), "QUIT"):
				_, _ = io.WriteString(secured, "221 bye\r\n")
				serverDone <- nil
				return
			default:
				serverDone <- fmt.Errorf("unexpected SMTP command: %s", strings.TrimSpace(line))
				return
			}
		}
	}()
	err = sendWithTLS(listener.Addr().String(), "127.0.0.1", nil, "from@example.test", "to@example.test", buildMessage("from@example.test", "to@example.test", "TLS test", "hello"))
	if err != nil {
		t.Fatalf("sendWithTLS failed after TLS handshake: %v", err)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("SMTP-over-TLS server failed: %v", err)
	}
}

func TestSMTPTLSConfigRelaxesOnlyPrivateIPLiteralVerification(t *testing.T) {
	privateHosts := []string{
		"10.0.0.0", "10.255.255.255",
		"172.16.0.0", "172.31.255.255",
		"192.168.0.0", "192.168.255.255",
		"100.64.0.0", "100.127.255.255",
		"127.0.0.0", "127.255.255.255",
		"169.254.0.0", "169.254.255.255",
		"::1", "fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		"fe80::", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
	}
	for _, host := range privateHosts {
		config := smtpTLSConfig(host)
		if !config.InsecureSkipVerify {
			t.Errorf("private address %q should use the documented local relay exception", host)
		}
		if config.MinVersion < tls.VersionTLS12 {
			t.Errorf("private address %q must still negotiate TLS 1.2 or newer", host)
		}
	}
	publicHosts := []string{
		"9.255.255.255", "11.0.0.0", "172.15.255.255", "172.32.0.0",
		"192.167.255.255", "192.169.0.0", "100.63.255.255", "100.128.0.0",
		"169.253.255.255", "169.255.0.0", "126.255.255.255", "128.0.0.1",
		"8.8.8.8", "2001:4860:4860::8888", "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		"fe00::", "fec0::", "smtp.example.test", "localhost",
	}
	for _, host := range publicHosts {
		if config := smtpTLSConfig(host); config.InsecureSkipVerify {
			t.Errorf("host %q must retain certificate verification", host)
		}
	}
}

func TestSMTPHostnameResolvingToPrivateAddressStillVerifiesCertificate(t *testing.T) {
	certificateSource := httptest.NewTLSServer(http.NotFoundHandler())
	certificate := certificateSource.TLS.Certificates[0]
	certificateSource.Close()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	serverDone := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverDone <- acceptErr
			return
		}
		defer func() { _ = conn.Close() }()
		server := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{certificate}})
		serverDone <- server.Handshake()
	}()

	conn, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	config := smtpTLSConfig("smtp.example.test")
	if config.InsecureSkipVerify {
		t.Fatal("hostname configured for a private resolved address must retain verification")
	}
	if config.ServerName != "smtp.example.test" {
		t.Fatalf("TLS ServerName = %q, want configured hostname", config.ServerName)
	}
	parsedCertificate, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	config.RootCAs = x509.NewCertPool()
	config.RootCAs.AddCert(parsedCertificate)
	client := tls.Client(conn, config)
	err = client.Handshake()
	if err == nil || !strings.Contains(err.Error(), "not smtp.example.test") {
		t.Fatalf("TLS verification for private-resolving hostname error = %v, want hostname mismatch", err)
	}
	if err := <-serverDone; err == nil {
		t.Fatal("server handshake unexpectedly succeeded after hostname verification failed")
	}
}

func TestPrivateTLSVerificationPolicyLogsOnStartupAndConfigChange(t *testing.T) {
	var output bytes.Buffer
	originalWriter := log.Writer()
	originalFlags := log.Flags()
	log.SetOutput(&output)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(originalWriter)
		log.SetFlags(originalFlags)
	})

	cfg := Config{Host: "172.17.0.1", Port: 587, TLS: "starttls"}
	client := New(cfg)
	if got, want := output.String(), "SMTP host 172.17.0.1 is a private address: TLS certificate verification skipped\n"; got != want {
		t.Fatalf("startup TLS policy log = %q, want %q", got, want)
	}
	client.SetConfig(cfg)
	if got, want := output.String(), "SMTP host 172.17.0.1 is a private address: TLS certificate verification skipped\n"; got != want {
		t.Fatalf("unchanged TLS config log = %q, want %q", got, want)
	}
	cfg.Password = "updated"
	client.SetConfig(cfg)
	want := "SMTP host 172.17.0.1 is a private address: TLS certificate verification skipped\n" +
		"SMTP host 172.17.0.1 is a private address: TLS certificate verification skipped\n"
	if got := output.String(); got != want {
		t.Fatalf("changed TLS config log = %q, want %q", got, want)
	}
	if config := smtpTLSConfig(cfg.Host); !config.InsecureSkipVerify {
		t.Fatal("per-connection TLS config should not change or emit policy logs")
	}
}

func TestSTARTTLSModeFailsWhenServerDoesNotOfferSTARTTLS(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	serverDone := make(chan struct{})
	commands := make(chan string, 4)
	go func() {
		defer close(serverDone)
		defer close(commands)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		reader := bufio.NewReader(conn)
		_, _ = io.WriteString(conn, "220 test SMTP ready\r\n")
		line, _ := reader.ReadString('\n')
		commands <- strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToUpper(line), "EHLO ") {
			_, _ = io.WriteString(conn, "250 test.local\r\n")
		}
		line, _ = reader.ReadString('\n')
		commands <- strings.TrimSpace(line)
	}()
	err = sendWithSTARTTLS(listener.Addr().String(), "127.0.0.1", nil, "from@example.test", "to@example.test", []byte("message"))
	if err == nil || !strings.Contains(err.Error(), "does not offer STARTTLS") {
		t.Fatalf("sendWithSTARTTLS error = %v", err)
	}
	<-serverDone
	for command := range commands {
		upper := strings.ToUpper(command)
		if strings.HasPrefix(upper, "AUTH") ||
			strings.HasPrefix(upper, "MAIL FROM:") ||
			strings.HasPrefix(upper, "RCPT TO:") ||
			strings.HasPrefix(upper, "DATA") {
			t.Fatalf("plaintext command sent after STARTTLS rejection: %q", command)
		}
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Port != 587 {
		t.Errorf("Port = %d, want 587", cfg.Port)
	}
	if cfg.TLS != "auto" {
		t.Errorf("TLS = %q, want auto", cfg.TLS)
	}
}

func TestNew(t *testing.T) {
	cfg := Config{Host: "mail.example.com"}
	c := New(cfg)
	if c.GetConfig().Host != "mail.example.com" {
		t.Errorf("Host = %q", c.GetConfig().Host)
	}
	if c.IsAvailable() {
		t.Error("new client should not be available")
	}
}

func TestSetConfig(t *testing.T) {
	c := New(DefaultConfig())
	c.detected = true
	c.SetConfig(Config{Host: "smtp.example.com", Port: 25})
	if c.GetConfig().Host != "smtp.example.com" {
		t.Errorf("Host not updated: %q", c.GetConfig().Host)
	}
	if c.detected {
		t.Error("SetConfig should reset detected flag")
	}
}

func TestTestConnection_NoHost(t *testing.T) {
	c := New(DefaultConfig())
	if c.TestConnection() {
		t.Error("expected false when host is empty")
	}
}

func TestTestConnection_UnreachableHost(t *testing.T) {
	c := New(Config{Host: "127.0.0.1", Port: 1})
	if c.TestConnection() {
		t.Error("expected false for unreachable host:port")
	}
	if c.IsAvailable() {
		t.Error("client should not be available after failed test")
	}
}

func TestAutoDetect_DoesNotPanicAndSetsConfigOnSuccess(t *testing.T) {
	c := New(DefaultConfig())
	host, port, ok := c.AutoDetect("")
	if ok {
		// Some environments (e.g. a Docker bridge gateway with a mail relay)
		// may have a reachable SMTP server; just check the client state is
		// consistent with a successful detection.
		if c.GetConfig().Host != host || c.GetConfig().Port != port {
			t.Errorf("client config %s:%d does not match detected %s:%d", c.GetConfig().Host, c.GetConfig().Port, host, port)
		}
		if !c.IsAvailable() {
			t.Error("expected available true after successful auto-detect")
		}
	}
}

func TestSend_NotAvailable(t *testing.T) {
	c := New(DefaultConfig())
	if err := c.Send("to@example.com", "subject", "body"); err == nil {
		t.Error("expected error when not available")
	}
}

func TestSend_NotConfigured(t *testing.T) {
	c := New(DefaultConfig())
	c.available = true
	if err := c.Send("to@example.com", "subject", "body"); err == nil {
		t.Error("expected error when host is empty")
	}
}

func TestBuildAttachmentMessage(t *testing.T) {
	msg := string(buildAttachmentMessage("from@example.com", "to@example.com", "Security report", "AES-256-GCM encrypted report attached.", "report.enc", "application/octet-stream", []byte("ciphertext")))
	for _, expected := range []string{"multipart/mixed", "AES-256-GCM encrypted report attached.", "application/octet-stream", "Y2lwaGVydGV4dA=="} {
		if !strings.Contains(msg, expected) {
			t.Errorf("attachment message missing %q: %s", expected, msg)
		}
	}
	if strings.Contains(msg, "ciphertext") {
		t.Fatal("attachment ciphertext was exposed as plain text")
	}
}

func TestGetDefaultGateway(t *testing.T) {
	if getDefaultGateway() != "" {
		t.Error("expected empty string stub")
	}
}

func TestGetGlobalIPv4_NoPanic(t *testing.T) {
	_ = getGlobalIPv4()
}

func TestIsPrivateIP(t *testing.T) {
	cases := map[string]bool{
		"10.0.0.1":     true,
		"172.16.0.1":   true,
		"172.31.255.1": true,
		"192.168.1.1":  true,
		"8.8.8.8":      false,
		"1.1.1.1":      false,
		"172.32.0.1":   false,
	}
	for ip, want := range cases {
		if got := isPrivateIP(ip); got != want {
			t.Errorf("isPrivateIP(%q) = %v, want %v", ip, got, want)
		}
	}
}

func TestLoadFromEnv(t *testing.T) {
	t.Setenv("SMTP_HOST", "mail.example.com")
	t.Setenv("SMTP_PORT", "2525")
	t.Setenv("SMTP_USERNAME", "user")
	t.Setenv("SMTP_PASSWORD", "pass")
	t.Setenv("SMTP_TLS", "starttls")
	t.Setenv("SMTP_FROM_NAME", "Example")
	t.Setenv("SMTP_FROM_EMAIL", "noreply@example.com")

	cfg := DefaultConfig()
	LoadFromEnv(&cfg)

	if cfg.Host != "mail.example.com" {
		t.Errorf("Host = %q", cfg.Host)
	}
	if cfg.Port != 2525 {
		t.Errorf("Port = %d", cfg.Port)
	}
	if cfg.Username != "user" || cfg.Password != "pass" {
		t.Error("username/password not loaded")
	}
	if cfg.TLS != "starttls" {
		t.Errorf("TLS = %q", cfg.TLS)
	}
	if cfg.FromName != "Example" || cfg.FromAddr != "noreply@example.com" {
		t.Error("from name/email not loaded")
	}
}

func TestLoadFromEnv_InvalidPortIgnored(t *testing.T) {
	t.Setenv("SMTP_HOST", "")
	t.Setenv("SMTP_PORT", "not-a-number")
	cfg := DefaultConfig()
	LoadFromEnv(&cfg)
	if cfg.Port != 587 {
		t.Errorf("Port should remain default when invalid, got %d", cfg.Port)
	}
}

func TestLoadFromEnv_EmptyLeavesDefaults(t *testing.T) {
	t.Setenv("SMTP_HOST", "")
	t.Setenv("SMTP_PORT", "")
	t.Setenv("SMTP_USERNAME", "")
	t.Setenv("SMTP_PASSWORD", "")
	t.Setenv("SMTP_TLS", "")
	t.Setenv("SMTP_FROM_NAME", "")
	t.Setenv("SMTP_FROM_EMAIL", "")

	cfg := DefaultConfig()
	LoadFromEnv(&cfg)
	if cfg != DefaultConfig() {
		t.Errorf("expected unchanged default config, got %+v", cfg)
	}
}
