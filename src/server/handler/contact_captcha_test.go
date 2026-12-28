package handler

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/i2p"
)

type captchaRoundTripFunc func(*http.Request) (*http.Response, error)

func (fn captchaRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func TestProviderCaptchaVerification(t *testing.T) {
	for _, test := range []struct {
		name       string
		provider   string
		status     int
		body       string
		wantValid  bool
		wantErr    bool
		wantSecret string
	}{
		{name: "recaptcha success", provider: "recaptcha", status: http.StatusOK, body: `{"success":true}`, wantValid: true, wantSecret: "recaptcha-secret"},
		{name: "recaptcha rejection", provider: "recaptcha", status: http.StatusOK, body: `{"success":false}`, wantSecret: "recaptcha-secret"},
		{name: "recaptcha non-2xx", provider: "recaptcha", status: http.StatusServiceUnavailable, body: `{"success":true}`, wantErr: true, wantSecret: "recaptcha-secret"},
		{name: "hcaptcha success", provider: "hcaptcha", status: http.StatusOK, body: `{"success":true}`, wantValid: true, wantSecret: "hcaptcha-secret"},
		{name: "hcaptcha rejection", provider: "hcaptcha", status: http.StatusOK, body: `{"success":false}`, wantSecret: "hcaptcha-secret"},
		{name: "hcaptcha non-2xx", provider: "hcaptcha", status: http.StatusServiceUnavailable, body: `{"success":true}`, wantErr: true, wantSecret: "hcaptcha-secret"},
	} {
		t.Run(test.name, func(t *testing.T) {
			engine := &contactEngine{config: config.PageContactConfig{CaptchaSecretKey: test.wantSecret}}
			engine.captchaClient = &http.Client{Transport: captchaRoundTripFunc(func(request *http.Request) (*http.Response, error) {
				if request.Method != http.MethodPost || request.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
					t.Errorf("provider request method/content type = %s/%q", request.Method, request.Header.Get("Content-Type"))
				}
				if request.URL.Host != map[string]string{"recaptcha": "www.google.com", "hcaptcha": "api.hcaptcha.com"}[test.provider] {
					t.Errorf("provider URL = %s", request.URL)
				}
				data, err := url.ParseQuery(readRequestBody(t, request))
				if err != nil || data.Get("secret") != test.wantSecret || data.Get("response") != "proof-token" || data.Get("remoteip") != "192.0.2.8" {
					t.Errorf("provider request fields = %v, %v", data, err)
				}
				return &http.Response{StatusCode: test.status, Body: io.NopCloser(strings.NewReader(test.body)), Header: make(http.Header)}, nil
			})}
			valid, err := engine.verifyProviderCaptcha(context.Background(), test.provider, "proof-token", "192.0.2.8")
			if (err != nil) != test.wantErr || valid != test.wantValid {
				t.Fatalf("verifyProviderCaptcha() = (%t, %v), want (%t, error=%t)", valid, err, test.wantValid, test.wantErr)
			}
		})
	}
}

func TestProviderCaptchaUnavailableAndMalformedResponseFailClosed(t *testing.T) {
	engine := &contactEngine{config: config.PageContactConfig{CaptchaSecretKey: "secret"}}
	engine.captchaClient = &http.Client{Transport: captchaRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, context.DeadlineExceeded
	})}
	if valid, err := engine.verifyProviderCaptcha(context.Background(), "recaptcha", "proof", ""); valid || err == nil {
		t.Fatalf("unavailable provider result = (%t, %v), want false and error", valid, err)
	}
	engine.captchaClient = &http.Client{Transport: captchaRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("not-json")), Header: make(http.Header)}, nil
	})}
	if valid, err := engine.verifyProviderCaptcha(context.Background(), "hcaptcha", "proof", ""); valid || err == nil {
		t.Fatalf("malformed provider result = (%t, %v), want false and error", valid, err)
	}
}

func TestProviderCaptchaDescriptorAlwaysHasSimpleFallback(t *testing.T) {
	engine := &contactEngine{config: config.PageContactConfig{Captcha: "hcaptcha", CaptchaSiteKey: "public-key"}, store: newContactTestHandlers(t).contact.store}
	descriptor := engine.captchaDescriptor(httptest.NewRequest(http.MethodGet, "https://example.test/server/contact", nil), time.Now())
	if descriptor["provider"] != "hcaptcha" || descriptor["site_key"] != "public-key" {
		t.Fatalf("provider descriptor = %v", descriptor)
	}
	fallback, ok := descriptor["fallback"].(map[string]string)
	if !ok || fallback["provider"] != "simple" || fallback["captcha_id"] == "" || fallback["question"] == "" {
		t.Fatalf("fallback descriptor = %v", descriptor["fallback"])
	}

	i2pRequest := i2p.WithI2PRequest(httptest.NewRequest(http.MethodGet, "http://example.b32.i2p/server/contact", nil))
	descriptor = engine.captchaDescriptor(i2pRequest, time.Now())
	if descriptor["provider"] != "simple" {
		t.Fatalf("I2P provider = %v, want simple", descriptor["provider"])
	}
}

func TestProviderCaptchaFailureDoesNotFallBackToSimpleProof(t *testing.T) {
	engine := newContactTestHandlers(t).contact
	engine.config.Captcha = "recaptcha"
	engine.config.CaptchaSecretKey = "secret"
	engine.captchaClient = &http.Client{Transport: captchaRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"success":false}`)), Header: make(http.Header)}, nil
	})}
	id, question := engine.newCaptcha(time.Now())
	parts := strings.Fields(question)
	a, _ := strconv.Atoi(parts[0])
	b, _ := strconv.Atoi(parts[2])
	answer := a + b
	if parts[1] == "-" {
		answer = a - b
	}
	valid, err := engine.checkSubmissionCaptcha(httptest.NewRequest(http.MethodPost, "https://example.test/server/contact", nil), contactSubmission{
		CaptchaID: id, CaptchaAnswer: strconv.Itoa(answer), CaptchaResponse: "invalid-provider-proof",
	})
	if err != nil || valid {
		t.Fatalf("invalid provider proof with valid fallback = (%t, %v), want false and nil", valid, err)
	}
}

func TestContactDecodeAcceptsProviderCaptchaField(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/server/contact", strings.NewReader("type=privacy&name=A&email=a%40example.test&subject=Privacy&message=Please+help&request_kind=export&g-recaptcha-response=provider-token"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	submission, err := decodeContactSubmission(request)
	if err != nil || submission.RecaptchaResponse != "provider-token" {
		t.Fatalf("provider form decode = %+v, %v", submission, err)
	}
}

func readRequestBody(t *testing.T, request *http.Request) string {
	t.Helper()
	data, err := io.ReadAll(request.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
