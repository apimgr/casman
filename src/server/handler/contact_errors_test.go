package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestContactAPIErrorsKeepRetryDataInsideCanonicalEnvelope(t *testing.T) {
	tests := []struct {
		name   string
		status int
		write  func(*Handlers, http.ResponseWriter, *http.Request)
	}{
		{
			name:   "validation",
			status: http.StatusBadRequest,
			write: func(h *Handlers, w http.ResponseWriter, r *http.Request) {
				h.contact.validationError(h, w, r, contactSubmission{}, "Please retry.")
			},
		},
		{
			name:   "captcha unavailable",
			status: http.StatusServiceUnavailable,
			write: func(h *Handlers, w http.ResponseWriter, r *http.Request) {
				h.contact.captchaUnavailable(h, w, r, contactSubmission{})
			},
		},
		{
			name:   "rate limited",
			status: http.StatusTooManyRequests,
			write: func(h *Handlers, w http.ResponseWriter, r *http.Request) {
				h.contact.rateError(h, w, r, contactSubmission{})
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			h := newContactTestHandlers(t)
			r := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", nil)
			r.Header.Set("Accept", "application/json")
			w := httptest.NewRecorder()
			test.write(h, w, r)
			assertContactRetryError(t, w, test.status, false)
		})
	}
}

func TestContactFormTitleAndErrorsUseRequestLanguage(t *testing.T) {
	h := newContactTestHandlers(t)
	r := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	r.Header.Set("Accept-Language", "es")
	w := httptest.NewRecorder()
	h.contact.validationError(h, w, r, contactSubmission{Type: "privacy"}, "Please submit the form from this site.")
	body := w.Body.String()
	for _, want := range []string{"Realizar una solicitud de privacidad", "Envía el formulario desde este sitio."} {
		if !strings.Contains(body, want) {
			t.Errorf("localized contact response missing %q: %s", want, body)
		}
	}
	for _, unwanted := range []string{"Make a privacy request", "Please submit the form from this site."} {
		if strings.Contains(body, unwanted) {
			t.Errorf("contact response contains untranslated text %q", unwanted)
		}
	}
}

func TestContactValidationErrorUsesRequestLanguage(t *testing.T) {
	h := newContactTestHandlers(t)
	r := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	r.Header.Set("Accept-Language", "es")
	w := httptest.NewRecorder()
	h.contact.validationError(h, w, r, contactSubmission{}, contactValidationError{}.Error())

	if got := w.Body.String(); !strings.Contains(got, "Revisa los campos enviados.") {
		t.Fatal("localized validation response missing Spanish message")
	} else if strings.Contains(got, "submitted fields are invalid") {
		t.Fatal("validation response contains untranslated text")
	}
}

func TestContactFieldsTranslateLabelsAndOptionsWithoutChangingValues(t *testing.T) {
	fields := localizeContactFields(contactFields(false, "abuse"), "es")
	for _, field := range fields {
		if field.Name == "reported_url" && field.Label != "URL denunciada en este sitio" {
			t.Fatalf("reported URL label = %q", field.Label)
		}
		if field.Name == "reason" {
			if len(field.Options) != len(field.OptionLabels) {
				t.Fatalf("option values and labels have different lengths: %d != %d", len(field.Options), len(field.OptionLabels))
			}
			if field.Options[0] != "illegal_content" || field.OptionLabels[0] != "Contenido ilegal" {
				t.Fatalf("reason option value/label = %q/%q", field.Options[0], field.OptionLabels[0])
			}
			return
		}
	}
	t.Fatal("localized abuse reason field was not returned")
}

func TestContactAPIDisabledReturnsCanonicalNotFound(t *testing.T) {
	h := newContactTestHandlers(t)
	h.contact = nil
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/contact", nil)
	request.Header.Set("Accept-Language", "es")
	response := httptest.NewRecorder()
	h.ContactAPI(response, request)
	if response.Code != http.StatusNotFound || response.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("disabled contact API response = (%d, %q): %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode canonical not-found response: %v", err)
	}
	for _, key := range []string{"ok", "error", "message"} {
		if _, ok := body[key]; !ok {
			t.Fatalf("not-found response omitted %q: %s", key, response.Body.String())
		}
	}
	var message string
	if err := json.Unmarshal(body["message"], &message); err != nil {
		t.Fatalf("decode localized error message: %v", err)
	}
	if message != "No se encontró el recurso solicitado." {
		t.Fatalf("localized not-found message = %q", message)
	}
}

func TestContactAPIReviewErrorKeepsReviewTokenInDetails(t *testing.T) {
	h := newContactTestHandlers(t)
	submission := contactSubmission{
		Name: "Example Visitor", Email: "visitor@example.test", Type: "privacy",
		Subject: "Export request", Message: "Please export my data.", RequestKind: "export",
	}
	now := time.Now()
	submission.FormToken = h.contact.formToken(now.Add(-contactMinFillSeconds * time.Second))
	submission.ReviewToken = h.contact.reviewTokenAt(submission, now.Add(-contactReviewMinSeconds*time.Second))
	r := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", nil)
	r.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()
	h.contact.confirm(h, w, r, submission, false, 0)
	assertContactRetryError(t, w, http.StatusBadRequest, true)
}

func assertContactRetryError(t *testing.T, response *httptest.ResponseRecorder, status int, hasReviewToken bool) {
	t.Helper()
	if response.Code != status {
		t.Fatalf("status = %d, want %d: %s", response.Code, status, response.Body.String())
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	for _, key := range []string{"ok", "error", "message", "details"} {
		if _, ok := body[key]; !ok {
			t.Fatalf("canonical error omitted %q: %s", key, response.Body.String())
		}
	}
	for key := range body {
		if key != "ok" && key != "error" && key != "message" && key != "details" {
			t.Fatalf("non-canonical top-level error field %q: %s", key, response.Body.String())
		}
	}
	var details map[string]json.RawMessage
	if err := json.Unmarshal(body["details"], &details); err != nil {
		t.Fatalf("decode retry details: %v", err)
	}
	var formToken string
	if err := json.Unmarshal(details["form_token"], &formToken); err != nil || formToken == "" {
		t.Fatalf("retry form token missing: %s (%v)", details["form_token"], err)
	}
	if len(details["captcha"]) == 0 || string(details["captcha"]) == "null" {
		t.Fatalf("retry CAPTCHA descriptor missing: %s", details["captcha"])
	}
	if hasReviewToken {
		var reviewToken string
		if err := json.Unmarshal(details["review_token"], &reviewToken); err != nil || reviewToken == "" {
			t.Fatalf("review token missing from error details: %s (%v)", details["review_token"], err)
		}
	}
}
