package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/apimgr/casman/src/i2p"
)

const captchaVerifyTimeout = 5 * time.Second

func (e *contactEngine) effectiveCaptchaProvider(r *http.Request) string {
	provider := strings.ToLower(strings.TrimSpace(e.config.Captcha))
	if provider != "recaptcha" && provider != "hcaptcha" {
		return "simple"
	}
	if r != nil && (isTorRequest(r) || i2p.IsI2PRequest(r)) {
		return "simple"
	}
	return provider
}

func (e *contactEngine) captchaDescriptor(r *http.Request, now time.Time) map[string]any {
	provider := e.effectiveCaptchaProvider(r)
	id, question := e.newCaptcha(now)
	if provider == "simple" {
		return map[string]any{"provider": "simple", "captcha_id": id, "question": question}
	}
	return map[string]any{
		"provider": provider,
		"site_key": e.config.CaptchaSiteKey,
		"fallback": map[string]string{"provider": "simple", "captcha_id": id, "question": question},
	}
}

func fallbackCaptchaValues(descriptor map[string]any) (string, string) {
	if fallback, ok := descriptor["fallback"].(map[string]string); ok {
		return fallback["captcha_id"], fallback["question"]
	}
	id, _ := descriptor["captcha_id"].(string)
	question, _ := descriptor["question"].(string)
	return id, question
}

func (e *contactEngine) checkSubmissionCaptcha(r *http.Request, submission contactSubmission) (bool, error) {
	provider := e.effectiveCaptchaProvider(r)
	if provider != "simple" {
		response := providerCaptchaResponse(submission, provider)
		if response != "" {
			return e.verifyProviderCaptcha(r.Context(), provider, response, clientAddress(r))
		}
	}
	answer := submission.CaptchaAnswer
	if answer == "" {
		answer = submission.Captcha
	}
	return e.checkCaptcha(submission.CaptchaID, answer, time.Now()), nil
}

func (e *contactEngine) verifyProviderCaptcha(ctx context.Context, provider, response, remoteIP string) (bool, error) {
	response = strings.TrimSpace(response)
	if response == "" {
		return false, nil
	}
	if provider != "recaptcha" && provider != "hcaptcha" {
		return false, errors.New("unsupported CAPTCHA provider")
	}
	verifyURL := "https://www.google.com/recaptcha/api/siteverify"
	if provider == "hcaptcha" {
		verifyURL = "https://api.hcaptcha.com/siteverify"
	}
	form := url.Values{"secret": {e.config.CaptchaSecretKey}, "response": {response}}
	if remoteIP != "" {
		form.Set("remoteip", remoteIP)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, verifyURL, strings.NewReader(form.Encode()))
	if err != nil {
		return false, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := &http.Client{Timeout: captchaVerifyTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if e.captchaClient != nil {
		client = e.captchaClient
	}
	result, err := client.Do(request)
	if err != nil {
		return false, err
	}
	defer func() { _ = result.Body.Close() }()
	if result.StatusCode < http.StatusOK || result.StatusCode >= http.StatusMultipleChoices {
		return false, errors.New("CAPTCHA provider returned an unsuccessful status")
	}
	var payload struct {
		Success bool `json:"success"`
	}
	body, err := io.ReadAll(io.LimitReader(result.Body, 16*1024+1))
	if err != nil {
		return false, err
	}
	if len(body) > 16*1024 {
		return false, errors.New("CAPTCHA provider response exceeds the size limit")
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return false, err
	}
	return payload.Success, nil
}

func providerCaptchaResponse(submission contactSubmission, provider string) string {
	if strings.TrimSpace(submission.CaptchaResponse) != "" {
		return submission.CaptchaResponse
	}
	switch provider {
	case "recaptcha":
		return submission.RecaptchaResponse
	case "hcaptcha":
		return submission.HCaptchaResponse
	default:
		return ""
	}
}
