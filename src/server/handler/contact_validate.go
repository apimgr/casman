package handler

import (
	"net/mail"
	"strings"
	"unicode/utf8"

	"github.com/apimgr/casman/src/server/template"
)

type contactValidationError struct {
	fields []string
}

func (contactValidationError) Error() string {
	return "submitted fields are invalid"
}

func contactValidationFields(err error) []string {
	validationErr, ok := err.(contactValidationError)
	if !ok {
		return nil
	}
	return append([]string(nil), validationErr.fields...)
}

func validateContactSubmission(s contactSubmission, security bool) error {
	fields := contactAPIDescriptors(false)
	if security {
		fields = contactAPIDescriptors(true)
	}
	values := contactValues(s)
	for _, field := range fields {
		value := strings.TrimSpace(values[field.Name])
		required := field.Required || requiredConditionMatches(field.RequiredWhen, values)
		if required && ((field.Type == "checkbox" && value != "true") || (field.Type != "checkbox" && value == "")) {
			return contactValidationError{fields: []string{field.Name}}
		}
		if value == "" {
			continue
		}
		limit := 0
		if field.MaxLength != nil {
			limit = *field.MaxLength
		}
		for _, condition := range pointerSlice(field.MaxLengthWhen) {
			if strings.HasPrefix(value, condition.Prefix) {
				limit = condition.MaxLength
				break
			}
		}
		if limit > 0 && len([]rune(value)) > limit {
			return contactValidationError{fields: []string{field.Name}}
		}
	}
	if name := strings.TrimSpace(s.Name); name == "" || len([]rune(name)) > 100 {
		return contactValidationError{fields: []string{"name"}}
	}
	if _, err := mail.ParseAddress(strings.TrimSpace(s.Email)); err != nil || strings.ContainsAny(s.Email, "\r\n") {
		return contactValidationError{fields: []string{"email"}}
	}
	if security {
		if !oneOf(s.Severity, "critical", "high", "medium", "low", "informational") || !oneOf(s.Component, "Man page catalog", "Web interface", "Search", "API", "CLI", "Tor", "I2P", "Other") || strings.TrimSpace(s.Summary) == "" || strings.TrimSpace(s.StepsToReproduce) == "" || strings.TrimSpace(s.Impact) == "" || !s.CoordinatedAgree {
			return contactValidationError{fields: []string{"severity", "component", "summary", "steps_to_reproduce", "impact", "coordinated_agreement"}}
		}
		if s.Component == "Other" && strings.TrimSpace(s.ComponentOther) == "" {
			return contactValidationError{fields: []string{"component_other"}}
		}
		if !oneOf(s.CreditPreference, "name", "handle", "no", "anonymous") {
			return contactValidationError{fields: []string{"credit_preference"}}
		}
		if s.CreditPreference == "handle" && strings.TrimSpace(s.CreditHandle) == "" {
			return contactValidationError{fields: []string{"credit_handle"}}
		}
		if len([]rune(strings.TrimSpace(s.ComponentOther))) > 255 || len([]rune(strings.TrimSpace(s.Summary))) > 200 || len([]rune(strings.TrimSpace(s.StepsToReproduce))) > 10000 || len([]rune(strings.TrimSpace(s.Impact))) > 5000 || len([]rune(strings.TrimSpace(s.SuggestedFix))) > 5000 || len([]rune(strings.TrimSpace(s.ReportedURL))) > 2048 || len([]rune(strings.TrimSpace(s.CreditHandle))) > 100 {
			return contactValidationError{fields: []string{"component_other", "summary", "steps_to_reproduce", "impact", "suggested_fix", "reported_url", "credit_handle"}}
		}
		if strings.HasPrefix(s.ResearcherGPG, "https://") && len([]rune(s.ResearcherGPG)) > 2048 || len([]rune(s.ResearcherGPG)) > 16384 {
			return contactValidationError{fields: []string{"researcher_gpg"}}
		}
		return nil
	}
	if !oneOf(s.Type, "abuse", "dmca", "privacy") || strings.TrimSpace(s.Subject) == "" || strings.TrimSpace(s.Message) == "" {
		return contactValidationError{fields: []string{"type", "subject", "message"}}
	}
	if (s.Type == "abuse" || s.Type == "dmca") && strings.TrimSpace(s.ReportedURL) == "" {
		return contactValidationError{fields: []string{"reported_url"}}
	}
	if s.Type == "abuse" && !oneOf(s.DMCAReason, "illegal_content", "terms_violation", "harassment", "malware_phishing", "other") {
		return contactValidationError{fields: []string{"reason"}}
	}
	if s.Type == "privacy" && !oneOf(s.RequestKind, "access", "export", "deletion", "correction", "opt_out", "other") {
		return contactValidationError{fields: []string{"request_kind"}}
	}
	if s.Type == "dmca" && (strings.TrimSpace(s.CopyrightedWork) == "" || !s.GoodFaith || !s.Accuracy || strings.TrimSpace(s.Signature) == "") {
		return contactValidationError{fields: []string{"copyrighted_work", "good_faith", "accuracy", "signature"}}
	}
	if len([]rune(strings.TrimSpace(s.CopyrightedWork))) > 2000 || len([]rune(strings.TrimSpace(s.ReportedURL))) > 2048 || len([]rune(strings.TrimSpace(s.Subject))) > 200 || len([]rune(strings.TrimSpace(s.Message))) > 5000 || len([]rune(strings.TrimSpace(s.Signature))) > 100 || len([]rune(strings.TrimSpace(s.Email))) > 254 {
		return contactValidationError{fields: []string{"copyrighted_work", "reported_url", "subject", "message", "signature", "email"}}
	}
	for _, value := range []string{s.Name, s.Email, s.Subject, s.Message, s.ReportedURL, s.CopyrightedWork, s.DMCAReason, s.Signature, s.RequestKind} {
		if !utf8.ValidString(value) {
			return contactValidationError{fields: []string{"name", "email", "subject", "message", "reported_url", "copyrighted_work", "reason", "signature", "request_kind"}}
		}
	}
	return nil
}

func requiredConditionMatches(condition *template.ContactRequiredWhen, values map[string]string) bool {
	if condition == nil {
		return false
	}
	value := values[condition.Field]
	if condition.Equals != "" && value == condition.Equals {
		return true
	}
	for _, allowed := range condition.In {
		if value == allowed {
			return true
		}
	}
	return false
}

func pointerSlice(values *[]template.ContactLengthWhen) []template.ContactLengthWhen {
	if values == nil {
		return nil
	}
	return *values
}

func oneOf(value string, options ...string) bool {
	for _, option := range options {
		if value == option {
			return true
		}
	}
	return false
}
