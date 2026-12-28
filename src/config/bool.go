// Package config provides configuration handling for casman.
// See AI.md for details.
package config

import (
	"fmt"
	"strings"
)

// Truthy values (case-insensitive)
var truthyValues = map[string]bool{
	"1": true, "y": true, "t": true, "yes": true, "true": true, "on": true, "ok": true, "okay": true,
	"enable": true, "enabled": true, "yep": true, "yup": true, "yeah": true, "ja": true, "aye": true, "si": true,
	"oui": true, "da": true, "hai": true, "affirmative": true, "accept": true, "allow": true, "grant": true, "agree": true,
	"approve": true, "confirm": true, "permit": true, "include": true, "active": true, "sure": true, "totally": true, "always": true,
}

// Falsy values (case-insensitive)
var falsyValues = map[string]bool{
	"0": true, "n": true, "f": true, "no": true, "false": true, "off": true, "disable": true, "disabled": true,
	"nope": true, "nah": true, "nay": true, "nee": true, "nix": true, "nein": true, "non": true, "niet": true,
	"iie": true, "lie": true, "negative": true, "reject": true, "block": true, "revoke": true, "deny": true, "disagree": true,
	"decline": true, "cancel": true, "forbid": true, "exclude": true, "inactive": true, "noway": true, "never": true, "none": true,
}

// ParseBool parses a string into a boolean using truthy/falsy values.
// Returns the parsed value and nil on success.
// Returns false and an error for invalid values.
// Empty string returns the provided default value.
// See AI.md for details.
func ParseBool(s string, defaultVal bool) (bool, error) {
	s = strings.TrimSpace(strings.ToLower(s))

	if s == "" {
		return defaultVal, nil
	}

	if truthyValues[s] {
		return true, nil
	}

	if falsyValues[s] {
		return false, nil
	}

	return false, fmt.Errorf("invalid boolean value: %q", s)
}

// MustParseBool parses a string into a boolean, panics on invalid value.
// Use only during initialization where invalid config should halt startup.
// See AI.md for details.
func MustParseBool(s string, defaultVal bool) bool {
	val, err := ParseBool(s, defaultVal)
	if err != nil {
		panic(err)
	}
	return val
}

// IsTruthy returns true if the string is a truthy value.
// Returns false for empty, invalid, or falsy values (no error).
// See AI.md for details.
func IsTruthy(s string) bool {
	return truthyValues[strings.TrimSpace(strings.ToLower(s))]
}

// IsFalsy returns true if the string is a falsy value.
// Returns false for empty, invalid, or truthy values (no error).
// See AI.md for details.
func IsFalsy(s string) bool {
	return falsyValues[strings.TrimSpace(strings.ToLower(s))]
}
