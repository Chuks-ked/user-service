package domain

import (
	"fmt"
	"strings"
	"unicode"
)

// Password length bounds.
//
// The minimum follows current NIST guidance, which favours length over
// composition rules: "P@ssw0rd!" satisfies every classic complexity rule and
// is on the first page of any cracking dictionary, while "correct horse
// battery staple" satisfies none and is far stronger.
//
// The maximum is not a strength rule, it is a safety one. bcrypt silently
// truncates at 72 bytes, so anything past that contributes nothing — and an
// unbounded password is a free way to make the server do arbitrary work.
const (
	MinPasswordLength = 12
	MaxPasswordLength = 72
)

// ValidatePassword reports whether a plaintext password may be used.
//
// It is deliberately not a composition checklist. The rules here are the ones
// that actually correlate with a password surviving an offline attack: enough
// length, not made of one repeated character, and not one of the handful of
// choices that appear at the top of every breach corpus.
func ValidatePassword(password string) error {
	// Length is measured in bytes, not runes, because bcrypt's 72-byte limit
	// is a byte limit. A 30-character password of emoji would sail past a rune
	// check and still be silently truncated.
	if len(password) < MinPasswordLength {
		return ErrWeakPassword.WithMessage(
			"Password must be at least %d characters", MinPasswordLength)
	}

	if len(password) > MaxPasswordLength {
		return ErrWeakPassword.WithMessage(
			"Password must be at most %d bytes", MaxPasswordLength)
	}

	// Leading or trailing whitespace is almost always a copy-paste accident,
	// and it produces a password the user cannot reliably retype.
	if strings.TrimSpace(password) != password {
		return ErrWeakPassword.WithMessage(
			"Password must not start or end with whitespace")
	}

	if isSingleRepeatedRune(password) {
		return ErrWeakPassword.WithMessage("Password must not be a single repeated character")
	}

	if hasNoVariety(password) {
		return ErrWeakPassword.WithMessage(
			"Password must contain more than one kind of character")
	}

	if isCommonPassword(password) {
		return ErrWeakPassword.WithMessage("That password is too common, please choose another")
	}

	return nil
}

func isSingleRepeatedRune(password string) bool {
	runes := []rune(password)
	for _, r := range runes {
		if r != runes[0] {
			return false
		}
	}

	return true
}

// hasNoVariety reports whether the password is drawn from a single character
// class — all digits, or all lowercase letters.
//
// This is the one composition rule kept, and only because a same-class
// password of a given length has a dramatically smaller search space: twelve
// digits is a million times weaker than twelve mixed characters.
func hasNoVariety(password string) bool {
	var hasLower, hasUpper, hasDigit, hasOther bool

	for _, r := range password {
		switch {
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsDigit(r):
			hasDigit = true
		default:
			hasOther = true
		}
	}

	classes := 0
	for _, present := range []bool{hasLower, hasUpper, hasDigit, hasOther} {
		if present {
			classes++
		}
	}

	return classes < 2
}

// commonPasswords is a token gesture, not a real defence.
//
// A production service would check against a breach corpus — Have I Been
// Pwned's k-anonymity range API lets you do that without ever sending the
// password or its full hash. This list only catches the most obvious choices
// that clear the length rule; it is here so the gap is visible rather than
// forgotten.
var commonPasswords = map[string]struct{}{
	"password":     {},
	"password1":    {},
	"password123":  {},
	"passw0rd123":  {},
	"123456789012": {},
	"qwertyuiop":   {},
	"qwerty123456": {},
	"letmein12345": {},
	"iloveyou1234": {},
	"admin1234567": {},
	"welcome12345": {},
	"changeme1234": {},
}

func isCommonPassword(password string) bool {
	_, found := commonPasswords[strings.ToLower(password)]

	return found
}

// PasswordRequirements describes the policy in words, so the API and any UI
// can state the rules up front instead of making users guess by trial.
func PasswordRequirements() string {
	return fmt.Sprintf(
		"At least %d characters, using more than one kind of character, and not a commonly used password",
		MinPasswordLength)
}
