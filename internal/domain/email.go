package domain

import (
	"net/mail"
	"strings"
)

// MaxEmailLength is the practical ceiling from RFC 5321. Anything longer is
// not a real address, and unbounded input is how a hash function becomes a
// denial of service.
const MaxEmailLength = 254

// Email is a normalised, syntactically valid address.
//
// It is a distinct type rather than a string so that "this has been checked
// and normalised" is visible in a function signature. A function taking an
// Email cannot be handed raw user input by mistake.
type Email string

func (e Email) String() string { return string(e) }

// NewEmail normalises and validates a raw address.
//
// Normalisation is lowercasing the whole address. Strictly, RFC 5321 makes
// only the domain case-insensitive and leaves the local part up to the
// receiving server — but effectively every provider treats it insensitively,
// and users certainly do.
//
// What matters far more than which rule is chosen is that the same rule runs
// on registration and on login. Normalise on one path only and a user who
// signs up as John@example.com can never sign in as john@example.com.
func NewEmail(raw string) (Email, error) {
	trimmed := strings.TrimSpace(raw)

	if trimmed == "" {
		return "", ErrInvalidEmail.WithMessage("Email is required")
	}

	if len(trimmed) > MaxEmailLength {
		return "", ErrInvalidEmail.WithMessage(
			"Email must be at most %d characters", MaxEmailLength)
	}

	parsed, err := mail.ParseAddress(trimmed)
	if err != nil {
		return "", ErrInvalidEmail.Wrap(err)
	}

	// mail.ParseAddress happily accepts `John Doe <john@example.com>` and even
	// bare `<john@example.com>`. Storing either would mean the address a user
	// signs in with is not the string in the database, so anything carrying a
	// display name or angle brackets is rejected outright.
	if parsed.Name != "" || parsed.Address != trimmed {
		return "", ErrInvalidEmail.WithMessage("Email must be a plain address, without a display name")
	}

	at := strings.LastIndex(parsed.Address, "@")
	domain := parsed.Address[at+1:]

	// ParseAddress accepts `user@localhost`. That is a legal address and a
	// useless one for a public signup form, so a dotted domain is required.
	if !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return "", ErrInvalidEmail.WithMessage("Email must include a valid domain")
	}

	return Email(strings.ToLower(parsed.Address)), nil
}
