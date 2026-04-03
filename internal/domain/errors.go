package domain

import (
	"errors"
	"fmt"
)

// Kind classifies an error by how a caller should react to it. It exists so
// that the domain can say "the caller is not who they claim to be" without
// knowing that the transport happens to be HTTP and that the answer is 401.
type Kind int

const (
	// KindInternal is an unexpected failure. Nothing the caller did caused it.
	KindInternal Kind = iota
	// KindNotFound means the addressed resource does not exist.
	KindNotFound
	// KindConflict means the request collides with existing state.
	KindConflict
	// KindValidation means the request was malformed or out of range.
	KindValidation
	// KindUnauthenticated means we do not know who the caller is: no
	// credentials, or credentials that did not check out.
	KindUnauthenticated
	// KindForbidden means we know who the caller is and they still may not do
	// this. The distinction matters: re-authenticating fixes the first and
	// will never fix the second.
	KindForbidden
)

// Error is a domain error carrying a stable, machine-readable code alongside a
// message that is safe to show a client.
//
// The code is part of the service's public contract: clients branch on it, so
// it must not change once released. The message is for humans and may be
// reworded freely.
type Error struct {
	Code    string
	Message string
	Kind    Kind

	wrapped error
}

func (e *Error) Error() string {
	if e.wrapped != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.wrapped)
	}

	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Unwrap exposes the underlying cause so errors.Is and errors.As can see
// through a domain error to whatever produced it.
func (e *Error) Unwrap() error { return e.wrapped }

// Is treats two domain errors as equal when their codes match, so a caller can
// compare against a sentinel even when the error was rebuilt with a different
// message or cause.
func (e *Error) Is(target error) bool {
	var t *Error
	if !errors.As(target, &t) {
		return false
	}

	return e.Code == t.Code
}

// Wrap returns a copy carrying cause as its underlying error. The receiver is
// left untouched so package-level sentinels stay immutable.
func (e *Error) Wrap(cause error) *Error {
	clone := *e
	clone.wrapped = cause

	return &clone
}

// WithMessage returns a copy with a more specific message. The code is
// preserved so clients branching on it keep working.
func (e *Error) WithMessage(format string, args ...any) *Error {
	clone := *e
	clone.Message = fmt.Sprintf(format, args...)

	return &clone
}
