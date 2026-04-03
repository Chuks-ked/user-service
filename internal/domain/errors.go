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

// Sentinel errors for every condition the domain can report. Callers match on
// these with errors.Is instead of inspecting strings.
var (
	ErrUserNotFound = &Error{
		Code:    "USER_NOT_FOUND",
		Message: "User with given ID was not found",
		Kind:    KindNotFound,
	}

	ErrEmailAlreadyExists = &Error{
		Code:    "EMAIL_ALREADY_EXISTS",
		Message: "An account with that email already exists",
		Kind:    KindConflict,
	}

	// ErrInvalidCredentials is returned for a wrong password AND for an
	// address that was never registered.
	//
	// One error for both is the point. Distinguishing them turns the login
	// endpoint into an oracle for which addresses hold accounts, which is the
	// first step of a credential stuffing run and a privacy leak in its own
	// right — "is this person on this site" is sometimes the sensitive part.
	ErrInvalidCredentials = &Error{
		Code:    "INVALID_CREDENTIALS",
		Message: "Email or password is incorrect",
		Kind:    KindUnauthenticated,
	}

	ErrInvalidToken = &Error{
		Code:    "INVALID_TOKEN",
		Message: "The access token is missing, malformed or expired",
		Kind:    KindUnauthenticated,
	}

	ErrAccountInactive = &Error{
		Code:    "ACCOUNT_INACTIVE",
		Message: "This account has been deactivated",
		Kind:    KindForbidden,
	}

	ErrIncorrectPassword = &Error{
		Code:    "INCORRECT_PASSWORD",
		Message: "The current password is incorrect",
		Kind:    KindUnauthenticated,
	}

	ErrPasswordUnchanged = &Error{
		Code:    "PASSWORD_UNCHANGED",
		Message: "The new password must differ from the current one",
		Kind:    KindValidation,
	}

	ErrWeakPassword = &Error{
		Code:    "WEAK_PASSWORD",
		Message: "The password does not meet the minimum requirements",
		Kind:    KindValidation,
	}

	ErrInvalidEmail = &Error{
		Code:    "INVALID_EMAIL",
		Message: "That does not look like a valid email address",
		Kind:    KindValidation,
	}

	ErrValidation = &Error{
		Code:    "VALIDATION_ERROR",
		Message: "One or more fields are invalid",
		Kind:    KindValidation,
	}

	ErrInternal = &Error{
		Code:    "INTERNAL_ERROR",
		Message: "An unexpected error occurred",
		Kind:    KindInternal,
	}
)

// AsError extracts a domain error from an error chain.
//
// Anything that is not a domain error is reported as an internal error. That
// default is what stops a bcrypt failure, a pgx error or a JWT parse error
// reaching a client verbatim — those messages carry table names, constraint
// names and sometimes enough detail to fingerprint the signing setup.
func AsError(err error) *Error {
	if err == nil {
		return nil
	}

	var domainErr *Error
	if errors.As(err, &domainErr) {
		return domainErr
	}

	return ErrInternal.Wrap(err)
}
