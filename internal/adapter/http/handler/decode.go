package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"

	"github.com/go-playground/validator/v10"

	"github.com/Chuks-ked/user-service/internal/domain"
)

// maxRequestBody caps how much of a request body will be read.
//
// Every endpoint on this service takes a small JSON object. Without a cap, an
// unauthenticated caller can stream gigabytes at /auth/register before the
// decoder ever decides the payload is invalid.
const maxRequestBody = 1 << 20 // 1 MiB

// validate is shared because building a validator is expensive: it caches
// reflection data per struct type, and a per-request instance would throw that
// cache away every time. It is safe for concurrent use.
var validate = newValidator()

func newValidator() *validator.Validate {
	v := validator.New(validator.WithRequiredStructEnabled())

	// By default the validator reports Go field names. Clients sent us JSON
	// and have never heard of FirstName, so report the json name instead.
	v.RegisterTagNameFunc(func(field reflect.StructField) string {
		name := strings.SplitN(field.Tag.Get("json"), ",", 2)[0]
		if name == "-" {
			return ""
		}

		return name
	})

	return v
}

// validationErrors turns validator output into the field errors carried by the
// error envelope.
func validationErrors(err error) []FieldError {
	var invalid validator.ValidationErrors
	if !errors.As(err, &invalid) {
		return nil
	}

	fields := make([]FieldError, 0, len(invalid))
	for _, fieldErr := range invalid {
		fields = append(fields, FieldError{
			Field:   fieldErr.Field(),
			Message: messageFor(fieldErr),
		})
	}

	return fields
}

func messageFor(fieldErr validator.FieldError) string {
	switch fieldErr.Tag() {
	case "required":
		return "This field is required"
	case "email":
		return "Must be a valid email address"
	case "min":
		return fmt.Sprintf("Must be at least %s characters", fieldErr.Param())
	case "max":
		return fmt.Sprintf("Must be at most %s characters", fieldErr.Param())
	case "e164":
		return "Must be a valid phone number in international format"
	default:
		return "Is not valid"
	}
}

// bindJSON decodes and validates a request body in one step. It returns false
// when it has already written an error response, so a handler can simply
// return.
func bindJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := decodeJSON(w, r, dst); err != nil {
		writeError(w, r, err)

		return false
	}

	if err := validate.Struct(dst); err != nil {
		if fields := validationErrors(err); len(fields) > 0 {
			writeValidationError(w, fields)

			return false
		}

		writeError(w, r, err)

		return false
	}

	return true
}

// decodeJSON reads a JSON request body into dst.
//
// It is stricter than a bare json.Decode in three ways, each closing a real
// failure mode: the body is size-limited, unknown fields are rejected so a
// typo in a field name fails loudly instead of being silently ignored, and a
// second JSON value after the first is refused.
//
// Rejecting unknown fields matters more here than on most services. A client
// that POSTs {"email":..., "is_admin":true} should be told the field does not
// exist, not have it quietly dropped and assume it worked.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(dst); err != nil {
		return decodeError(err)
	}

	// Decode stops at the end of the first JSON value. Anything after it means
	// the client sent something other than the single object we asked for.
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return domain.ErrValidation.WithMessage("Request body must contain a single JSON object")
	}

	return nil
}

// decodeError converts a decoder failure into a message a client can act on.
// The default json error strings mention byte offsets and Go type names, which
// are not useful to somebody debugging their own request.
func decodeError(err error) error {
	var (
		syntaxErr       *json.SyntaxError
		unmarshalTypeEr *json.UnmarshalTypeError
		maxBytesErr     *http.MaxBytesError
	)

	switch {
	case errors.As(err, &syntaxErr):
		return domain.ErrValidation.WithMessage(
			"Request body contains malformed JSON at position %d", syntaxErr.Offset)

	case errors.As(err, &unmarshalTypeEr):
		if unmarshalTypeEr.Field != "" {
			return domain.ErrValidation.WithMessage(
				"Field %q has the wrong type", unmarshalTypeEr.Field)
		}

		return domain.ErrValidation.WithMessage("Request body has the wrong shape")

	case errors.As(err, &maxBytesErr):
		return domain.ErrValidation.WithMessage(
			"Request body must not be larger than %d bytes", maxBytesErr.Limit)

	case errors.Is(err, io.EOF):
		return domain.ErrValidation.WithMessage("Request body must not be empty")

	default:
		// DisallowUnknownFields reports its failure as a plain error with no
		// dedicated type, so the message is the only thing to go on.
		var unknownField string
		if _, scanErr := fmt.Sscanf(err.Error(),
			"json: unknown field %q", &unknownField); scanErr == nil {
			return domain.ErrValidation.WithMessage("Unknown field %q", unknownField)
		}

		return domain.ErrValidation.WithMessage("Request body could not be decoded")
	}
}
