package user

import (
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
)

type FieldType int

const (
	UUIDFieldType FieldType = iota + 1
	UsernameFieldType
	EmailFieldType
	PasswordFieldType
)

var fieldNames = [4]string{"id", "username", "email", "password"}

func (f FieldType) String() string {

	if int(f) > len(fieldNames) {
		return "unknown"
	}
	return fieldNames[f-1]
}

type AuthError struct {
	Cause error
}

func (e *AuthError) Error() string {
	return "unauthorized"
}

func (e *AuthError) Unwrap() error {
	return e.Cause
}

type NotFoundError struct {
	IDType  FieldType
	IDValue string
}

func (e *NotFoundError) Error() string {
	return fmt.Sprintf("user with %s %q not found", e.IDType, e.IDValue)
}

func (e *NotFoundError) Is(target error) bool {
	var otherNotFoundError *NotFoundError
	if !errors.As(target, &otherNotFoundError) {
		return false
	}

	return e.IDType == otherNotFoundError.IDType && e.IDValue == otherNotFoundError.IDValue
}

func NewNotFoundByIDError(id uuid.UUID) error {
	return &NotFoundError{
		IDType:  UUIDFieldType,
		IDValue: id.String(),
	}
}

func NewNotFoundByEmailError(email EmailAddress) error {
	return &NotFoundError{
		IDType:  EmailFieldType,
		IDValue: email.String(),
	}
}

type ValidationErrors []*ValidationError

func (e *ValidationErrors) PushValidationError(err error) error {
	var validationErr *ValidationError
	if errors.As(err, &validationErr) {
		*e = append(*e, validationErr)
		return nil
	}
	return err
}

func (e ValidationErrors) Any() bool {
	return len(e) > 0
}

func (e ValidationErrors) Error() string {
	var builder strings.Builder
	builder.WriteString("validation errors:\n")
	for _, err := range e {
		builder.WriteString(fmt.Sprintf("\t- %s\n", err.Error()))
	}
	return builder.String()
}

type ValidationError struct {
	Field   FieldType
	Message string
}

type ConflictError struct {
	Field   FieldType
	Message string
}

func (e *ValidationError) Is(target error) bool {
	var otherValidationErr *ValidationError
	if !errors.As(target, &otherValidationErr) {
		return false
	}

	return e.Field == otherValidationErr.Field && e.Message == otherValidationErr.Message
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("{Field: %q, Message: %q}", e.Field, e.Message)
}

func (e ConflictError) Error() string {
	return fmt.Sprintf("{Field: %q, Message: %q}", e.Field, e.Message)
}

func NewUsernameTooShortError() error {
	return &ValidationError{
		Field:   UsernameFieldType,
		Message: fmt.Sprintf("must be at least %d characters long", UsernameMinLen),
	}
}

func NewUsernameTooLongError() error {
	return &ValidationError{
		Field:   UsernameFieldType,
		Message: fmt.Sprintf("must be at most %d characters long", UsernameMaxLen),
	}
}

func NewUsernameFormatError() error {
	return &ValidationError{
		Field:   UsernameFieldType,
		Message: fmt.Sprintf("must match %q", usernamePattern),
	}
}

func NewDuplicateUsernameError(username Username) error {
	return &ConflictError{
		Field:   UsernameFieldType,
		Message: fmt.Sprintf("%q is already registered", username),
	}
}

func NewEmailAddressFormatError(candidate string) error {
	return &ConflictError{
		Field:   EmailFieldType,
		Message: fmt.Sprintf("%q is not a valid email address", candidate),
	}
}

func NewDuplicateEmailError(email EmailAddress) error {
	return &ConflictError{
		Field:   EmailFieldType,
		Message: fmt.Sprintf("%q is already registered", email),
	}
}

func NewPasswordTooShortError() error {
	return &ValidationError{
		Field:   PasswordFieldType,
		Message: fmt.Sprintf("must be at least %d bytes long", PasswordMinLen),
	}
}

func NewPasswordTooLongError() error {
	return &ValidationError{
		Field:   PasswordFieldType,
		Message: fmt.Sprintf("must be at most %d bytes long", PasswordMaxLen),
	}
}

var (
	ErrRefreshTokenNotFound = errors.New("refresh token not found")
	ErrRefreshTokenRevoked  = errors.New("refresh token revoked")
	ErrInvalidToken         = errors.New("invalid token")
	ErrTokenExpired         = errors.New("token expired")
	ErrTokenRevoked         = errors.New("token revoked")
	ErrInvalidClaims        = errors.New("invalid claims")
	ErrInvalidTokenType     = errors.New("invalid token type")
	ErrInvalidHeader        = errors.New("invalid authorization header")
	ErrMissingHeader        = errors.New("missing authorization header")
)
