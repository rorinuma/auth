package v0

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/rorinuma/project/internal/domain/user"
)

type JSONError struct {
	RequestID string              `json:"id"`
	Status    int                 `json:"status"`
	Message   string              `json:"message"`
	Errors    map[string][]string `json:"errors,omitempty"`
	cause     error
}

func (e *JSONError) Error() string {
	return fmt.Sprintf("{RequestID:%q, Status:%d, Message:%q, Errors:%v, cause:%v}",
		e.RequestID, e.Status, e.Message, e.Errors, e.cause)
}

func (e *JSONError) Is(other error) bool {
	var otherJSONErr *JSONError
	return errors.As(other, &otherJSONErr) &&
		e.RequestID == otherJSONErr.RequestID &&
		e.Status == otherJSONErr.Status &&
		e.Message == otherJSONErr.Message &&
		maps.EqualFunc(e.Errors, otherJSONErr.Errors, func(v1 []string, v2 []string) bool {
			return slices.Equal(v1, v2)
		})
}

func (e *JSONError) WriteHTTP(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.Status)
	data, err := json.Marshal(e)
	if err != nil {
		http.Error(w, `{"status":500,"message":"internal server error"}`, http.StatusInternalServerError)
		return
	}

	w.Write(data)
}

func NewBadRequestError(requestID string, cause error) error {
	return &JSONError{
		RequestID: requestID,
		Status:    http.StatusBadRequest,
		Message:   "request body was not valid JSON",
		cause:     cause,
	}
}

type missingResource struct {
	name   string
	idType string
	id     string
}

func NewNotFoundError(requestID string, resource missingResource) error {
	resourceName := strings.ToUpper(resource.name[:1]) + resource.name[1:]
	return &JSONError{
		RequestID: requestID,
		Status:    http.StatusNotFound,
		Message:   fmt.Sprintf("%s with %s %q not found", resourceName, resource.idType, resource.id),
	}
}

func NewUnauthorizedError(requestID string, cause error) error {
	return &JSONError{
		RequestID: requestID,
		Status:    http.StatusUnauthorized,
		Message:   http.StatusText(http.StatusUnauthorized),
		cause:     cause,
	}
}

type validationErrorMessages map[string][]string

func NewUnprocessableEntityError(requestID string, validationErrs user.ValidationErrors) error {
	errorMessages := make(validationErrorMessages)
	if err := formatValidationErrors(validationErrs, errorMessages); err != nil {
		return err
	}

	return &JSONError{
		RequestID: requestID,
		Status:    http.StatusUnprocessableEntity,
		Message:   "Request contained invalid fields",
		Errors:    errorMessages,
		cause:     validationErrs,
	}
}

func NewConflictError(requestID string, cause error, field user.FieldType) error {
	errors := map[string][]string{
		field.String(): {"already exists"},
	}

	return &JSONError{
		RequestID: requestID,
		Status:    http.StatusConflict,
		Message:   "resource conflict",
		Errors:    errors,
		cause:     cause,
	}
}

func formatValidationErrors(errs user.ValidationErrors, messages validationErrorMessages) error {
	for _, err := range errs {
		switch err.Field {
		case user.EmailFieldType:
			messages["email"] = append(messages["email"], err.Message)
		case user.PasswordFieldType:
			messages["password"] = append(messages["password"], err.Message)
		case user.UsernameFieldType:
			messages["username"] = append(messages["username"], err.Message)
		default:
			return fmt.Errorf(
				"unhandled validation error with field type %[1]q (enum value %[1]d): %w",
				err.Field,
				err,
			)
		}
	}

	return nil
}

func NewInternalServerError(requestID string, cause error) *JSONError {
	return &JSONError{
		RequestID: requestID,
		Status:    http.StatusInternalServerError,
		Message:   http.StatusText(http.StatusInternalServerError),
		cause:     cause,
	}
}
