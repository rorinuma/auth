package middleware

import (
	"context"
	"net/http"
	"strings"

	"github.com/rorinuma/project/internal/domain/user"
)

type ErrorHandler func(w http.ResponseWriter, r *http.Request) error

func AuthMiddleware(jwtService *user.JWTService) func(ErrorHandler) ErrorHandler {
	return func(next ErrorHandler) ErrorHandler {
		return func(w http.ResponseWriter, r *http.Request) error {
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				return &user.AuthError{Cause: user.ErrMissingHeader}
			}

			parts := strings.SplitN(authHeader, " ", 2)
			if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") {
				return &user.AuthError{Cause: user.ErrInvalidHeader}
			}

			tokenString := parts[1]

			claims, err := jwtService.ValidateAccessToken(r.Context(), tokenString)
			if err != nil {
				return err
			}

			ctx := context.WithValue(r.Context(), user.ClaimsContextKey, claims)
			return next(w, r.WithContext(ctx))
		}
	}
}
