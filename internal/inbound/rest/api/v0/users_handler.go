package v0

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	chiMiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/rorinuma/project/internal/domain/user"
)

type UsersHandler struct {
	service    user.Service
	jwtService *user.JWTService
}

func NewUsersHandler(service user.Service, jwtService *user.JWTService) *UsersHandler {
	return &UsersHandler{jwtService: jwtService, service: service}
}

func (h *UsersHandler) Routes() chi.Router {
	r := chi.NewRouter()
	r.Post("/signup", wrap(h.SignUp))
	r.Post("/login", wrap(h.Login))
	r.Post("/refresh", wrap(h.Refresh))

	return r
}

func wrap(h HandlerFuncWithError) http.HandlerFunc {
	return errorHandling(usersErrorHandling(h))
}

func (h *UsersHandler) SignUp(w http.ResponseWriter, r *http.Request) error {
	registrationRequest, err := parseRegistrationRequest(r)

	if err != nil {
		return err
	}

	userID, err := h.service.SignUp(r.Context(), registrationRequest)

	if err != nil {
		return err
	}

	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]string{
		"userId": userID.String(),
	})

	return nil
}

func (h *UsersHandler) Login(w http.ResponseWriter, r *http.Request) error {
	authRequest, err := parseAuthRequest(r)

	validatedUser, err := h.service.Authenticate(r.Context(), authRequest)
	if err != nil {
		return err
	}

	tokenPair, err := h.jwtService.GenerateTokenPair(r.Context(), validatedUser.ID().String())
	if err != nil {
		return err
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "refresh_token",
		Value:    tokenPair.RefreshToken,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		Path:     "/api/users/refresh",
		MaxAge:   int(h.jwtService.Config.RefreshTokenTTL.Seconds()),
	})

	http.SetCookie(w, &http.Cookie{
		Name:     "access_token",
		Value:    tokenPair.AccessToken,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		Path:     "/",
		MaxAge:   int(h.jwtService.Config.AccessTokenTTL.Seconds()),
	})

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]string{
		"message": "login successful",
	}); err != nil {
		return fmt.Errorf("encode response: %w", err)
	}

	return nil
}

type refreshRequestBody struct {
	RefreshToken string `json:"refresh_token"`
}

func (h *UsersHandler) Refresh(w http.ResponseWriter, r *http.Request) error {
	requestID := chiMiddleware.GetReqID(r.Context())
	var refreshToken string

	cookie, err := r.Cookie("refresh_token")
	if err == nil {
		refreshToken = cookie.Value
	} else {
		var body refreshRequestBody
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			return fmt.Errorf("parse refresh request: %w", err)
		}
		refreshToken = body.RefreshToken
	}

	if refreshToken == "" {
		return NewBadRequestError(requestID, fmt.Errorf("refresh token required"))
	}

	tokenPair, err := h.jwtService.RefreshTokens(r.Context(), refreshToken)
	if err != nil {
		return err
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "refresh_token",
		Value:    tokenPair.RefreshToken,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		Path:     "/api/users/refresh",
		MaxAge:   int(7 * 24 * time.Hour / time.Second),
	})

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]string{
		"message": "refresh successful",
	}); err != nil {
		return fmt.Errorf("encode refresh success response: %w", err)
	}

	return nil
}

func (h *UsersHandler) Logout(w http.ResponseWriter, r *http.Request) {
	authHeader := r.Header.Get("Authorization")
	if authHeader != "" {
		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) == 2 {
			_ = h.jwtService.RevokeAccessToken(r.Context(), parts[1])
		}
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "refresh_token",
		Value:    "",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		Path:     "/api/users/refresh",
		MaxAge:   -1,
	})

	w.WriteHeader(http.StatusNoContent)
}

type registrationRequestBody struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

func parseRegistrationRequest(r *http.Request) (*user.RegistrationRequest, error) {
	var body registrationRequestBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return nil, fmt.Errorf("users handler parse registration body: %w", err)
	}

	return user.ParseRegistrationRequest(body.Username, body.Email, body.Password)
}

type authenticationRequestBody struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func parseAuthRequest(r *http.Request) (*user.AuthRequest, error) {
	var body authenticationRequestBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return nil, fmt.Errorf("users handler parse authentication body: %w", err)
	}

	return user.ParseAuthRequest(body.Email, body.Password)
}

func usersErrorHandling(next HandlerFuncWithError) HandlerFuncWithError {
	return func(w http.ResponseWriter, r *http.Request) error {
		err := next(w, r)
		if err == nil {
			return nil
		}

		requestID := chiMiddleware.GetReqID(r.Context())

		var (
			syntaxErr      *json.SyntaxError
			authErr        *user.AuthError
			notFoundErr    *user.NotFoundError
			validationErrs user.ValidationErrors
			conflictErr    *user.ConflictError
		)

		switch {
		case errors.As(err, &syntaxErr):
			return NewBadRequestError(requestID, syntaxErr)
		case errors.As(err, &authErr):
			return NewUnauthorizedError(requestID, authErr)
		case errors.As(err, &notFoundErr):
			return NewNotFoundError(requestID, missingResource{
				name:   "user",
				idType: notFoundErr.IDType.String(),
				id:     notFoundErr.IDValue,
			})
		case errors.As(err, &conflictErr):
			return NewConflictError(requestID, conflictErr, conflictErr.Field)
		case errors.As(err, &validationErrs):
			return NewUnprocessableEntityError(requestID, validationErrs)
		default:
			return err
		}
	}
}
