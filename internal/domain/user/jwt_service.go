package user

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

type JWTService struct {
	Config     *Config
	tokenStore TokenStore
}

type Config struct {
	AccessTokenSecret  []byte
	RefreshTokenSecret []byte
	AccessTokenTTL     time.Duration
	RefreshTokenTTL    time.Duration
	Issuer             string
	Audience           []string
}

func NewJWTService(config *Config, store TokenStore) *JWTService {
	return &JWTService{
		Config:     config,
		tokenStore: store,
	}
}

func (s *JWTService) GenerateAccessToken(ctx context.Context, userID string) (string, error) {
	version, err := s.tokenStore.GetUserTokenVersion(ctx, userID)
	if err != nil {
		return "", fmt.Errorf("failed to get token version: %w", err)
	}

	now := time.Now()
	tokenID := uuid.New().String()

	claims := CustomClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        tokenID,
			Subject:   userID,
			Issuer:    s.Config.Issuer,
			Audience:  s.Config.Audience,
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(s.Config.AccessTokenTTL)),
		},
		UserID:       userID,
		TokenVersion: version,
		TokenType:    "access",
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	signedToken, err := token.SignedString(s.Config.AccessTokenSecret)
	if err != nil {
		return "", fmt.Errorf("failed to sign access token: %w", err)
	}

	return signedToken, nil
}

func (s *JWTService) GenerateRefreshToken(ctx context.Context, userID string) (string, error) {
	now := time.Now()
	tokenID := uuid.New().String()
	expiresAt := now.Add(s.Config.RefreshTokenTTL)

	claims := CustomClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        tokenID,
			Subject:   userID,
			Issuer:    s.Config.Issuer,
			Audience:  s.Config.Audience,
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
		UserID:    userID,
		TokenType: "refresh",
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	signedToken, err := token.SignedString(s.Config.RefreshTokenSecret)
	if err != nil {
		return "", fmt.Errorf("failed to sign refresh token: %w", err)
	}

	if err := s.tokenStore.StoreRefreshToken(ctx, tokenID, userID, expiresAt); err != nil {
		return "", fmt.Errorf("failed to store refresh token: %w", err)
	}

	return signedToken, nil
}

func (s *JWTService) GenerateTokenPair(ctx context.Context, userID string) (*TokenPair, error) {
	accessToken, err := s.GenerateAccessToken(ctx, userID)
	if err != nil {
		return nil, err
	}

	refreshToken, err := s.GenerateRefreshToken(ctx, userID)
	if err != nil {
		return nil, err
	}

	return &TokenPair{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		ExpiresAt:    time.Now().Add(s.Config.AccessTokenTTL),
	}, nil
}

func (s *JWTService) ValidateAccessToken(ctx context.Context, tokenString string) (*CustomClaims, error) {
	token, err := jwt.ParseWithClaims(
		tokenString,
		&CustomClaims{},
		func(token *jwt.Token) (interface{}, error) {
			if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
			}
			return s.Config.AccessTokenSecret, nil
		},
		jwt.WithValidMethods([]string{"HS256"}),
		jwt.WithIssuer(s.Config.Issuer),
		jwt.WithAudience(s.Config.Audience[0]),
		jwt.WithExpirationRequired(),
	)

	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return nil, &AuthError{Cause: ErrTokenExpired}
		}
		return nil, &AuthError{Cause: ErrInvalidToken}
	}

	claims, ok := token.Claims.(*CustomClaims)

	if !ok || !token.Valid {
		return nil, &AuthError{Cause: ErrInvalidClaims}
	}

	if claims.TokenType != "access" {
		return nil, &AuthError{Cause: ErrInvalidTokenType}
	}

	blacklisted, err := s.tokenStore.IsTokenBlacklisted(ctx, claims.ID)
	if err != nil {
		return nil, fmt.Errorf("check token blacklist: %w", err)
	}
	if blacklisted {
		return nil, &AuthError{Cause: ErrTokenRevoked}
	}

	currentVersion, err := s.tokenStore.GetUserTokenVersion(ctx, claims.UserID)
	if err != nil {
		return nil, fmt.Errorf("get user token version: %w", err)
	}
	if claims.TokenVersion < currentVersion {
		return nil, &AuthError{Cause: ErrTokenRevoked}
	}

	return claims, nil
}

func (s *JWTService) RefreshTokens(ctx context.Context, refreshTokenString string) (*TokenPair, error) {
	token, err := jwt.ParseWithClaims(
		refreshTokenString,
		&CustomClaims{},
		func(token *jwt.Token) (interface{}, error) {
			if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
			}
			return s.Config.RefreshTokenSecret, nil
		},
		jwt.WithValidMethods([]string{"HS256"}),
		jwt.WithIssuer(s.Config.Issuer),
		jwt.WithAudience(s.Config.Audience[0]),
		jwt.WithExpirationRequired(),
	)

	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return nil, &AuthError{Cause: ErrTokenExpired}
		}
		return nil, &AuthError{Cause: ErrInvalidToken}
	}

	claims, ok := token.Claims.(*CustomClaims)
	if !ok || !token.Valid {
		return nil, &AuthError{Cause: ErrInvalidClaims}
	}

	if claims.TokenType != "refresh" {
		return nil, &AuthError{Cause: ErrInvalidTokenType}
	}

	storedToken, err := s.tokenStore.GetRefreshToken(ctx, claims.ID)
	if err != nil {
		return nil, fmt.Errorf("get stored refresh token: %w", err)
	}
	if storedToken == nil {
		return nil, &AuthError{Cause: ErrRefreshTokenNotFound}
	}
	if storedToken.Revoked {
		_ = s.tokenStore.RevokeAllUserTokens(ctx, claims.UserID)
		return nil, &AuthError{Cause: ErrTokenRevoked}
	}

	if err := s.tokenStore.RevokeRefreshToken(ctx, claims.ID); err != nil {
		return nil, fmt.Errorf("revoke old refresh token: %w", err)
	}

	return s.GenerateTokenPair(ctx, claims.UserID)
}

func (s *JWTService) RevokeAccessToken(ctx context.Context, tokenString string) error {
	token, _, err := jwt.NewParser().ParseUnverified(tokenString, &CustomClaims{})
	if err != nil {
		return fmt.Errorf("parse token: %w", err)
	}

	claims, ok := token.Claims.(*CustomClaims)
	if !ok {
		return &AuthError{Cause: ErrInvalidClaims}
	}

	return s.tokenStore.BlacklistToken(ctx, claims.ID, claims.ExpiresAt.Time)
}

func (s *JWTService) RevokeAllUserTokens(ctx context.Context, userID string) error {
	_, err := s.tokenStore.IncrementUserTokenVersion(ctx, userID)
	if err != nil {
		return fmt.Errorf("failed to increment token version: %w", err)
	}

	return s.tokenStore.RevokeAllUserTokens(ctx, userID)
}

type ContextKey string

const (
	ClaimsContextKey ContextKey = "claims"
)

func GetClaimsFromContext(ctx context.Context) (*CustomClaims, bool) {
	claims, ok := ctx.Value(ClaimsContextKey).(*CustomClaims)
	return claims, ok
}

func NewConfig() (*Config, error) {
	accessSecret := os.Getenv("JWT_ACCESS_SECRET")
	refreshSecret := os.Getenv("JWT_REFRESH_SECRET")

	if len(accessSecret) < 32 || len(refreshSecret) < 32 {
		return nil, errors.New("JWT secrets must be at least 32 characters")
	}

	return &Config{
		AccessTokenSecret:  []byte(accessSecret),
		RefreshTokenSecret: []byte(refreshSecret),
		AccessTokenTTL:     15 * time.Minute,
		RefreshTokenTTL:    7 * 24 * time.Hour,
		Issuer:             "project",
		Audience:           []string{"api"},
	}, nil
}

func GenerateSecureSecret(length int) (string, error) {
	bytes := make([]byte, length)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(bytes), nil
}
