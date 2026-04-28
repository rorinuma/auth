package user

import (
	"context"
	"time"

	"github.com/google/uuid"
)

type Repository interface {
	GetUserByID(ctx context.Context, userID uuid.UUID) (*User, error)
	GetUserByEmail(ctx context.Context, email EmailAddress) (*User, error)
	CreateUser(ctx context.Context, arg *RegistrationRequest) (*User, error)
}

type Service interface {
	Authenticate(ctx context.Context, req *AuthRequest) (*User, error)
	SignUp(ctx context.Context, req *RegistrationRequest) (uuid.UUID, error)
	GetUserByID(ctx context.Context, userID uuid.UUID) (*User, error)
}

type TokenStore interface {
	GetUserTokenVersion(ctx context.Context, userID string) (int, error)
	IncrementUserTokenVersion(ctx context.Context, userID string) (int64, error)
	StoreRefreshToken(ctx context.Context, tokenID, userID string, expiresAt time.Time) error
	GetRefreshToken(ctx context.Context, tokenID string) (*RefreshTokenData, error)
	RevokeRefreshToken(ctx context.Context, tokenID string) error
	RevokeAllUserTokens(ctx context.Context, userID string) error
	BlacklistToken(ctx context.Context, tokenID string, expiresAt time.Time) error
	IsTokenBlacklisted(ctx context.Context, tokenID string) (bool, error)
}
