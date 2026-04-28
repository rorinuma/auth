package rdb

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/rorinuma/project/internal/domain/user"
	"github.com/rorinuma/project/internal/inbound/rest/middleware"
)

type TokenStore struct {
	client *redis.Client
}

func NewTokenStore(client *redis.Client) *TokenStore {
	return &TokenStore{client: client}
}

const (
	refreshTokenPrefix = "refresh_token:"
	blacklistPrefix    = "blacklist:"
	tokenVersionPrefix = "token_version:"
	userTokensPrefix   = "user_tokens:"
)

func (s *TokenStore) StoreRefreshToken(ctx context.Context, tokenID, userID string, expiresAt time.Time) error {
	data := &user.RefreshTokenData{
		TokenID:   tokenID,
		UserID:    userID,
		ExpiresAt: expiresAt,
		Revoked:   false,
		CreatedAt: time.Now(),
	}

	jsonData, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("marshal refresh token data: %w", err)
	}

	ttl := time.Until(expiresAt)
	if err := s.client.Set(ctx, refreshTokenPrefix+tokenID, jsonData, ttl).Err(); err != nil {
		return fmt.Errorf("set refresh token: %w", err)
	}

	if err := s.client.SAdd(ctx, userTokensPrefix+userID, tokenID); err != nil {
		return fmt.Errorf("store user token mapping: %w", err)
	}

	return nil
}

func (s *TokenStore) GetRefreshToken(ctx context.Context, tokenID string) (*user.RefreshTokenData, error) {
	jsonData, err := s.client.Get(ctx, refreshTokenPrefix+tokenID).Bytes()
	if err == redis.Nil {
		return nil, user.ErrRefreshTokenNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get refresh token: %w", err)
	}

	var data user.RefreshTokenData
	if err := json.Unmarshal(jsonData, &data); err != nil {
		return nil, fmt.Errorf("unmarshal refresh token data: %w", err)
	}

	return &data, nil
}

func (s *TokenStore) RevokeRefreshToken(ctx context.Context, tokenID string) error {
	data, err := s.GetRefreshToken(ctx, tokenID)

	if err != nil {
		return fmt.Errorf("revoke refresh token: %w", err)
	}
	if data == nil {
		return user.ErrRefreshTokenNotFound
	}

	data.Revoked = true
	jsonData, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("marshalling refresh token data: %w", err)
	}

	ttl := time.Until(data.ExpiresAt)
	if err := s.client.Set(ctx, refreshTokenPrefix+tokenID, jsonData, ttl).Err(); err != nil {
		return fmt.Errorf("set refresh token: %w", err)
	}

	return nil
}

func (s *TokenStore) RevokeAllUserTokens(ctx context.Context, userID string) error {
	logger := middleware.LoggerFrom(ctx)

	tokenIDs, err := s.client.SMembers(ctx, userTokensPrefix+userID).Result()
	if err != nil {
		return fmt.Errorf("get user token IDs: %w", err)
	}

	for _, tokenID := range tokenIDs {
		if err := s.RevokeRefreshToken(ctx, tokenID); err != nil {
			logger.Printf("failed to revoke token %s for user %s: %v", tokenID, userID, err)
			continue
		}
	}

	return nil
}

func (s *TokenStore) IsTokenBlacklisted(ctx context.Context, tokenID string) (bool, error) {
	exists, err := s.client.Exists(ctx, blacklistPrefix+tokenID).Result()
	if err != nil {
		return false, fmt.Errorf("check blacklist: %w", err)
	}

	return exists > 0, err
}

func (s *TokenStore) BlacklistToken(ctx context.Context, tokenID string, expiresAt time.Time) error {
	ttl := time.Until(expiresAt)
	if ttl <= 0 {
		return nil
	}

	if err := s.client.Set(ctx, blacklistPrefix+tokenID, "1", ttl).Err(); err != nil {
		return fmt.Errorf("store blacklist token: %w", err)
	}

	return nil
}

func (s *TokenStore) GetUserTokenVersion(ctx context.Context, userID string) (int, error) {
	version, err := s.client.Get(ctx, tokenVersionPrefix+userID).Int()
	if err == redis.Nil {
		return 0, nil
	}

	if err != nil {
		return 0, fmt.Errorf("get user token version: %w", err)
	}

	return version, nil
}

func (s *TokenStore) IncrementUserTokenVersion(ctx context.Context, userID string) (int64, error) {
	version, err := s.client.Incr(ctx, tokenVersionPrefix+userID).Result()
	if err != nil {
		return 0, fmt.Errorf("increment user token version: %w", err)
	}

	return version, nil
}
