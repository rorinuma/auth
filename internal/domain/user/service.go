package user

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

type service struct {
	repo               Repository
	passwordComparator passwordComparator
}

func NewService(repo Repository) Service {
	return &service{
		repo:               repo,
		passwordComparator: bcryptCompare,
	}
}

func (s *service) Authenticate(ctx context.Context, req *AuthRequest) (*User, error) {
	user, err := s.repo.GetUserByEmail(ctx, req.email)

	if err != nil {
		var notFoundErr *NotFoundError
		if errors.As(err, &notFoundErr) {
			return nil, &AuthError{Cause: err}
		}
		return nil, fmt.Errorf("get user from %#v: %w", req, err)
	}

	if err := s.passwordComparator(user.passwordHash, req.passwordCandidate); err != nil {
		return nil, err
	}

	return user, nil
}

func (s *service) SignUp(ctx context.Context, req *RegistrationRequest) (uuid.UUID, error) {
	user, err := s.repo.CreateUser(ctx, req)
	if err != nil {
		return uuid.Nil, err
	}

	return user.ID(), nil
}

func (s *service) GetUserByID(ctx context.Context, userID uuid.UUID) (*User, error) {
	user, err := s.repo.GetUserByID(ctx, userID)

	if err != nil {
		var notFoundErr *NotFoundError
		if errors.As(err, &notFoundErr) {
			return nil, err
		}

		return nil, fmt.Errorf("service get user by id: %w", err)
	}

	return user, nil
}
