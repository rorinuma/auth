package psql

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/rorinuma/project/internal/domain/user"
	"github.com/rorinuma/project/internal/outbound/psql/sqlc"
)

var _ user.Repository = (*Client)(nil)

func (c *Client) GetUserByID(ctx context.Context, id uuid.UUID) (*user.User, error) {
	return getUserByID(ctx, c.queries, id)
}

func getUserByID(ctx context.Context, q queries, id uuid.UUID) (*user.User, error) {
	row, err := q.GetUserByID(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, user.NewNotFoundByIDError(id)
		}
		return nil, fmt.Errorf("database error: %w", err)
	}

	return parseUser(row.ID, row.Username, row.Email, row.PasswordHash)
}

func (c *Client) GetUserByEmail(ctx context.Context, email user.EmailAddress) (*user.User, error) {
	return getUserByEmail(ctx, c.queries, email)
}

func getUserByEmail(ctx context.Context, q queries, email user.EmailAddress) (*user.User, error) {
	row, err := q.GetUserByEmail(ctx, email.String())

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, user.NewNotFoundByEmailError(email)
		}
		return nil, fmt.Errorf("database error: %w", err)
	}

	return parseUser(row.ID, row.Username, row.Email, row.PasswordHash)
}

func (c *Client) CreateUser(ctx context.Context, req *user.RegistrationRequest) (*user.User, error) {
	return createUser(ctx, c.queries, req)
}

func createUser(ctx context.Context, q queries, req *user.RegistrationRequest) (*user.User, error) {
	row, err := q.CreateUser(ctx, newCreateUserParamsFromRegistrationRequest(req))
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			return nil, createUserErrToDomain(pgErr, req)
		}
		return nil, fmt.Errorf("create user record from request %#v: %w", req, err)
	}

	return parseUser(row.ID, row.Username, row.Email, row.PasswordHash)
}

func newCreateUserParamsFromRegistrationRequest(req *user.RegistrationRequest) sqlc.CreateUserParams {
	return sqlc.CreateUserParams{
		ID:           uuid.New(),
		Email:        req.Email().String(),
		Username:     req.Username().String(),
		PasswordHash: req.PasswordHash().String(),
	}
}

func createUserErrToDomain(err *pgconn.PgError, req *user.RegistrationRequest) error {
	if err.Code == "23505" {
		if strings.Contains(err.ConstraintName, "email") {
			return user.NewDuplicateEmailError(req.Email())
		}
		if strings.Contains(err.ConstraintName, "username") {
			return user.NewDuplicateUsernameError(req.Username())
		}
	}

	return err
}

func parseUser(
	id uuid.UUID,
	username string,
	email string,
	passwordHash string,
) (*user.User, error) {
	parsedEmail, err := user.ParseEmailAddress(email)
	if err != nil {
		return nil, err
	}

	parsedUsername, err := user.ParseUsername(username)
	if err != nil {
		return nil, err
	}

	parsedPasswordHash, err := user.ParsePassword(passwordHash)

	return user.NewUser(id, parsedUsername, parsedEmail, parsedPasswordHash), nil
}
