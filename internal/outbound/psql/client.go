package psql

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rorinuma/project/internal/outbound/psql/sqlc"
)

type queries interface {
	CreateUser(ctx context.Context, params sqlc.CreateUserParams) (sqlc.User, error)
	GetUserByEmail(ctx context.Context, email string) (sqlc.User, error)
	GetUserByID(ctx context.Context, id uuid.UUID) (sqlc.User, error)
}

type Client struct {
	db      *pgxpool.Pool
	queries queries
}

func New(url string) (*Client, error) {
	pool, err := pgxpool.New(context.Background(), url)
	if err != nil {
		return nil, err
	}

	client := &Client{
		db:      pool,
		queries: sqlc.New(pool),
	}

	return client, nil
}

func (c *Client) Close() {
	c.db.Close()
}
