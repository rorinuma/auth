-- name: GetUserByEmail :one
SELECT id, email, username, password_hash, created_at
FROM users
WHERE email = $1;

-- name: CreateUser :one
INSERT INTO users (id, email, username, password_hash)
VALUES ($1, $2, $3, $4)
RETURNING id, email, username, password_hash, created_at;

-- name: GetUserByID :one
SELECT id, email, username, password_hash, created_at
FROM users
WHERE id = $1;
