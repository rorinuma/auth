package main

import (
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/go-chi/chi/v5"
	"github.com/joho/godotenv"
	"github.com/rorinuma/project/internal/domain/user"
	"github.com/rorinuma/project/internal/inbound/rest/server"
	"github.com/rorinuma/project/internal/outbound/psql"
	"github.com/rorinuma/project/internal/outbound/rdb"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	err := godotenv.Load(".env")
	if err != nil {
		return fmt.Errorf("loading .env file: %w", err)
	}

	db, err := psql.New(os.Getenv("DATABASE_URL"))
	if err != nil {
		return fmt.Errorf("create postgres client: %w", err)
	}
	defer db.Close()

	redis := rdb.NewClient()
	tokenStore := rdb.NewTokenStore(redis)

	config, err := user.NewConfig()
	if err != nil {
		return fmt.Errorf("creating config: %w", err)
	}

	jwtService := user.NewJWTService(config, tokenStore)
	userService := user.NewService(db)

	r := chi.NewRouter()
	server.InitRouter(r, userService, jwtService)

	fmt.Println("Server running on :8080")
	if err := http.ListenAndServe(":8080", r); err != nil {
		return fmt.Errorf("listen and serve error: %w", err)
	}

	return nil
}
