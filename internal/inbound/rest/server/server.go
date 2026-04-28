package server

import (
	"log"
	"net/http"
	"os"
	"time"

	"github.com/go-chi/chi/v5"
	chiMiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"github.com/rorinuma/project/internal/domain/user"
	v0 "github.com/rorinuma/project/internal/inbound/rest/api/v0"
	"github.com/rorinuma/project/internal/inbound/rest/middleware"
)

func InitRouter(r chi.Router, userService user.Service, jwtService *user.JWTService) {
	r.Use(chiMiddleware.RequestID)
	r.Use(chiMiddleware.RealIP)
	r.Use(chiMiddleware.Logger)
	r.Use(chiMiddleware.Recoverer)
	r.Use(middleware.RequestScopedLoggerInjection(log.New(os.Stdout, "", log.LstdFlags)))

	r.Use(chiMiddleware.Timeout(60 * time.Second))

	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   []string{"http://localhost:5173"},
		AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type", "X-CSRF-Token"},
		ExposedHeaders:   []string{"Link"},
		AllowCredentials: true,
		MaxAge:           300,
	}))

	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("hi"))
	})

	usersHandler := v0.NewUsersHandler(userService, jwtService)

	r.Mount("/api/users", usersHandler.Routes())
}
