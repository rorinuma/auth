package middleware

import (
	"context"
	"fmt"
	"log"
	"net/http"

	"github.com/go-chi/chi/v5/middleware"
)

type Logger interface {
	Printf(format string, v ...interface{})
}

type requestScopedLogger struct {
	reqID       string
	method      string
	path        string
	innerLogger Logger
}

func (l *requestScopedLogger) Printf(format string, v ...interface{}) {
	formatWithReqFields := fmt.Sprintf("| %s | %s | %s | %s", l.reqID, l.method, l.path, format)
	l.innerLogger.Printf(formatWithReqFields, v...)
}

type contextKey string

const loggerKey contextKey = "logger"

func RequestScopedLoggerInjection(logger Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqID := middleware.GetReqID(r.Context())

			reqLogger := &requestScopedLogger{
				reqID:       reqID,
				method:      r.Method,
				path:        r.URL.Path,
				innerLogger: logger,
			}

			ctx := context.WithValue(r.Context(), loggerKey, reqLogger)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func LoggerFrom(ctx context.Context) Logger {
	if l, ok := ctx.Value(loggerKey).(Logger); ok {
		return l
	}
	return log.Default()
}
