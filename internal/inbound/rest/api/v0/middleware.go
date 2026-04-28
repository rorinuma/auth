package v0

import (
	"errors"
	"net/http"

	chiMiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/rorinuma/project/internal/inbound/rest/middleware"
)

type HandlerFuncWithError func(w http.ResponseWriter, r *http.Request) error

func errorHandling(next HandlerFuncWithError) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		err := next(w, r)
		if err == nil {
			return
		}

		requestID := chiMiddleware.GetReqID(r.Context())

		var jsonErr *JSONError
		if errors.As(err, &jsonErr) {
			middleware.LoggerFrom(r.Context()).Printf("%v\n", err)
			jsonErr.WriteHTTP(w)
			return
		}

		middleware.LoggerFrom(r.Context()).Printf("%v\n", err)
		NewInternalServerError(requestID, err).WriteHTTP(w)
	}
}
