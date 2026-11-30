package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/netpulse/netpulse-win/internal/domain"
)

const (
	tokenByteLength = 32
	tokenFilePerm   = 0o600
	tokenDirPerm    = 0o750
)

// EnsureAuthToken loads an existing bearer token from path or generates a new random
// 256-bit hex token and persists it with restrictive permissions.
func EnsureAuthToken(path string) (string, error) {
	clean := filepath.Clean(path)
	if raw, err := os.ReadFile(clean); err == nil {
		if tok := strings.TrimSpace(string(raw)); len(tok) >= tokenByteLength {
			return tok, nil
		}
	}
	dir := filepath.Dir(clean)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, tokenDirPerm); err != nil {
			return "", err
		}
	}
	buf := make([]byte, tokenByteLength)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(buf)
	if err := os.WriteFile(clean, []byte(tok+"\n"), tokenFilePerm); err != nil {
		return "", err
	}
	return tok, nil
}

// structuredAccessLogger logs allow-listed HTTP request fields without ever logging
// Authorization headers, tokens, or proxy headers.
func structuredAccessLogger(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
			next.ServeHTTP(ww, r)
			status := ww.Status()
			if status == 0 {
				status = http.StatusOK
			}
			logger.Info("http_request",
				"request_id", middleware.GetReqID(r.Context()),
				"method", r.Method,
				"path", r.URL.Path,
				"status", status,
				"bytes", ww.BytesWritten(),
				"duration_ms", time.Since(start).Milliseconds(),
			)
		})
	}
}

// jsonRecoverer converts panics into structured JSON 500 responses with request_id.
func jsonRecoverer(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if rec := recover(); rec != nil {
					logger.Error("http_handler_panic",
						"request_id", middleware.GetReqID(r.Context()),
						"path", r.URL.Path,
					)
					writeError(w, r, http.StatusInternalServerError, ErrCodeInternal, "Internal server error.", nil)
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// maxBodyLimitMiddleware wraps r.Body with http.MaxBytesReader using the configured limit.
func maxBodyLimitMiddleware(maxBytes int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ContentLength > maxBytes {
				mapDomainError(w, r, domain.ErrBodyTooLarge)
				return
			}
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// bearerAuthMiddleware requires a valid local bearer token on mutation-style endpoints.
func bearerAuthMiddleware(expectedToken string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if expectedToken == "" {
				mapDomainError(w, r, domain.ErrUnauthorized)
				return
			}
			auth := r.Header.Get(HeaderAuthorization)
			if !strings.HasPrefix(auth, BearerPrefix) {
				mapDomainError(w, r, domain.ErrUnauthorized)
				return
			}
			provided := strings.TrimPrefix(auth, BearerPrefix)
			if len(provided) != len(expectedToken) || subtle.ConstantTimeCompare([]byte(provided), []byte(expectedToken)) != 1 {
				mapDomainError(w, r, domain.ErrUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
