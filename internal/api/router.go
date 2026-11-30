package api

import (
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/netpulse/netpulse-win/internal/config"
)

// NewRouter builds the Chi v5 HTTP router enforcing the normative middleware chain:
// RequestID -> structured access log -> Recoverer -> body limit -> timeout.
// Proxy headers (RealIP / X-Forwarded-*) are intentionally never trusted on loopback.
func NewRouter(deps HandlerDeps, logger *slog.Logger) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	r := chi.NewRouter()

	maxBody := deps.Config.Server.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = config.DefaultMaxBodyBytes
	}
	reqTimeout := deps.Config.Server.RequestTimeout.Std()
	if reqTimeout <= 0 {
		reqTimeout = config.DefaultRequestTimeout
	}

	// Normative middleware order.
	r.Use(middleware.RequestID)
	r.Use(structuredAccessLogger(logger))
	r.Use(jsonRecoverer(logger))
	r.Use(maxBodyLimitMiddleware(maxBody))
	r.Use(middleware.Timeout(reqTimeout))

	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, http.StatusNotFound, ErrCodeNotFound, "Endpoint not found.", nil)
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, http.StatusMethodNotAllowed, ErrCodeMethodNotAllowed, "HTTP method not allowed.", nil)
	})

	h := &handlers{deps: deps}

	r.Get(RouteHealthz, h.healthz)
	r.Get(RouteReadyz, h.readyz)
	if deps.MetricsHandler != nil {
		r.Method(http.MethodGet, RouteMetrics, deps.MetricsHandler)
	}

	r.Get(RouteSummary, h.summary)
	r.Post(RouteAnalyze, h.analyze)
	r.Get(RouteDiagnoses, h.diagnoses)
	r.Get(RouteEvents, h.events)

	// Mutation-style local endpoint requires the ACL-protected bearer token.
	r.With(bearerAuthMiddleware(deps.AuthToken)).Post(RouteThroughput, h.triggerThroughput)

	return r
}
