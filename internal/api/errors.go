package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/netpulse/netpulse-win/internal/domain"
)

// Stable API error codes returned in error responses.
const (
	ErrCodeInvalidWindow      = "invalid_window"
	ErrCodeInvalidMode        = "invalid_mode"
	ErrCodeInvalidParameter   = "invalid_parameter"
	ErrCodeUnauthorized       = "unauthorized"
	ErrCodeBodyTooLarge       = "body_too_large"
	ErrCodeRateLimited        = "rate_limited"
	ErrCodeThroughputBusy     = "throughput_busy"
	ErrCodeThroughputDisabled = "throughput_disabled"
	ErrCodeStorageUnavailable = "storage_unavailable"
	ErrCodeTimeout            = "timeout"
	ErrCodeInternal           = "internal_error"
	ErrCodeNotFound           = "not_found"
	ErrCodeMethodNotAllowed   = "method_not_allowed"
)

// ErrorDetail carries the structured error payload.
type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Details any    `json:"details,omitempty"`
}

// ErrorEnvelope is the normative JSON error envelope with request_id.
type ErrorEnvelope struct {
	Error     ErrorDetail `json:"error"`
	RequestID string      `json:"request_id"`
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	setSecurityHeaders(w)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code, message string, details any) {
	reqID := middleware.GetReqID(r.Context())
	writeJSON(w, status, ErrorEnvelope{
		Error: ErrorDetail{
			Code:    code,
			Message: message,
			Details: details,
		},
		RequestID: reqID,
	})
}

func mapDomainError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, domain.ErrInvalidWindow):
		writeError(w, r, http.StatusBadRequest, ErrCodeInvalidWindow, "Invalid or unsupported analysis window.", nil)
	case errors.Is(err, domain.ErrInvalidMode):
		writeError(w, r, http.StatusBadRequest, ErrCodeInvalidMode, "Invalid analysis mode; expected rules or hybrid.", nil)
	case errors.Is(err, domain.ErrInvalidParameter):
		writeError(w, r, http.StatusBadRequest, ErrCodeInvalidParameter, "Invalid query or request parameter.", nil)
	case errors.Is(err, domain.ErrUnauthorized):
		writeError(w, r, http.StatusUnauthorized, ErrCodeUnauthorized, "Valid bearer token required.", nil)
	case errors.Is(err, domain.ErrBodyTooLarge):
		writeError(w, r, http.StatusRequestEntityTooLarge, ErrCodeBodyTooLarge, "Request body exceeds configured limit.", nil)
	case errors.Is(err, domain.ErrRateLimited):
		writeError(w, r, http.StatusTooManyRequests, ErrCodeRateLimited, "Another hybrid analysis is currently in progress.", nil)
	case errors.Is(err, domain.ErrThroughputBusy):
		writeError(w, r, http.StatusTooManyRequests, ErrCodeThroughputBusy, "A throughput test is already running.", nil)
	case errors.Is(err, domain.ErrThroughputDisabled):
		writeError(w, r, http.StatusConflict, ErrCodeThroughputDisabled, "Throughput testing is disabled in configuration.", nil)
	case errors.Is(err, domain.ErrStorageUnavailable):
		writeError(w, r, http.StatusServiceUnavailable, ErrCodeStorageUnavailable, "Local telemetry storage is currently unavailable.", nil)
	case errors.Is(err, domain.ErrTimeout), errors.Is(err, context.DeadlineExceeded):
		writeError(w, r, http.StatusGatewayTimeout, ErrCodeTimeout, "Request timed out.", nil)
	default:
		writeError(w, r, http.StatusInternalServerError, ErrCodeInternal, "Internal server error.", nil)
	}
}
