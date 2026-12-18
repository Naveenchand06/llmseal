package proxy

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/naveenchand06/llmseal/internal/jsontree"
	"github.com/naveenchand06/llmseal/internal/policy"
	"github.com/naveenchand06/llmseal/internal/scan"
)

// apiError is an error in the OpenAI wire format. Messages are fixed strings
// or built from config values; they never quote the request or the response.
type apiError struct {
	status     int
	typ        string
	code       string
	message    string
	retryAfter time.Duration
	noRetry    bool
}

func (e *apiError) Error() string { return e.code }

func (e *apiError) node() *jsontree.Node {
	return jsontree.NewObject("error", jsontree.NewObject(
		"message", jsontree.NewString(e.message),
		"type", jsontree.NewString(e.typ),
		"param", &jsontree.Node{},
		"code", jsontree.NewString(e.code),
	))
}

func (e *apiError) write(w http.ResponseWriter) {
	h := w.Header()
	if e.retryAfter > 0 {
		h.Set("Retry-After", strconv.Itoa(int(e.retryAfter.Seconds())+1))
	}
	if e.noRetry {
		h.Set("X-Should-Retry", "false") // honoured by the OpenAI SDKs
	}
	if e.status == http.StatusUnauthorized {
		h.Set("WWW-Authenticate", "Bearer")
	}
	h.Set("Content-Type", "application/json")
	w.WriteHeader(e.status)
	_, _ = w.Write(append(e.node().Encode(), '\n'))
}

func badRequest(code, format string, a ...any) *apiError {
	return &apiError{status: http.StatusBadRequest, typ: "invalid_request_error", code: code, message: fmt.Sprintf(format, a...)}
}

func upstreamError(code, message string) *apiError {
	return &apiError{status: http.StatusBadGateway, typ: "upstream_error", code: code, message: message}
}

var (
	errUnauthorized = &apiError{status: http.StatusUnauthorized, typ: "invalid_request_error", code: "invalid_api_key", message: "Missing or unknown llmseal key. Send it as: Authorization: Bearer lseal_<tenant>_<random>"}
	errOverloaded   = &apiError{status: http.StatusServiceUnavailable, typ: "server_error", code: "overloaded", message: "llmseal is at its concurrent request limit", retryAfter: time.Second}
	errInternal     = &apiError{status: http.StatusInternalServerError, typ: "server_error", code: "internal_error", message: "llmseal failed to process the request"}
	errScanFailed   = &apiError{status: http.StatusInternalServerError, typ: "server_error", code: "scan_failed", message: "llmseal could not scan the content, so it was not forwarded"}
	errTooLarge     = &apiError{status: http.StatusRequestEntityTooLarge, typ: "invalid_request_error", code: "request_too_large", message: "The request body exceeds the configured limit"}
)

// blocked explains which rule fired and where, without the sensitive value.
func blocked(dir scan.Direction, d policy.Decision) *apiError {
	what, code := "Request", "request_blocked"
	if dir == scan.Output {
		what, code = "Response", "response_blocked"
	}
	msg := what + " blocked by llmseal policy"
	if f, ok := d.Strictest(); ok {
		msg += fmt.Sprintf(": rule %q matched %s (%s severity)", f.Rule, f.Type, f.Severity)
		if f.Location != "" {
			msg += " at " + f.Location
		}
		if f.Score > 0 {
			msg += fmt.Sprintf(", score %d", f.Score)
		}
	}
	return &apiError{status: http.StatusForbidden, typ: "policy_violation", code: code, message: msg, noRetry: true}
}
