// Package ui serves the read-only admin page and its JSON API.
package ui

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/naveenchand06/llmseal/internal/audit"
	"github.com/naveenchand06/llmseal/internal/auth"
	"github.com/naveenchand06/llmseal/internal/limit"
)

//go:embed index.html
var page string

const maxListed = 500

// Options configures Register.
type Options struct {
	TokenHash auth.Hash
	Store     *audit.Store
	Limiter   *limit.Limiter
	Tenants   []string
	Mode      string
	Version   string
}

// Register adds /ui and /api. All routes are GET only: the UI cannot change
// anything. The page itself holds no data, so it is served without a token;
// every API call needs one.
func Register(mux *http.ServeMux, o Options) {
	csp := contentSecurityPolicy(page)
	mux.HandleFunc("GET /ui", func(w http.ResponseWriter, _ *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Content-Security-Policy", csp)
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-cache")
		_, _ = w.Write([]byte(page))
	})
	mux.Handle("GET /api/stats", RequireToken(o.TokenHash, http.HandlerFunc(o.stats)))
	mux.Handle("GET /api/findings", RequireToken(o.TokenHash, http.HandlerFunc(o.findings)))
}

// contentSecurityPolicy allows exactly the inline script and style of the
// embedded page, identified by hash, and connections to llmseal itself.
func contentSecurityPolicy(html string) string {
	return "default-src 'none'; script-src " + hashOf(html, "script") + "; style-src " + hashOf(html, "style") +
		"; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
}

func hashOf(html, tag string) string {
	_, rest, _ := strings.Cut(html, "<"+tag+">")
	body, _, _ := strings.Cut(rest, "</"+tag+">")
	sum := sha256.Sum256([]byte(body))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

// RequireToken protects a handler with the admin token.
func RequireToken(h auth.Hash, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.Matches(auth.BearerToken(r)) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing or wrong admin token"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

type tenantUsage struct {
	Name   string `json:"name"`
	Used   int64  `json:"tokens_used"`
	Budget int64  `json:"daily_budget"`
}

func (o Options) stats(w http.ResponseWriter, _ *http.Request) {
	tenants := make([]tenantUsage, len(o.Tenants))
	for i, n := range o.Tenants {
		used, budget := o.Limiter.Usage(n)
		tenants[i] = tenantUsage{n, used, budget}
	}
	writeJSON(w, http.StatusOK, struct {
		Version   string        `json:"version"`
		Mode      string        `json:"mode"`
		Generated time.Time     `json:"generated_at"`
		Summary   audit.Summary `json:"summary"`
		Tenants   []tenantUsage `json:"tenants"`
	}{o.Version, o.Mode, time.Now().UTC(), o.Store.Summary(), tenants})
}

func (o Options) findings(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	n := 100
	if s := q.Get("limit"); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil || v < 1 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be a positive number"})
			return
		}
		n = min(v, maxListed)
	}
	writeJSON(w, http.StatusOK, map[string]any{"findings": o.Store.Findings(audit.Filter{
		Type: q.Get("type"), Action: q.Get("action"), Tenant: q.Get("tenant"), Limit: n,
	})})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
