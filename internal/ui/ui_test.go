package ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/naveenchand06/llmseal/internal/audit"
	"github.com/naveenchand06/llmseal/internal/auth"
	"github.com/naveenchand06/llmseal/internal/finding"
	"github.com/naveenchand06/llmseal/internal/limit"
	"github.com/naveenchand06/llmseal/internal/policy"
	"github.com/naveenchand06/llmseal/internal/scan"
)

func newMux() *http.ServeMux {
	store := audit.NewStore(10, nil)
	for _, typ := range []string{"secret.jwt", "pii.email"} {
		e := &audit.Event{Tenant: "acme", Action: audit.ActionRedact}
		e.AddFindings(scan.Input, []policy.Applied{{Finding: finding.Finding{Type: typ, Preview: "****"}, Action: policy.Redact}})
		store.Record(e)
	}
	l := limit.New(map[string]limit.Config{"acme": {DailyTokens: 100}}, nil)
	r, _ := l.Reserve("acme", 1)
	r.Settle(25)
	mux := http.NewServeMux()
	Register(mux, Options{TokenHash: auth.HashKey("tok"), Store: store, Limiter: l, Tenants: []string{"acme"}, Mode: "enforce", Version: "test"})
	return mux
}

func get(mux http.Handler, method, path, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func TestAPIRequiresToken(t *testing.T) {
	mux := newMux()
	for _, p := range []string{"/api/stats", "/api/findings"} {
		for _, tok := range []string{"", "wrong"} {
			if w := get(mux, "GET", p, tok); w.Code != 401 || strings.Contains(w.Body.String(), "acme") {
				t.Errorf("%s with %q: %d", p, tok, w.Code)
			}
		}
		for _, m := range []string{"POST", "PUT", "DELETE"} {
			if w := get(mux, m, p, "tok"); w.Code != 405 {
				t.Errorf("%s %s: %d, the API must be read-only", m, p, w.Code)
			}
		}
	}
}

func TestStats(t *testing.T) {
	var got struct {
		Mode    string
		Summary audit.Summary
		Tenants []map[string]any
	}
	w := get(newMux(), "GET", "/api/stats", "tok")
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 {
		t.Fatal(w.Code, err)
	}
	if got.Mode != "enforce" || got.Summary.Totals.Redacted != 2 || len(got.Summary.Hours) != 24 || got.Tenants[0]["tokens_used"] != 25.0 || got.Tenants[0]["daily_budget"] != 100.0 {
		t.Errorf("%+v", got)
	}
}

func TestFindings(t *testing.T) {
	mux := newMux()
	for q, want := range map[string]int{"": 2, "?type=pii": 1, "?type=secret.jwt&action=redact&tenant=acme": 1, "?tenant=x": 0, "?limit=1": 1, "?limit=99999": 2} {
		var got struct{ Findings []audit.Record }
		w := get(mux, "GET", "/api/findings"+q, "tok")
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got.Findings) != want || got.Findings == nil {
			t.Errorf("%q: %d findings, want %d (%v)", q, len(got.Findings), want, err)
		}
	}
	if w := get(mux, "GET", "/api/findings?limit=x", "tok"); w.Code != 400 {
		t.Error("bad limit accepted")
	}
}

func TestPageIsSelfContained(t *testing.T) {
	w := get(newMux(), "GET", "/ui", "")
	csp := w.Header().Get("Content-Security-Policy")
	if w.Code != 200 || strings.Contains(csp, "unsafe") || !strings.Contains(csp, "default-src 'none'") || strings.Count(csp, "'sha256-") != 2 {
		t.Errorf("%d, CSP %q", w.Code, csp)
	}
	html := w.Body.String()
	if m := regexp.MustCompile(`https?://[^"]*`).FindAllString(html, -1); len(m) != 1 || m[0] != "http://www.w3.org/2000/svg" {
		t.Errorf("the page references external URLs: %v", m)
	}
	if regexp.MustCompile(`innerHTML|insertAdjacentHTML|document\.write|eval\(|\son\w+=|\sstyle=`).MatchString(html) {
		t.Error("the page uses an unsafe or CSP-incompatible construct")
	}
}
