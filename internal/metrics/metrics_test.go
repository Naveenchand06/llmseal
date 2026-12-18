package metrics

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/naveenchand06/llmseal/internal/audit"
)

func TestMetrics(t *testing.T) {
	m := New()
	m.Record(&audit.Event{Tenant: "a", Action: "block", Upstream: "u", UpstreamMS: 120, OverheadMS: 0.3, PromptTokens: 7, CompletionTokens: 3,
		Findings: []audit.Finding{{Type: "pii.email", Direction: "input", Action: "redact"}}})
	m.Record(&audit.Event{Action: audit.ActionRejected, Model: "must-not-be-a-label"})
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	body := w.Body.String()
	for _, want := range []string{
		`llmseal_requests_total{action="block",tenant="a"} 1`, `llmseal_requests_total{action="rejected",tenant="unknown"} 1`,
		`llmseal_findings_total{action="redact",direction="input",type="pii.email"} 1`, `llmseal_tokens_total{kind="prompt",tenant="a"} 7`,
		`llmseal_tokens_total{kind="completion",tenant="a"} 3`, `llmseal_upstream_latency_seconds_count{upstream="u"} 1`, "llmseal_gateway_overhead_seconds_count 1",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(body, "must-not-be-a-label") {
		t.Error("request data became a label")
	}
}
