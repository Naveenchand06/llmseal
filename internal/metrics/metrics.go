// Package metrics exposes Prometheus metrics.
package metrics

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/naveenchand06/llmseal/internal/audit"
)

// Metrics records audit events as Prometheus metrics. Every label value comes
// from the config or from a fixed set, never from request data, so a caller
// cannot create unlimited time series.
type Metrics struct {
	reg      *prometheus.Registry
	requests *prometheus.CounterVec
	findings *prometheus.CounterVec
	tokens   *prometheus.CounterVec
	upstream *prometheus.HistogramVec
	overhead prometheus.Histogram
}

// New registers all metrics in a private registry.
func New() *Metrics {
	m := &Metrics{
		reg: prometheus.NewRegistry(),
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "llmseal_requests_total", Help: "Requests by tenant and outcome.",
		}, []string{"tenant", "action"}),
		findings: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "llmseal_findings_total", Help: "Findings by type, direction and policy action.",
		}, []string{"type", "direction", "action"}),
		tokens: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "llmseal_tokens_total", Help: "Tokens by tenant and kind (prompt, completion).",
		}, []string{"tenant", "kind"}),
		upstream: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "llmseal_upstream_latency_seconds", Help: "Time spent waiting for the upstream, including the body or stream.",
			Buckets: []float64{.05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60, 120},
		}, []string{"upstream"}),
		overhead: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name: "llmseal_gateway_overhead_seconds", Help: "Time added by llmseal: total minus network waits.",
			Buckets: []float64{.0001, .00025, .0005, .001, .0025, .005, .01, .025, .05, .1, .25, 1},
		}),
	}
	m.reg.MustRegister(m.requests, m.findings, m.tokens, m.upstream, m.overhead,
		collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	return m
}

// Record implements audit.Sink.
func (m *Metrics) Record(e *audit.Event) {
	tenant := e.Tenant
	if tenant == "" {
		tenant = "unknown"
	}
	m.requests.WithLabelValues(tenant, e.Action).Inc()
	for _, f := range e.Findings {
		m.findings.WithLabelValues(f.Type, f.Direction, f.Action).Inc()
	}
	if e.PromptTokens > 0 {
		m.tokens.WithLabelValues(tenant, "prompt").Add(float64(e.PromptTokens))
	}
	if e.CompletionTokens > 0 {
		m.tokens.WithLabelValues(tenant, "completion").Add(float64(e.CompletionTokens))
	}
	if e.Upstream != "" && e.UpstreamMS > 0 {
		m.upstream.WithLabelValues(e.Upstream).Observe(e.UpstreamMS / 1000)
	}
	if e.Action != audit.ActionRejected {
		m.overhead.Observe(e.OverheadMS / 1000)
	}
}

// Handler serves the metrics.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{})
}
