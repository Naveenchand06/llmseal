// Package proxy implements the OpenAI-compatible gateway: authentication,
// limits, scanning, policy enforcement and forwarding.
package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/naveenchand06/llmseal/internal/audit"
	"github.com/naveenchand06/llmseal/internal/auth"
	"github.com/naveenchand06/llmseal/internal/config"
	"github.com/naveenchand06/llmseal/internal/jsontree"
	"github.com/naveenchand06/llmseal/internal/limit"
	"github.com/naveenchand06/llmseal/internal/policy"
	"github.com/naveenchand06/llmseal/internal/scan"
	"github.com/naveenchand06/llmseal/internal/sse"
)

// writeTimeout is how long one write to a slow client may take.
const writeTimeout = 30 * time.Second

// Proxy is the gateway's HTTP handler for /v1, /healthz and /readyz.
type Proxy struct {
	cfg       *config.Config
	engine    *scan.Engine
	policy    *policy.Policy
	keys      auth.Keyring
	tenants   map[string]config.Tenant
	upstreams []upstream
	limiter   *limit.Limiter
	sinks     []audit.Sink
	client    *http.Client
	slots     chan struct{}
	draining  atomic.Bool
	log       *slog.Logger
}

type upstream struct {
	config.Upstream
	key string
}

// Options configures New.
type Options struct {
	Config *config.Config
	// Getenv resolves api_key_env.
	Getenv func(string) string
	Sinks  []audit.Sink
	Log    *slog.Logger
	Now    func() time.Time // clock for limits; nil means time.Now
}

// New builds a Proxy from a validated config.
func New(o Options) (*Proxy, error) {
	c := o.Config
	if len(c.Upstreams) == 0 || len(c.Tenants) == 0 {
		return nil, errors.New("the config needs at least one upstream and one tenant")
	}
	engine, err := c.BuildEngine()
	if err != nil {
		return nil, err
	}
	pol, err := c.BuildPolicy()
	if err != nil {
		return nil, err
	}
	p := &Proxy{
		cfg: c, engine: engine, policy: pol, sinks: o.Sinks, log: o.Log,
		tenants: map[string]config.Tenant{},
		slots:   make(chan struct{}, c.Server.MaxConcurrentRequests),
	}
	limits := map[string]limit.Config{}
	for _, t := range c.Tenants {
		p.tenants[t.Name] = t
		limits[t.Name] = limit.Config{
			RequestsPerMinute: t.RateLimit.RequestsPerMinute, Burst: t.RateLimit.Burst, DailyTokens: t.DailyTokenBudget,
		}
		for _, s := range t.KeyHashes {
			h, err := auth.ParseHash(s)
			if err != nil {
				return nil, err
			}
			if err := p.keys.Add(t.Name, h); err != nil {
				return nil, err
			}
		}
	}
	p.limiter = limit.New(limits, o.Now)
	for _, u := range c.Upstreams {
		up := upstream{Upstream: u}
		if u.APIKeyEnv != "" {
			if up.key = strings.TrimSpace(o.Getenv(u.APIKeyEnv)); up.key == "" {
				return nil, fmt.Errorf("upstream %q: environment variable %s is not set", u.Name, u.APIKeyEnv)
			}
		}
		p.upstreams = append(p.upstreams, up)
	}
	p.client = &http.Client{
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: c.Server.RequestTimeout,
			MaxIdleConnsPerHost:   c.Server.MaxConcurrentRequests,
			IdleConnTimeout:       90 * time.Second,
			ForceAttemptHTTP2:     true,
		},
		// Never follow redirects: the provider key must not travel to a host
		// that is not in the config.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return p, nil
}

// Limiter gives the UI read access to token usage.
func (p *Proxy) Limiter() *limit.Limiter { return p.limiter }

// Drain makes /readyz fail, so that load balancers stop sending traffic.
func (p *Proxy) Drain() { p.draining.Store(true) }

// Register adds the gateway routes to mux.
func (p *Proxy) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { plain(w, http.StatusOK, "ok") })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if p.draining.Load() {
			plain(w, http.StatusServiceUnavailable, "shutting down")
			return
		}
		plain(w, http.StatusOK, "ready")
	})
	mux.Handle("POST /v1/chat/completions", p.gateway(p.chat))
	mux.Handle("GET /v1/models", p.gateway(p.models))
	mux.Handle("/v1/", p.gateway(func(*exchange) *apiError {
		return &apiError{status: http.StatusNotFound, typ: "invalid_request_error", code: "unsupported_endpoint", message: "llmseal supports POST /v1/chat/completions and GET /v1/models"}
	}))
}

func plain(w http.ResponseWriter, status int, text string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, text+"\n")
}

// exchange is the state of one request.
type exchange struct {
	w      http.ResponseWriter
	r      *http.Request
	rc     *http.ResponseController
	tenant config.Tenant
	event  *audit.Event
	start  time.Time
	// Network waits, subtracted from the total to get the gateway overhead.
	clientWait, upstreamWait time.Duration
	started                  bool // response headers were sent
}

// statusClientClosed is the nginx convention for "client went away".
const statusClientClosed = 499

// gateway wraps a /v1 handler with request IDs, authentication, rate limiting,
// the concurrency limit, panic recovery and the audit event. Exactly one event
// is recorded per request, whatever happens.
func (p *Proxy) gateway(h func(*exchange) *apiError) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		x := &exchange{w: w, r: r, rc: http.NewResponseController(w), start: time.Now()}
		x.event = &audit.Event{
			Time: x.start.UTC(), Event: "request", RequestID: requestID(), Method: r.Method, Path: routeOf(r),
			Mode: string(p.policy.Mode()), Status: http.StatusOK, Action: audit.ActionAllow, Findings: []audit.Finding{},
		}
		w.Header().Set("X-Llmseal-Request-Id", x.event.RequestID)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		defer p.finish(x)
		defer func() {
			if v := recover(); v != nil {
				// Do not log the value: it could contain request data.
				p.log.Error("panic while handling a request", "request_id", x.event.RequestID)
				x.fail(errInternal)
			}
		}()
		if err := p.admit(x, h); err != nil {
			x.fail(err)
		}
	})
}

func (p *Proxy) admit(x *exchange, h func(*exchange) *apiError) *apiError {
	name, ok := p.keys.Lookup(auth.BearerToken(x.r))
	if !ok {
		return errUnauthorized
	}
	x.tenant, x.event.Tenant = p.tenants[name], name
	if ok, wait := p.limiter.AllowRequest(name); !ok {
		return &apiError{status: http.StatusTooManyRequests, typ: "rate_limit_exceeded", code: "rate_limit_exceeded", retryAfter: wait,
			message: fmt.Sprintf("Tenant %q exceeded its limit of %d requests per minute", name, x.tenant.RateLimit.RequestsPerMinute)}
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		return errOverloaded
	}
	return h(x)
}

// fail sends an error, unless the response has already started.
func (x *exchange) fail(err *apiError) {
	x.event.Status, x.event.Reason = err.status, err.code
	switch {
	case err.typ == "policy_violation":
		x.event.Action = audit.ActionBlock
	case err.status >= 500 || err.status == statusClientClosed:
		x.event.Action = audit.ActionError
	case x.event.Upstream != "": // an upstream error that was passed on
		x.event.Action = audit.ActionError
	default:
		x.event.Action = audit.ActionRejected
	}
	if !x.started {
		x.started = true
		err.write(x.w)
	}
}

func (p *Proxy) finish(x *exchange) {
	total := time.Since(x.start)
	e := x.event
	e.LatencyMS, e.UpstreamMS = ms(total), ms(x.upstreamWait)
	e.OverheadMS = ms(max(0, total-x.upstreamWait-x.clientWait))
	for _, s := range p.sinks {
		s.Record(e)
	}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func requestID() string {
	var b [12]byte
	_, _ = rand.Read(b[:]) // never fails, see crypto/rand
	return hex.EncodeToString(b[:])
}

// routeOf avoids logging arbitrary caller-controlled paths.
func routeOf(r *http.Request) string {
	switch r.URL.Path {
	case "/v1/chat/completions", "/v1/models":
		return r.URL.Path
	}
	return "/v1/*"
}

// readBody reads the request body within the configured limit.
func (p *Proxy) readBody(x *exchange) ([]byte, *apiError) {
	if enc := x.r.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
		return nil, &apiError{status: http.StatusUnsupportedMediaType, typ: "invalid_request_error", code: "unsupported_encoding", message: "Compressed request bodies are not supported"}
	}
	t := time.Now()
	body, err := io.ReadAll(http.MaxBytesReader(x.w, x.r.Body, p.cfg.Server.MaxBodyBytes))
	x.clientWait += time.Since(t)
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		return nil, errTooLarge
	case err != nil:
		return nil, badRequest("unreadable_body", "The request body could not be read")
	}
	return body, nil
}

func (p *Proxy) route(model string) *upstream {
	for i := range p.upstreams {
		if config.MatchModel(p.upstreams[i].Models, model) {
			return &p.upstreams[i]
		}
	}
	return nil
}

// chat handles POST /v1/chat/completions.
func (p *Proxy) chat(x *exchange) *apiError {
	body, aerr := p.readBody(x)
	if aerr != nil {
		return aerr
	}
	req, aerr := parseChatRequest(body)
	if aerr != nil {
		return aerr
	}
	x.event.Model, x.event.Stream = req.model, req.stream
	if !config.MatchModel(x.tenant.AllowedModels, req.model) {
		return &apiError{status: http.StatusForbidden, typ: "invalid_request_error", code: "model_not_allowed", message: fmt.Sprintf("Tenant %q may not use this model", x.tenant.Name)}
	}
	up := p.route(req.model)
	if up == nil {
		return &apiError{status: http.StatusNotFound, typ: "invalid_request_error", code: "model_not_found", message: "No upstream is configured for this model"}
	}

	c := collect(req.root)
	estimate := estimateTokens(c.bytes)
	res, ok := p.limiter.Reserve(x.tenant.Name, estimate)
	if !ok {
		return &apiError{status: http.StatusTooManyRequests, typ: "insufficient_quota", code: "token_budget_exceeded", retryAfter: p.limiter.UntilReset(), noRetry: true,
			message: fmt.Sprintf("Tenant %q has used its daily budget of %d tokens; it resets at 00:00 UTC", x.tenant.Name, x.tenant.DailyTokenBudget)}
	}
	var used usage
	defer func() {
		x.event.PromptTokens, x.event.CompletionTokens = used.prompt, used.completion
		res.Settle(used.prompt + used.completion)
	}()

	fs, err := p.engine.Scan(scan.Input, c.segs)
	if err != nil {
		return errScanFailed
	}
	d := p.policy.Evaluate(scan.Input, fs)
	x.note(scan.Input, d.Findings, d.Action, d.Would, p.policy.Mode())
	if d.Action == policy.Block {
		return blocked(scan.Input, d)
	}
	if d.Action == policy.Redact {
		c.redact(d)
	}

	x.event.Upstream = up.Name
	timeout := p.cfg.Server.RequestTimeout
	if req.stream {
		timeout = p.cfg.Server.StreamTimeout
	}
	ctx, cancel := context.WithTimeout(x.r.Context(), timeout)
	defer cancel()
	resp, aerr := p.call(ctx, x, up, http.MethodPost, "/chat/completions", req.root.Encode())
	if aerr != nil {
		return aerr
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusOK && isEventStream(resp) {
		used, aerr = p.relayStream(x, resp, cancel)
		x.event.Stream = true
	} else {
		used, aerr = p.relayJSON(x, resp)
	}
	if !used.known && resp.StatusCode == http.StatusOK {
		used.prompt, x.event.TokensEstimated = estimate, true
	}
	return aerr
}

// note records findings and raises the request outcome.
func (x *exchange) note(dir scan.Direction, fs []policy.Applied, action, would policy.Action, mode policy.Mode) {
	x.event.AddFindings(dir, fs)
	if action == policy.Redact && x.event.Action == audit.ActionAllow {
		x.event.Action = audit.ActionRedact
	}
	if mode != policy.Monitor {
		return
	}
	switch {
	case would == policy.Block:
		x.event.WouldAction = audit.ActionBlock
	case would == policy.Redact && x.event.WouldAction != audit.ActionBlock:
		x.event.WouldAction = audit.ActionRedact
	case x.event.WouldAction == "":
		x.event.WouldAction = audit.ActionAllow
	}
}

// call sends a request upstream. Only headers listed here are sent; the
// caller's Authorization header and cookies never leave llmseal.
func (p *Proxy) call(ctx context.Context, x *exchange, up *upstream, method, path string, body []byte) (*http.Response, *apiError) {
	req, err := http.NewRequestWithContext(ctx, method, up.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, errInternal
	}
	req.Header.Set("User-Agent", "llmseal")
	req.Header.Set("X-Request-Id", x.event.RequestID)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if up.key != "" {
		req.Header.Set("Authorization", "Bearer "+up.key)
	}
	t := time.Now()
	resp, err := p.client.Do(req)
	x.upstreamWait += time.Since(t)
	if err != nil {
		return nil, p.upstreamFailure(x, up, err)
	}
	switch s := resp.StatusCode; {
	case s == http.StatusUnauthorized || s == http.StatusForbidden:
		// Passing this on would make the caller think its llmseal key is wrong,
		// and provider messages can quote part of the provider key.
		_ = resp.Body.Close()
		p.log.Error("upstream rejected the provider credentials", "upstream", up.Name, "status", s)
		return nil, upstreamError("upstream_auth_failed", "The upstream rejected llmseal's credentials")
	case s >= 300 && s < 400:
		_ = resp.Body.Close()
		p.log.Error("upstream sent a redirect, which llmseal does not follow", "upstream", up.Name, "status", s)
		return nil, upstreamError("upstream_redirect", "The upstream answered with a redirect")
	}
	for _, h := range []string{"Retry-After", "Openai-Processing-Ms"} {
		if v := resp.Header.Get(h); v != "" {
			x.w.Header().Set(h, v)
		}
	}
	return resp, nil
}

func (p *Proxy) upstreamFailure(x *exchange, up *upstream, err error) *apiError {
	var netErr net.Error
	switch {
	case x.r.Context().Err() != nil:
		return &apiError{status: statusClientClosed, typ: "client_error", code: "client_closed_request", message: "The client closed the connection"}
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || errors.As(err, &netErr) && netErr.Timeout():
		return &apiError{status: http.StatusGatewayTimeout, typ: "upstream_error", code: "upstream_timeout", message: "The upstream did not answer in time"}
	}
	// The error text can contain the upstream URL but no request data.
	p.log.Error("upstream request failed", "upstream", up.Name, "error", err.Error())
	return upstreamError("upstream_unreachable", "The upstream could not be reached")
}

func isEventStream(resp *http.Response) bool {
	mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	return mt == "text/event-stream"
}

// relayJSON scans a complete response and sends it to the client.
func (p *Proxy) relayJSON(x *exchange, resp *http.Response) (usage, *apiError) {
	t := time.Now()
	body, err := io.ReadAll(io.LimitReader(resp.Body, p.cfg.Server.MaxResponseBytes+1))
	x.upstreamWait += time.Since(t)
	if err != nil {
		return usage{}, upstreamError("upstream_interrupted", "The upstream connection broke off")
	}
	if int64(len(body)) > p.cfg.Server.MaxResponseBytes {
		return usage{}, upstreamError("upstream_response_too_large", "The upstream response exceeds the configured limit")
	}
	root, err := jsontree.Parse(body)
	if err != nil {
		if resp.StatusCode >= 400 { // an HTML error page, for example
			return usage{}, &apiError{status: resp.StatusCode, typ: "upstream_error", code: "upstream_error", message: "The upstream returned an error: " + http.StatusText(resp.StatusCode)}
		}
		return usage{}, upstreamError("invalid_upstream_response", "The upstream response is not valid JSON")
	}

	used := usageOf(root)
	c := collect(root)
	if !used.known && resp.StatusCode == http.StatusOK {
		used.completion = estimateTokens(c.bytes)
	}
	fs, err := p.engine.Scan(scan.Output, c.segs)
	if err != nil {
		return used, errScanFailed
	}
	d := p.policy.Evaluate(scan.Output, fs)
	x.note(scan.Output, d.Findings, d.Action, d.Would, p.policy.Mode())
	if d.Action == policy.Block {
		return used, blocked(scan.Output, d)
	}
	if d.Action == policy.Redact {
		c.redact(d)
		dropLogprobs(root)
	}
	if resp.StatusCode >= 400 {
		x.event.Action, x.event.Reason = audit.ActionError, "upstream_error"
	}
	x.writeJSON(resp.StatusCode, root.Encode())
	return used, nil
}

func (x *exchange) writeJSON(status int, body []byte) {
	x.started = true
	x.event.Status = status
	x.w.Header().Set("Content-Type", "application/json")
	x.w.Header().Set("X-Llmseal-Action", x.event.Action)
	t := time.Now()
	_ = x.rc.SetWriteDeadline(t.Add(writeTimeout))
	x.w.WriteHeader(status)
	_, _ = x.w.Write(body)
	x.clientWait += time.Since(t)
}

// maxEventBytes limits one SSE event from the upstream.
const maxEventBytes = 1 << 20

// relayStream scans a streaming response and forwards it event by event.
func (p *Proxy) relayStream(x *exchange, resp *http.Response, cancel context.CancelFunc) (usage, *apiError) {
	h := x.w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Accel-Buffering", "no")
	x.started = true
	x.w.WriteHeader(http.StatusOK)

	g := newGuard(p.engine, p.policy, p.cfg.Detection.StreamWindow)
	aerr := p.pump(x, resp.Body, g, cancel)
	x.note(scan.Output, g.findings, g.action, g.would, p.policy.Mode())
	used := g.usage
	if !used.known {
		used.completion = estimateTokens(g.textLen)
	}
	if aerr != nil && aerr.status != statusClientClosed {
		// The status line is gone, so report the error as the last event. The
		// text that was still held back is dropped.
		_ = x.send(aerr.node().Encode())
		_ = x.send([]byte("[DONE]"))
	}
	return used, aerr
}

func (p *Proxy) pump(x *exchange, body io.Reader, g *guard, cancel context.CancelFunc) *apiError {
	idle := p.cfg.Server.StreamIdleTimeout
	timer := time.AfterFunc(idle, cancel)
	defer timer.Stop()
	events := sse.NewReader(body, maxEventBytes)
	closed := &apiError{status: statusClientClosed, typ: "client_error", code: "client_closed_request"}
	for {
		t := time.Now()
		timer.Reset(idle)
		data, err := events.Next()
		x.upstreamWait += time.Since(t)
		done := err == nil && string(data) == "[DONE]"
		if done || errors.Is(err, io.EOF) {
			chunks, aerr := g.finish()
			if werr := x.sendAll(chunks); werr != nil {
				return closed
			}
			if aerr != nil {
				return aerr
			}
			if done && x.send(data) != nil {
				return closed
			}
			return nil
		}
		if err != nil {
			switch {
			case x.r.Context().Err() != nil:
				return closed
			case errors.Is(err, sse.ErrTooLarge):
				return upstreamError("invalid_upstream_stream", "The upstream sent an oversized event")
			case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
				return &apiError{status: http.StatusGatewayTimeout, typ: "upstream_error", code: "upstream_timeout", message: "The upstream stream timed out"}
			}
			return upstreamError("upstream_interrupted", "The upstream stream broke off")
		}
		root, err := jsontree.Parse(data)
		if err != nil || root.Kind != jsontree.Object {
			return upstreamError("invalid_upstream_stream", "The upstream sent an event that is not a JSON object")
		}
		chunks, aerr := g.chunk(root)
		if aerr != nil {
			return aerr
		}
		if err := x.sendAll(chunks); err != nil {
			return closed
		}
	}
}

func (x *exchange) sendAll(chunks []*jsontree.Node) error {
	for _, c := range chunks {
		if err := x.send(c.Encode()); err != nil {
			return err
		}
	}
	return nil
}

func (x *exchange) send(data []byte) error {
	t := time.Now()
	defer func() { x.clientWait += time.Since(t) }()
	_ = x.rc.SetWriteDeadline(t.Add(writeTimeout))
	if _, err := x.w.Write(sse.Append(nil, data)); err != nil {
		return err
	}
	return x.rc.Flush()
}

// models handles GET /v1/models: the merged lists of all upstreams, reduced to
// the models this tenant may use.
func (p *Proxy) models(x *exchange) *apiError {
	ctx, cancel := context.WithTimeout(x.r.Context(), p.cfg.Server.RequestTimeout)
	defer cancel()
	list := jsontree.NewArray()
	seen := map[string]bool{}
	var firstErr *apiError
	reached := false
	for i := range p.upstreams {
		up := &p.upstreams[i]
		data, aerr := p.fetchModels(ctx, x, up)
		if aerr != nil {
			if firstErr == nil {
				firstErr = aerr
			}
			continue
		}
		reached = true
		for _, m := range data {
			id := m.Get("id").Text()
			if modelRe.MatchString(id) && !seen[id] && p.route(id) == up && config.MatchModel(x.tenant.AllowedModels, id) {
				seen[id] = true
				list.Items = append(list.Items, m)
			}
		}
	}
	if !reached {
		return firstErr
	}
	x.writeJSON(http.StatusOK, jsontree.NewObject("object", jsontree.NewString("list"), "data", list).Encode())
	return nil
}

func (p *Proxy) fetchModels(ctx context.Context, x *exchange, up *upstream) ([]*jsontree.Node, *apiError) {
	resp, aerr := p.call(ctx, x, up, http.MethodGet, "/models", nil)
	if aerr != nil {
		return nil, aerr
	}
	defer func() { _ = resp.Body.Close() }()
	t := time.Now()
	body, err := io.ReadAll(io.LimitReader(resp.Body, p.cfg.Server.MaxResponseBytes))
	x.upstreamWait += time.Since(t)
	root, perr := jsontree.Parse(body)
	if err != nil || perr != nil || resp.StatusCode != http.StatusOK {
		return nil, upstreamError("upstream_error", "An upstream did not return its model list")
	}
	return root.Get("data").Elements(), nil
}
