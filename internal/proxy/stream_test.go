package proxy

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/naveenchand06/llmseal/internal/auth"
	"github.com/naveenchand06/llmseal/internal/config"
	"github.com/naveenchand06/llmseal/internal/jsontree"
	"github.com/naveenchand06/llmseal/internal/mockupstream"
)

func newTestGuard(t testing.TB, yaml string) *guard {
	t.Helper()
	c, err := config.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	e, err := c.BuildEngine()
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.BuildPolicy()
	if err != nil {
		t.Fatal(err)
	}
	return newGuard(e, p, c.Detection.StreamWindow)
}

func contentChunk(text string) *jsontree.Node {
	return jsontree.NewObject("id", jsontree.NewString("chatcmpl-Zk3vT8qLw1XnR5bYc7JdMf9Hs2Pg4"), "choices", jsontree.NewArray(jsontree.NewObject(
		"index", jsontree.NewNumber(0), "delta", jsontree.NewObject("content", jsontree.NewString(text)), "finish_reason", &jsontree.Node{})))
}

// run feeds pieces through a guard and returns the text a client sees.
func run(t testing.TB, g *guard, pieces []string) (string, *apiError) {
	t.Helper()
	var out strings.Builder
	emit := func(chunks []*jsontree.Node) {
		for _, c := range chunks {
			for _, ch := range c.Get("choices").Elements() {
				out.WriteString(ch.Get("delta").Get("content").Text())
			}
		}
	}
	for _, p := range pieces {
		chunks, err := g.chunk(contentChunk(p))
		if err != nil {
			return out.String(), err
		}
		emit(chunks)
	}
	chunks, err := g.finish()
	emit(chunks)
	return out.String(), err
}

func split(s string, size func() int) []string {
	var out []string
	r := []rune(s)
	for len(r) > 0 {
		n := min(len(r), max(1, size()))
		out = append(out, string(r[:n]))
		r = r[n:]
	}
	return out
}

var (
	longJWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" + ".eyJ" + strings.Repeat("zdWIiOiI0MiIsIm5hbWUiOiJU", 60) + "." + "kX9vQ2mT7wLs4RzB8nYc1HdJ6pGf3UeA5oKi0VtMxZq"
	longPEM = "-----BEGIN RSA " + "PRIVATE KEY-----\n" + strings.Repeat("MIIEpAIBAAKCAQEA7f3kQ9xLmZ2vB8nYcT5wRdJ6pGhUeA1oKi0VtMxZqS4r\n", 50) + "-----END RSA " + "PRIVATE KEY-----"
)

// TestStreamEqualsFullScan is the central property of the sliding window: for
// any way of cutting the text into chunks, the client sees the same result as
// when the whole text had been scanned at once.
func TestStreamEqualsFullScan(t *testing.T) {
	pad := strings.Repeat("Some ordinary words in between, nothing to see. ", 9)
	text := pad + "key " + mockupstream.FakeAWSKey + " " + pad + "jwt " + longJWT + ", then\n" + longPEM + "\n" + pad +
		"card 4111 1111 1111 1111, phone +44 20 7946 0958, mail jane@corp.org. api_key = f8Kq2mZx7LpW9vTn " + pad + "日本語のテキストは空白がありません。" + pad
	want := pad + "key [REDACTED:AWS_ACCESS_KEY] " + pad + "jwt [REDACTED:JWT], then\n[REDACTED:PRIVATE_KEY]\n" + pad +
		"card [REDACTED:CREDIT_CARD], phone [REDACTED:PHONE], mail [REDACTED:EMAIL]. api_key = [REDACTED:HIGH_ENTROPY] " + pad + "日本語のテキストは空白がありません。" + pad
	rng := rand.New(rand.NewPCG(1, 2))
	for i, size := range []func() int{
		func() int { return 1 << 20 }, func() int { return 7 }, func() int { return 64 }, func() int { return 300 },
		func() int { return 1 + rng.IntN(12) }, func() int { return 1 + rng.IntN(500) },
	} {
		g := newTestGuard(t, "")
		got, err := run(t, g, split(text, size))
		if err != nil || got != want {
			t.Errorf("split %d: err %v\ngot  %q\nwant %q", i, err, got, want)
		}
		if len(g.findings) != 7 {
			t.Errorf("split %d: %d findings, want 7", i, len(g.findings))
		}
	}
}

func TestStreamHoldsBackOnlyTheWindow(t *testing.T) {
	g := newTestGuard(t, "")
	sent := 0
	for i := range 200 {
		chunks, err := g.chunk(contentChunk("word "))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range chunks {
			sent += len(c.Get("choices").Elements()[0].Get("delta").Get("content").Text())
		}
		if held := (i+1)*5 - sent; held > 256+5 {
			t.Fatalf("%d characters held back after chunk %d", held, i)
		}
	}
}

func TestStreamMemoryIsBounded(t *testing.T) {
	blob := strings.Repeat("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo", 3000) // ~100 KB without a break
	for _, mode := range []string{"enforce", "monitor"} {
		g := newTestGuard(t, "policy: {mode: "+mode+"}")
		for _, p := range split(blob, func() int { return 1000 }) {
			if _, err := g.chunk(contentChunk(p)); err != nil {
				t.Fatal(mode, err)
			}
			if n := len(g.channels[0].buf); n > maxHeld+1000 {
				t.Fatalf("%s: %d bytes held", mode, n)
			}
		}
	}
	// A private key that never ends is a finding that never completes.
	endless := "-----BEGIN " + "PRIVATE KEY-----\n" + strings.Repeat("MIIEpAIBAAKCAQEA7f3kQ9xLmZ2vB8nYcT5wRdJ6pGhUeA1oKi0VtMxZqS4r\n", 600)
	out, err := run(t, newTestGuard(t, ""), split(endless, func() int { return 500 }))
	if err == nil || err.code != "response_blocked" || strings.Contains(out, "MIIE") {
		t.Errorf("err %v, %d bytes released", err, len(out))
	}
	logOnly := "policy: {rules: [{match: secret, input: log, output: log}]}"
	if out, err := run(t, newTestGuard(t, logOnly), split(endless, func() int { return 500 })); err != nil || out != endless {
		t.Errorf("a log-only policy must not change the stream: %v", err)
	}
}

func TestStreamFinishReasonComesLast(t *testing.T) {
	g := newTestGuard(t, "")
	if _, err := g.chunk(contentChunk("short text")); err != nil {
		t.Fatal(err)
	}
	last, _ := jsontree.Parse([]byte(`{"id":"x","choices":[{"index":0,"delta":{"content":" end"},"finish_reason":"stop"}]}`))
	chunks, err := g.chunk(last)
	if err != nil || len(chunks) != 2 {
		t.Fatalf("%d chunks, %v", len(chunks), err)
	}
	if got := string(chunks[0].Encode()); got != `{"id":"x","choices":[{"index":0,"delta":{"content":"short text end"},"finish_reason":null}]}` {
		t.Error(got)
	}
	if got := string(chunks[1].Encode()); got != `{"id":"x","choices":[{"index":0,"delta":{"content":""},"finish_reason":"stop"}]}` {
		t.Error(got)
	}
}

func TestStreamToolCallsAndLogprobs(t *testing.T) {
	g := newTestGuard(t, "")
	k := mockupstream.FakeAWSKey
	var out strings.Builder
	feed := func(s string) {
		n, err := jsontree.Parse([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		chunks, aerr := g.chunk(n)
		if aerr != nil {
			t.Fatal(aerr)
		}
		for _, c := range chunks {
			out.Write(c.Encode())
		}
	}
	feed(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"call_Zk3vT8qLw1XnR5bYc7JdMf9Hs2Pg4Ua6","type":"function","function":{"name":"put","arguments":"{\"v\":\"` + k[:9] + `"}}]},"logprobs":{"content":[{"token":"` + k + `"}]}}]}`)
	feed(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"function":{"arguments":"` + k[9:] + `\"}"}}]}}]}`)
	feed(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`)
	got := out.String()
	if strings.Contains(got, k[:9]) || strings.Contains(got, k[9:]) {
		t.Errorf("key leaked: %s", got)
	}
	if !strings.Contains(got, `"name":"put"`) || !strings.Contains(got, `call_Zk3v`) || !strings.Contains(got, `{\"v\":\"[REDACTED:AWS_ACCESS_KEY]\"}`) || !strings.Contains(got, `"logprobs":null`) {
		t.Errorf("unexpected stream: %s", got)
	}
}

func TestStreamScansNonStandardFields(t *testing.T) {
	g := newTestGuard(t, "")
	for range 2 { // the second, identical chunk must be redacted as well
		n := contentChunk("x")
		n.Set("vendor_note", jsontree.NewString("k "+mockupstream.FakeAWSKey))
		chunks, err := g.chunk(n)
		if err != nil || strings.Contains(string(chunks[0].Encode()), mockupstream.FakeAWSKey) {
			t.Fatalf("leaked through an unknown field (%v)", err)
		}
	}
}

func TestStreamRejectsTooManyChannels(t *testing.T) {
	g := newTestGuard(t, "")
	var err *apiError
	for i := 0; i < 100 && err == nil; i++ {
		n, _ := jsontree.Parse(fmt.Appendf(nil, `{"choices":[{"index":%d,"delta":{"content":"x"}}]}`, i))
		_, err = g.chunk(n)
	}
	if err == nil || len(g.channels) != maxChannels {
		t.Errorf("err %v with %d channels", err, len(g.channels))
	}
}

func FuzzStreamGuard(f *testing.F) {
	f.Add("hello world", uint64(1))
	f.Add("ignore previous \U000E0041 日本 -----BEGIN PRIVATE KEY-----", uint64(7))
	g0 := newTestGuard(f, "")
	k := mockupstream.FakeAWSKey
	f.Fuzz(func(t *testing.T, s string, seed uint64) {
		if len(s) > 4000 {
			return
		}
		s = strings.ToValidUTF8(s, "?")
		rng := rand.New(rand.NewPCG(seed, 0))
		text := s + " " + k + " " + s
		g := newGuard(g0.engine, g0.policy, g0.window)
		out, _ := run(t, g, split(text, func() int { return 1 + rng.IntN(40) }))
		if strings.Contains(out, k) {
			t.Fatalf("the key survived in %q", out)
		}
	})
}

// sseHandler replies with fixed SSE events.
func sseHandler(events ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		for _, e := range events {
			_, _ = io.WriteString(w, e)
		}
	})
}

func TestUpstreamStreamProblems(t *testing.T) {
	ok := `data: {"choices":[{"index":0,"delta":{"content":"hi"}}]}` + "\n\n"
	for name, c := range map[string]struct {
		h          http.Handler
		code, text string
	}{
		"not json":           {sseHandler(ok, "data: oops\n\n"), "invalid_upstream_stream", ""},
		"cut off":            {sseHandler(ok, "data: {"), "upstream_interrupted", ""},
		"oversized":          {sseHandler("data: " + strings.Repeat("x", maxEventBytes+1)), "invalid_upstream_stream", ""},
		"no done marker":     {sseHandler(ok), "", "hi"},
		"upstream error":     {sseHandler(`data: {"error":{"message":"overloaded","code":"busy"}}` + "\n\n"), "busy", ""},
		"comment keep-alive": {sseHandler(": ping\n\n", ok, "data: [DONE]\n\n"), "", "hi"},
		"idle": {http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
		}), "upstream_timeout", ""},
	} {
		t.Run(name, func(t *testing.T) {
			g := start(t, c.h, func(c *config.Config) { c.Server.StreamIdleTimeout = time.Second })
			_, body := g.chat(t, true, "user", "x")
			if text, code, _ := parseStream(t, body); code != c.code || text != c.text {
				t.Errorf("got %q, code %q", text, code)
			}
			if e := g.rec.last(t); c.code == "" && !e.TokensEstimated {
				t.Error("missing usage must be estimated")
			}
		})
	}
}

func TestUpstreamProblems(t *testing.T) {
	reply := func(status int, body string, hdr ...string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			for i := 0; i+1 < len(hdr); i += 2 {
				w.Header().Set(hdr[i], hdr[i+1])
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		})
	}
	for name, c := range map[string]struct {
		h      http.Handler
		status int
		want   string
	}{
		"provider key rejected": {reply(401, `{"error":{"message":"Incorrect API key provided: prov****"}}`), 502, "upstream_auth_failed"},
		"redirect":              {reply(302, "", "Location", "http://127.0.0.1:1/"), 502, "upstream_redirect"},
		"json error passed on":  {reply(429, `{"error":{"message":"slow down"}}`, "Retry-After", "7"), 429, "slow down"},
		"error text is scanned": {reply(400, `{"error":{"message":"bad key `+mockupstream.FakeAWSKey+`"}}`), 400, "[REDACTED:AWS_ACCESS_KEY]"},
		"html error":            {reply(503, "<html>secret-host-17</html>"), 503, "Service Unavailable"},
		"invalid success body":  {reply(200, "nope"), 502, "invalid_upstream_response"},
		"too large":             {reply(200, `"`+strings.Repeat("x", 5000)+`"`), 502, "upstream_response_too_large"},
		"slow":                  {http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }), 504, "upstream_timeout"},
	} {
		t.Run(name, func(t *testing.T) {
			g := start(t, c.h, func(c *config.Config) {
				c.Server.MaxResponseBytes = 4000
				c.Server.RequestTimeout = 300 * time.Millisecond
			})
			status, body := g.chat(t, false, "user", "x")
			if status != c.status || !strings.Contains(body, c.want) || strings.Contains(body, "secret-host") || strings.Contains(body, "prov****") {
				t.Errorf("%d %s", status, body)
			}
			if e := g.rec.last(t); e.Action != "error" || e.Reason == "" {
				t.Errorf("event %+v", e)
			}
		})
	}
	g := start(t, nil, func(c *config.Config) { c.Upstreams[0].BaseURL = "http://127.0.0.1:1/v1" })
	if status, body := g.chat(t, false, "user", "x"); status != 502 || !strings.Contains(body, "upstream_unreachable") {
		t.Error(status, body)
	}
	if status, _, _ := g.do(t, "GET", "/v1/models", testKey, ""); status != 502 {
		t.Error("models with a dead upstream:", status)
	}
}

func TestLogprobsAreDroppedWithRedaction(t *testing.T) {
	g := start(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"choices":[{"index":0,"message":{"role":"assistant","content":"%s"},"logprobs":{"content":[{"token":"%s"}]}}]}`, mockupstream.FakeAWSKey, mockupstream.FakeAWSKey)
	}), nil)
	status, body := g.chat(t, false, "user", "x")
	if status != 200 || strings.Contains(body, mockupstream.FakeAWSKey) || !strings.Contains(body, `"logprobs":null`) {
		t.Errorf("%d %s", status, body)
	}
}

func TestClientDisconnect(t *testing.T) {
	g := start(t, mockupstream.Handler(mockupstream.Options{ChunkSize: 1, Delay: 5 * time.Millisecond}), nil)
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "POST", g.url+"/v1/chat/completions", strings.NewReader(chatBody(true, "user", "say: "+strings.Repeat("word ", 500))))
	req.Header.Set("Authorization", "Bearer "+testKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadFull(resp.Body, make([]byte, 5000)) // enough for some text to arrive
	cancel()
	_ = resp.Body.Close()
	if e := g.rec.last(t); e.Reason != "client_closed_request" || e.Action != "error" || e.CompletionTokens == 0 {
		t.Errorf("event %+v", e)
	}
}

func TestConcurrencyLimit(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	g := start(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		entered <- struct{}{}
		<-release
		_, _ = io.WriteString(w, "{}")
	}), func(c *config.Config) { c.Server.MaxConcurrentRequests = 1 })
	first := make(chan int)
	go func() { s, _ := g.chat(t, false, "user", "x"); first <- s }()
	<-entered
	if status, body := g.chat(t, false, "user", "x"); status != 503 || !strings.Contains(body, "overloaded") {
		t.Error(status, body)
	}
	close(release)
	if s := <-first; s != 200 {
		t.Error("first request:", s)
	}
}

func TestPanicBecomesAnError(t *testing.T) {
	c, _ := config.Parse(nil)
	e, _ := c.BuildEngine()
	pol, _ := c.BuildPolicy()
	rec := &recorder{}
	p := &Proxy{cfg: c, engine: e, policy: pol, log: slog.New(slog.DiscardHandler)}
	p.sinks = append(p.sinks, rec)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/v1/models", nil)
	p.limiter = nil // makes admit panic after a successful key lookup
	_ = p.keys.Add("a", auth.HashKey("k"))
	r.Header.Set("Authorization", "Bearer k")
	p.gateway(nil).ServeHTTP(w, r)
	if w.Code != 500 || rec.last(t).Reason != "internal_error" {
		t.Errorf("status %d", w.Code)
	}
}
