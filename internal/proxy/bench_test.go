package proxy

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/naveenchand06/llmseal/internal/config"
)

var benchPrompt = strings.Repeat("Please summarise the attached meeting notes in three short bullet points. ", 14) // ~1 KB

func benchPost(b *testing.B, url, body string) {
	b.Helper()
	b.ReportAllocs()
	for b.Loop() {
		req, _ := http.NewRequest("POST", url, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+testKey)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			b.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 {
			b.Fatal(resp.StatusCode)
		}
	}
}

// BenchmarkRequest compares a 1 KB prompt sent straight to the mock upstream
// with the same prompt through the gateway. The difference is the overhead.
func BenchmarkRequest(b *testing.B) {
	var direct string
	g := start(b, nil, func(c *config.Config) { direct = c.Upstreams[0].BaseURL })
	body := chatBody(false, "user", benchPrompt)
	b.Run("direct", func(b *testing.B) { benchPost(b, direct+"/chat/completions", body) })
	b.Run("gateway", func(b *testing.B) { benchPost(b, g.url+"/v1/chat/completions", body) })
}

// BenchmarkStreamChunk measures the work per streamed chunk of 4 characters.
func BenchmarkStreamChunk(b *testing.B) {
	g := newTestGuard(b, "")
	pieces := split(benchPrompt, func() int { return 4 })
	i := 0
	b.ReportAllocs()
	for b.Loop() {
		if _, err := g.chunk(contentChunk(pieces[i%len(pieces)])); err != nil {
			b.Fatal(err)
		}
		i++
	}
}
