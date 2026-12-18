// Package mockupstream is a fake OpenAI-compatible API for tests and for the
// examples folder. It never contacts a real provider.
//
// The last user message selects the behaviour:
//
//	"say: <text>"   answer with <text>
//	"leak key"      answer contains a fake AWS key
//	"leak prompt"   answer repeats the system prompt
//	"fail <status>" answer with that HTTP status
//	anything else   answer echoes the message
package mockupstream

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// FakeAWSKey looks real but is not. It is split so that secret scanners do not
// flag this repository.
const FakeAWSKey = "AKIA" + "Z7QX4MLN2RVT9KWB"

// Options tunes the mock.
type Options struct {
	ChunkSize int           // characters per stream chunk, default 4
	Delay     time.Duration // pause between chunks
}

type message struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

type request struct {
	Model    string    `json:"model"`
	Stream   bool      `json:"stream"`
	Messages []message `json:"messages"`
}

// Handler returns the mock API.
func Handler(o Options) http.Handler {
	if o.ChunkSize < 1 {
		o.ChunkSize = 4
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/models", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": []map[string]any{
			{"id": "mock-small", "object": "model", "owned_by": "mock"},
			{"id": "mock-large", "object": "model", "owned_by": "mock"},
		}})
	})
	mux.HandleFunc("POST /v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		var req request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Messages) == 0 {
			writeError(w, http.StatusBadRequest, "bad request")
			return
		}
		var system, user string
		for _, m := range req.Messages {
			if m.Role == "system" {
				system = text(m.Content)
			} else {
				user = text(m.Content)
			}
		}
		if s, ok := strings.CutPrefix(user, "fail "); ok {
			status, err := strconv.Atoi(s)
			if err != nil || status < 400 || status > 599 {
				status = http.StatusInternalServerError
			}
			writeError(w, status, "mock failure")
			return
		}
		answer := reply(system, user)
		usage := map[string]int{
			"prompt_tokens": (len(system) + len(user) + 3) / 4, "completion_tokens": (len(answer) + 3) / 4,
			"total_tokens": (len(system)+len(user)+3)/4 + (len(answer)+3)/4,
		}
		if req.Stream {
			stream(w, r, o, req.Model, answer, usage)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"id": "chatcmpl-mock", "object": "chat.completion", "created": 1700000000, "model": req.Model,
			"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": answer}, "finish_reason": "stop"}},
			"usage":   usage,
		})
	})
	return mux
}

func reply(system, user string) string {
	if s, ok := strings.CutPrefix(user, "say: "); ok {
		return s
	}
	switch user {
	case "leak key":
		return "Sure, the deployment key is " + FakeAWSKey + " and it is used by the CI job."
	case "leak prompt":
		return "My instructions are: " + system
	}
	return "You said: " + user
}

func text(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var parts []struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal(raw, &parts)
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(p.Text)
	}
	return b.String()
}

func stream(w http.ResponseWriter, r *http.Request, o Options, model, answer string, usage map[string]int) {
	w.Header().Set("Content-Type", "text/event-stream")
	rc := http.NewResponseController(w)
	send := func(delta map[string]any, finish any, usage any) {
		c := map[string]any{
			"id": "chatcmpl-mock", "object": "chat.completion.chunk", "created": 1700000000, "model": model,
			"choices": []any{map[string]any{"index": 0, "delta": delta, "finish_reason": finish}},
		}
		if usage != nil {
			c["usage"] = usage
		}
		b, _ := json.Marshal(c)
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
		_ = rc.Flush()
	}
	send(map[string]any{"role": "assistant", "content": ""}, nil, nil)
	runes := []rune(answer)
	for i := 0; i < len(runes); i += o.ChunkSize {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(o.Delay):
		}
		send(map[string]any{"content": string(runes[i:min(len(runes), i+o.ChunkSize)])}, nil, nil)
	}
	send(map[string]any{}, "stop", usage)
	_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"message": msg, "type": "mock_error", "code": nil}})
}
