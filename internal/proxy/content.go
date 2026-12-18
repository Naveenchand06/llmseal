package proxy

import (
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/naveenchand06/llmseal/internal/jsontree"
	"github.com/naveenchand06/llmseal/internal/policy"
	"github.com/naveenchand06/llmseal/internal/scan"
)

// modelRe limits model names. They end up in logs and in routing decisions.
var modelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@\-]{0,127}$`)

// chatRequest is a parsed /v1/chat/completions body.
type chatRequest struct {
	root   *jsontree.Node
	model  string
	stream bool
}

func parseChatRequest(body []byte) (*chatRequest, *apiError) {
	root, err := jsontree.Parse(body)
	if err != nil {
		if errors.Is(err, jsontree.ErrDuplicate) {
			return nil, badRequest("invalid_json", "The request body has a duplicate JSON key")
		}
		return nil, badRequest("invalid_json", "The request body is not valid JSON: %v", err)
	}
	if root.Kind != jsontree.Object {
		return nil, badRequest("invalid_json", "The request body must be a JSON object")
	}
	r := &chatRequest{root: root, model: root.Get("model").Text()}
	if !modelRe.MatchString(r.model) {
		return nil, badRequest("invalid_model", "model is missing or has an invalid format")
	}
	if len(root.Get("messages").Elements()) == 0 {
		return nil, badRequest("invalid_messages", "messages must be a non-empty array")
	}
	switch s := root.Get("stream"); {
	case s.IsNull():
	case s.Kind == jsontree.Bool:
		r.stream = s.Bool
	default:
		return nil, badRequest("invalid_stream", "stream must be a boolean")
	}
	return r, nil
}

// content is the set of scannable strings of a JSON tree.
type content struct {
	segs    []scan.Segment
	targets []*string // where each segment lives, for redaction
	bytes   int       // total text size, for token estimates
}

// collect walks the whole tree. Every string is scanned, not only
// messages[].content: tool arguments, tool descriptions, metadata and fields
// llmseal has never heard of can carry data too. Exceptions are listed in
// skipString.
func collect(root *jsontree.Node) *content {
	c := &content{}
	c.walk(root, "", "", false)
	return c
}

func (c *content) add(loc string, target *string, trusted, opaque bool) {
	c.segs = append(c.segs, scan.Segment{Location: loc, Text: *target, Trusted: trusted, Opaque: opaque})
	c.targets = append(c.targets, target)
	c.bytes += len(*target)
}

func (c *content) walk(n *jsontree.Node, key, loc string, trusted bool) {
	switch n.Kind {
	case jsontree.String:
		if !skipString(loc, key, n.Str) {
			c.add(loc, &n.Str, trusted, opaqueKeys[key])
		}
	case jsontree.Array:
		for i, it := range n.Items {
			c.walk(it, key, loc+"["+strconv.Itoa(i)+"]", trusted)
		}
	case jsontree.Object:
		if r := n.Get("role").Text(); key == "messages" && (r == "system" || r == "developer") {
			trusted = true
		}
		for i, it := range n.Items {
			k := n.Keys[i]
			if k == "logprobs" && it.Kind == jsontree.Object {
				continue // repeats the content token by token; see dropLogprobs
			}
			child := k
			if !knownKeys[k] {
				// Unknown keys are caller-controlled text: scan them, and keep
				// them out of locations, which are logged.
				child = "*"
				c.add(join(loc, "(key)"), &n.Keys[i], trusted, false)
			}
			c.walk(it, k, join(loc, child), trusted)
		}
	}
}

func join(loc, key string) string {
	if loc == "" {
		return key
	}
	return loc + "." + key
}

// skipString lists the strings that are not scanned.
func skipString(loc, key, v string) bool {
	switch key {
	case "model":
		return loc == "model" // validated by modelRe
	case "role", "type", "object", "finish_reason", "tool_choice", "detail", "format", "service_tier", "reasoning_effort":
		return enumValues[v]
	case "url":
		return strings.HasSuffix(loc, ".image_url.url") && strings.HasPrefix(v, "data:image/")
	case "data":
		return strings.HasSuffix(loc, ".input_audio.data") || strings.HasSuffix(loc, ".audio.data")
	case "file_data":
		return strings.HasSuffix(loc, ".file.file_data")
	}
	return v == ""
}

func set(list string) map[string]bool {
	m := map[string]bool{}
	for _, s := range strings.Fields(list) {
		m[s] = true
	}
	return m
}

var (
	enumValues = set(`system developer user assistant tool function text image_url input_audio file json_object json_schema
		object string number integer boolean array null auto none required stop length tool_calls content_filter
		function_call low medium high minimal default flex priority wav mp3 chat.completion chat.completion.chunk
		date-time date time email uri uuid`)

	// opaqueKeys hold generated identifiers.
	opaqueKeys = set(`id tool_call_id system_fingerprint`)

	// knownKeys may appear in logged locations.
	knownKeys = set(`messages role content name type text image_url url input_audio data format file file_data file_id
		filename refusal tool_calls tool_call_id id function arguments tools description parameters properties items
		required enum strict response_format json_schema schema tool_choice functions function_call metadata user
		model stream stream_options include_usage stop n temperature top_p max_tokens max_completion_tokens
		presence_penalty frequency_penalty logit_bias logprobs top_logprobs seed store service_tier
		parallel_tool_calls prediction modalities audio voice reasoning_effort reasoning reasoning_content
		choices index message delta finish_reason usage prompt_tokens completion_tokens total_tokens object created
		system_fingerprint error param code annotations transcript title default additionalProperties detail`)
)

// redact applies the decision to the tree.
func (c *content) redact(d policy.Decision) {
	bySegment := map[int][]policy.Applied{}
	for _, f := range d.Findings {
		if f.Action >= policy.Redact {
			bySegment[f.Segment] = append(bySegment[f.Segment], f)
		}
	}
	for i, fs := range bySegment {
		*c.targets[i] = policy.RedactText(*c.targets[i], fs)
	}
}

// dropLogprobs removes token-level data, which would reveal redacted text.
func dropLogprobs(root *jsontree.Node) {
	for _, ch := range root.Get("choices").Elements() {
		if ch.Get("logprobs") != nil {
			ch.Set("logprobs", &jsontree.Node{})
		}
	}
}

// usage holds token counts.
type usage struct {
	prompt, completion int64
	known              bool
}

func usageOf(root *jsontree.Node) usage {
	u := root.Get("usage")
	p, ok1 := u.Get("prompt_tokens").Int()
	c, ok2 := u.Get("completion_tokens").Int()
	if !ok1 && !ok2 || p < 0 || c < 0 {
		return usage{}
	}
	return usage{int64(p), int64(c), true}
}

// estimateTokens uses the common rule of thumb of four bytes per token. It is
// only used for reservations and for upstreams that do not report usage.
func estimateTokens(n int) int64 { return int64(n+3) / 4 }
