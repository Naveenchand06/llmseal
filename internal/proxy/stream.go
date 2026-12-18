package proxy

import (
	"slices"
	"strconv"
	"unicode/utf8"

	"github.com/naveenchand06/llmseal/internal/jsontree"
	"github.com/naveenchand06/llmseal/internal/policy"
	"github.com/naveenchand06/llmseal/internal/scan"
	"github.com/naveenchand06/llmseal/internal/textview"
)

const (
	// maxHeld is the most text a channel may hold back, window included. An
	// RSA-8192 private key in PEM form is about 6.5 KB.
	maxHeld = 16 << 10
	// contextLen is how much already emitted text is kept in front of the
	// buffer, so that "api_key=" still counts as context for the next token.
	contextLen = 64
	// maxChannels bounds memory per stream (choices x fields x tool calls).
	maxChannels = 64
)

// streamedFields are the delta fields that arrive in small pieces. Each gets
// its own sliding window. All other strings in a chunk are scanned as they are.
var streamedFields = []string{"content", "reasoning_content", "reasoning", "refusal"}

// channel is one logical text that is streamed in pieces.
type channel struct {
	choice   int
	field    string // "" for tool call arguments
	tool     int
	location string
	ctx      string // tail of the text already released
	buf      string // text held back
	// scanAt is the buffer length from which the next scan is worthwhile. While
	// a long finding is held back, rescanning for every few characters would
	// cost quadratic time.
	scanAt int
}

// guard scans a stream. Text only leaves it once enough following text has been
// seen to be sure that no sensitive value starts before the release point.
type guard struct {
	engine   *scan.Engine
	policy   *policy.Policy
	window   int
	channels []*channel
	template *jsontree.Node    // last chunk, for id/model/created of synthetic chunks
	seen     map[string]string // last scanned value of each non-streamed string

	findings []policy.Applied
	action   policy.Action // strictest action applied so far
	would    policy.Action
	textLen  int
	usage    usage
}

func newGuard(e *scan.Engine, p *policy.Policy, window int) *guard {
	return &guard{engine: e, policy: p, window: window, seen: map[string]string{}}
}

func (g *guard) enforcing() bool { return g.policy.Mode() == policy.Enforce }

func (g *guard) note(d policy.Decision) {
	g.findings = append(g.findings, d.Findings...)
	if n := len(g.findings); n > 1000 { // the audit event is capped anyway
		g.findings = g.findings[:1000]
	}
	g.action, g.would = max(g.action, d.Action), max(g.would, d.Would)
}

// chunk processes one upstream chunk and returns the chunks to send.
func (g *guard) chunk(root *jsontree.Node) ([]*jsontree.Node, *apiError) {
	if u := usageOf(root); u.known {
		g.usage = u
	}
	if root.Get("choices") != nil {
		g.template = root
	}
	type piece struct {
		ch   *channel
		node *jsontree.Node
	}
	var pieces []piece
	var finished []int
	for i, choice := range root.Get("choices").Elements() {
		idx, ok := choice.Get("index").Int()
		if !ok {
			idx = i
		}
		delta := choice.Get("delta")
		for _, f := range streamedFields {
			if n := delta.Get(f); n != nil && n.Kind == jsontree.String {
				ch, err := g.channel(idx, f, 0)
				if err != nil {
					return nil, err
				}
				pieces = append(pieces, piece{ch, n})
			}
		}
		for j, tc := range delta.Get("tool_calls").Elements() {
			tool, ok := tc.Get("index").Int()
			if !ok {
				tool = j
			}
			if n := tc.Get("function").Get("arguments"); n != nil && n.Kind == jsontree.String {
				ch, err := g.channel(idx, "", tool)
				if err != nil {
					return nil, err
				}
				pieces = append(pieces, piece{ch, n})
			}
		}
		if !choice.Get("finish_reason").IsNull() {
			finished = append(finished, idx)
		}
	}

	// Take the streamed text out before looking at the rest of the chunk.
	texts := make([]string, len(pieces))
	for i, p := range pieces {
		texts[i], p.node.Str = p.node.Str, ""
		g.textLen += len(texts[i])
	}
	if err := g.scanRest(root); err != nil {
		return nil, err
	}

	for i, p := range pieces {
		out, err := g.advance(p.ch, texts[i], false)
		if err != nil {
			return nil, err
		}
		if g.enforcing() {
			p.node.Str = out
		} else {
			p.node.Str = texts[i] // shadow mode never delays or changes anything
		}
	}
	if g.enforcing() {
		dropLogprobs(root)
	}

	// Release held text before the chunk that carries finish_reason.
	var out []*jsontree.Node
	for _, ch := range g.channels {
		if !slices.Contains(finished, ch.choice) {
			continue
		}
		flushed, err := g.flushChannel(ch)
		if err != nil {
			return nil, err
		}
		// Keep the order: what this chunk already releases comes first.
		for _, p := range pieces {
			if p.ch == ch && g.enforcing() && p.node.Str+flushed != "" {
				flushed, p.node.Str = p.node.Str+flushed, ""
			}
		}
		if flushed != "" && g.enforcing() {
			out = append(out, g.synthetic(ch, flushed))
		}
	}
	return append(out, root), nil
}

// finish releases everything that is still held at the end of the stream.
func (g *guard) finish() ([]*jsontree.Node, *apiError) {
	var out []*jsontree.Node
	for _, ch := range g.channels {
		text, err := g.flushChannel(ch)
		if err != nil {
			return out, err
		}
		if text != "" && g.enforcing() {
			out = append(out, g.synthetic(ch, text))
		}
	}
	return out, nil
}

func (g *guard) flushChannel(ch *channel) (string, *apiError) { return g.advance(ch, "", true) }

// scanRest scans all strings of the chunk that are not streamed text.
func (g *guard) scanRest(root *jsontree.Node) *apiError {
	all := collect(root)
	c := &content{}
	for i, s := range all.segs {
		// Chunks repeat id, model and so on; scan each value once.
		if s.Text == "" || g.seen[s.Location] == s.Text {
			continue
		}
		if len(g.seen) < 256 {
			g.seen[s.Location] = s.Text
		}
		c.segs = append(c.segs, s)
		c.targets = append(c.targets, all.targets[i])
	}
	if len(c.segs) == 0 {
		return nil
	}
	fs, err := g.engine.Scan(scan.Output, c.segs)
	if err != nil {
		return errScanFailed
	}
	d := g.policy.Evaluate(scan.Output, fs)
	g.note(d)
	switch d.Action {
	case policy.Block:
		return blocked(scan.Output, d)
	case policy.Redact:
		for _, f := range d.Findings {
			delete(g.seen, c.segs[f.Segment].Location) // redact the next copy too
		}
		c.redact(d)
	}
	return nil
}

func (g *guard) channel(choice int, field string, tool int) (*channel, *apiError) {
	for _, c := range g.channels {
		if c.choice == choice && c.field == field && c.tool == tool {
			return c, nil
		}
	}
	if len(g.channels) >= maxChannels {
		return nil, upstreamError("invalid_upstream_stream", "The upstream stream has too many parallel parts")
	}
	loc := "choices[" + strconv.Itoa(choice) + "].delta."
	if field == "" {
		loc += "tool_calls[" + strconv.Itoa(tool) + "].function.arguments"
	} else {
		loc += field
	}
	c := &channel{choice: choice, field: field, tool: tool, location: loc}
	g.channels = append(g.channels, c)
	return c, nil
}

// advance appends text to the channel and returns the part that is safe to
// release, redacted. With final set everything is released.
func (g *guard) advance(ch *channel, text string, final bool) (string, *apiError) {
	ch.buf += text
	cut := len(ch.buf)
	if !final {
		if len(ch.buf) < ch.scanAt {
			return "", nil
		}
		cut = safeCut(ch.buf, g.window)
		if cut == 0 && len(ch.buf) > maxHeld {
			// One unbroken run of more than 16 KB is a file, not a key. Release
			// it except for the window.
			cut = runeStart(ch.buf, len(ch.buf)-g.window)
		}
	}
	if cut == 0 {
		return "", nil
	}

	base := len(ch.ctx)
	fs, err := g.engine.Scan(scan.Output, []scan.Segment{{Location: ch.location, Text: ch.ctx + ch.buf}})
	if err != nil {
		return "", errScanFailed
	}
	d := g.policy.Evaluate(scan.Output, fs)
	for i := range d.Findings {
		d.Findings[i].Start = max(0, d.Findings[i].Start-base)
		d.Findings[i].End -= base
	}
	// A finding that crosses the release point may still be growing. Move the
	// release point in front of it and decide when it is complete.
	if !final {
		early, strict := cut, policy.Allow
		for moved := true; moved; {
			moved = false
			for _, f := range d.Findings {
				if f.End > cut && f.Start < cut {
					cut, moved, strict = f.Start, true, max(strict, f.Action)
				}
			}
		}
		if len(ch.buf)-cut > maxHeld {
			// A single finding is larger than llmseal is willing to hold.
			if g.enforcing() && strict >= policy.Redact {
				g.note(d)
				return "", blocked(scan.Output, d)
			}
			cut = early // only logged: stop waiting
		}
	}

	// Keep the findings that are released now. Those entirely inside ctx were
	// handled earlier, those after the cut come later.
	out := policy.Decision{}
	for _, f := range d.Findings {
		if f.End > 0 && f.Start < cut {
			out.Findings = append(out.Findings, f)
			out.Would = max(out.Would, f.Action)
		}
	}
	out.Action = out.Would
	if !g.enforcing() {
		out.Action = min(out.Action, policy.Log)
	}
	g.note(out)
	if out.Action == policy.Block {
		return "", blocked(scan.Output, out)
	}

	ch.scanAt = 0
	if cut == 0 {
		ch.scanAt = len(ch.buf) + g.window/4
	}
	released := ch.buf[:cut]
	ctx := ch.ctx + released
	ch.ctx = ctx[runeStart(ctx, len(ctx)-contextLen):]
	ch.buf = ch.buf[cut:]
	if out.Action == policy.Redact {
		released = policy.RedactText(released, out.Findings)
	}
	return released, nil
}

// synthetic builds a chunk that carries held-back text.
func (g *guard) synthetic(ch *channel, text string) *jsontree.Node {
	var delta *jsontree.Node
	if ch.field == "" {
		delta = jsontree.NewObject("tool_calls", jsontree.NewArray(jsontree.NewObject(
			"index", jsontree.NewNumber(ch.tool),
			"function", jsontree.NewObject("arguments", jsontree.NewString(text)),
		)))
	} else {
		delta = jsontree.NewObject(ch.field, jsontree.NewString(text))
	}
	n := jsontree.NewObject()
	for _, k := range []string{"id", "object", "created", "model", "system_fingerprint"} {
		if v := g.template.Get(k); v != nil {
			n.Set(k, v)
		}
	}
	n.Set("choices", jsontree.NewArray(jsontree.NewObject(
		"index", jsontree.NewNumber(ch.choice),
		"delta", delta,
		"finish_reason", &jsontree.Node{},
	)))
	return n
}

// safeCut returns how many bytes of s can be released: all but the last window
// bytes, moved back so that no token is split. Every key, JWT and connection
// string is a single token, whatever its length.
func safeCut(s string, window int) int {
	i := runeStart(s, len(s)-window)
	for i > 0 {
		prev, size := utf8.DecodeLastRuneInString(s[:i])
		next, _ := utf8.DecodeRuneInString(s[i:])
		if !tokenRune(prev) || !tokenRune(next) {
			break
		}
		i -= size
	}
	return i
}

func tokenRune(r rune) bool {
	if r >= 0x80 {
		return textview.IsInvisible(r)
	}
	switch r {
	case ' ', '\t', '\n', '\r', '"', '\'', '`', '<', '>', '(', ')', '[', ']', '{', '}', ',', ';':
		return false
	}
	return true
}

// runeStart clamps i to [0,len(s)] and moves it back to a rune boundary.
func runeStart(s string, i int) int {
	i = min(i, len(s))
	for i > 0 && i < len(s) && !utf8.RuneStart(s[i]) {
		i--
	}
	return max(i, 0)
}
