package policy

import (
	"testing"
	"time"

	"github.com/naveenchand06/llmseal/internal/finding"
	"github.com/naveenchand06/llmseal/internal/scan"
)

func build(t *testing.T, mode Mode) *Policy {
	t.Helper()
	p, err := New(mode, []Rule{
		{"secret", Block, Redact},
		{"secret.jwt", Log, Log},
		{"pii", Redact, Allow},
	}, Rule{Input: Log, Output: Log})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func f(typ string, sev finding.Severity, start, end int) finding.Finding {
	return finding.Finding{Type: typ, Severity: sev, Start: start, End: end}
}

func TestPrecedence(t *testing.T) {
	p := build(t, Enforce)
	for _, c := range []struct {
		dir  scan.Direction
		typ  string
		want Action
		rule string
	}{
		{scan.Input, "secret.aws_access_key", Block, "secret"},
		{scan.Output, "secret.aws_access_key", Redact, "secret"},
		{scan.Input, "secret.jwt", Log, "secret.jwt"},
		{scan.Input, "injection.prompt", Log, "default"},
		{scan.Output, "pii.email", Allow, "pii"},
	} {
		if a, rule := p.ActionFor(c.dir, c.typ); a != c.want || rule != c.rule {
			t.Errorf("%v %s: got %v by %s", c.dir, c.typ, a, rule)
		}
	}
}

func TestEvaluateModes(t *testing.T) {
	fs := []finding.Finding{f("pii.email", finding.Medium, 0, 5), f("secret.aws_access_key", finding.Critical, 10, 30)}
	d := build(t, Enforce).Evaluate(scan.Input, fs)
	if d.Action != Block || d.Would != Block || len(d.Findings) != 2 {
		t.Errorf("enforce: %+v", d)
	}
	if s, ok := d.Strictest(); !ok || s.Type != "secret.aws_access_key" {
		t.Errorf("strictest: %+v", s)
	}
	d = build(t, Monitor).Evaluate(scan.Input, fs)
	if d.Action != Log || d.Would != Block {
		t.Errorf("monitor: %+v", d)
	}
	d = build(t, Enforce).Evaluate(scan.Output, fs[:1])
	if d.Action != Allow || len(d.Findings) != 0 {
		t.Errorf("allowed findings must be dropped: %+v", d)
	}
	if _, ok := d.Strictest(); ok {
		t.Error("strictest of nothing")
	}
}

func TestContainedFindingsNeverWeakenTheDecision(t *testing.T) {
	inner, outer := f("pii.email", finding.Medium, 5, 10), f("secret.aws_access_key", finding.Critical, 0, 20)
	if d := build(t, Enforce).Evaluate(scan.Input, []finding.Finding{outer, inner}); len(d.Findings) != 1 {
		t.Errorf("contained finding kept: %+v", d.Findings)
	}
	outer.Type = "secret.jwt" // only logged, so the redaction of the email must survive
	if d := build(t, Enforce).Evaluate(scan.Input, []finding.Finding{outer, inner}); d.Action != Redact || len(d.Findings) != 2 {
		t.Errorf("stricter contained finding lost: %+v", d)
	}
	inner.Segment = 1
	outer.Type = "secret.x"
	if d := build(t, Enforce).Evaluate(scan.Input, []finding.Finding{outer, inner}); len(d.Findings) != 2 {
		t.Error("findings of different segments compared")
	}
}

func TestRedactText(t *testing.T) {
	ap := func(fd finding.Finding, a Action) Applied { return Applied{Finding: fd, Action: a} }
	text := "0123456789"
	for _, c := range []struct {
		name string
		fs   []Applied
		want string
	}{
		{"none", nil, text},
		{"log only", []Applied{ap(f("pii.email", 1, 0, 3), Log)}, text},
		{"two, unordered", []Applied{ap(f("pii.phone", 1, 8, 10), Redact), ap(f("pii.email", 1, 0, 3), Redact)}, "[REDACTED:EMAIL]34567[REDACTED:PHONE]"},
		{"overlap keeps the most severe label", []Applied{ap(f("pii.email", finding.Medium, 1, 5), Redact), ap(f("secret.jwt", finding.High, 3, 8), Redact)}, "0[REDACTED:JWT]89"},
		{"adjacent", []Applied{ap(f("a.x", 1, 0, 5), Redact), ap(f("a.y-z", 1, 5, 10), Block)}, "[REDACTED:X][REDACTED:Y_Z]"},
		{"out of range ignored", []Applied{ap(f("a.x", 1, 5, 50), Redact)}, text},
	} {
		if got := RedactText(text, c.fs); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestInvalid(t *testing.T) {
	if _, err := New("off", nil, Rule{}); err == nil {
		t.Error("bad mode accepted")
	}
	if _, err := New(Enforce, []Rule{{Match: "a"}, {Match: "a"}}, Rule{}); err == nil {
		t.Error("duplicate accepted")
	}
	if _, err := ParseAction("x"); err == nil {
		t.Error("bad action accepted")
	}
}

func TestManyFindingsStayFast(t *testing.T) {
	fs := make([]finding.Finding, 200_000)
	for i := range fs {
		fs[i] = f("pii.email", finding.Medium, i*10, i*10+5)
	}
	start := time.Now()
	if d := build(t, Enforce).Evaluate(scan.Input, fs); len(d.Findings) != len(fs) {
		t.Errorf("%d findings left", len(d.Findings))
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
}
