// Package policy turns findings into a decision: allow, log, redact or block.
package policy

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/naveenchand06/llmseal/internal/finding"
	"github.com/naveenchand06/llmseal/internal/scan"
)

// Action is what to do about a finding. Higher values are stricter.
type Action int

// Actions, weakest first.
const (
	Allow  Action = iota // ignore the finding completely
	Log                  // record it, forward the text unchanged
	Redact               // replace the match with a placeholder
	Block                // reject the request or response
)

var actionNames = [...]string{"allow", "log", "redact", "block"}

// String returns the config name of the action.
func (a Action) String() string { return actionNames[a] }

// ParseAction converts a config string.
func ParseAction(s string) (Action, error) {
	for i, n := range actionNames {
		if n == s {
			return Action(i), nil
		}
	}
	return Allow, fmt.Errorf("unknown action %q (want allow, log, redact or block)", s)
}

// Mode is the global switch between enforcing and shadowing.
type Mode string

// Modes.
const (
	Enforce Mode = "enforce"
	Monitor Mode = "monitor"
)

// Rule assigns actions to a finding type ("secret.jwt") or category ("secret").
type Rule struct {
	Match  string
	Input  Action
	Output Action
}

// Policy is immutable after New and safe for concurrent use.
type Policy struct {
	mode     Mode
	rules    map[string]Rule
	fallback Rule
}

// New builds a policy. fallback applies to findings no rule matches.
func New(mode Mode, rules []Rule, fallback Rule) (*Policy, error) {
	if mode != Enforce && mode != Monitor {
		return nil, fmt.Errorf("unknown policy mode %q (want enforce or monitor)", mode)
	}
	p := &Policy{mode: mode, rules: make(map[string]Rule, len(rules)), fallback: fallback}
	for _, r := range rules {
		if _, dup := p.rules[r.Match]; dup {
			return nil, fmt.Errorf("policy rule %q is defined twice", r.Match)
		}
		p.rules[r.Match] = r
	}
	return p, nil
}

// Mode returns the global mode.
func (p *Policy) Mode() Mode { return p.mode }

// ActionFor resolves the action for a finding type. The exact type wins over
// the category, which wins over the fallback. Order in the file is irrelevant.
func (p *Policy) ActionFor(dir scan.Direction, typ string) (Action, string) {
	category, _, _ := strings.Cut(typ, ".")
	r, name := p.fallback, "default"
	if v, ok := p.rules[typ]; ok {
		r, name = v, typ
	} else if v, ok := p.rules[category]; ok {
		r, name = v, category
	}
	if dir == scan.Output {
		return r.Output, name
	}
	return r.Input, name
}

// Applied is a finding together with the action the policy chose.
type Applied struct {
	finding.Finding
	Action Action
	Rule   string // the policy rule that decided, for error messages and audit
}

// Decision is the outcome for a set of findings.
type Decision struct {
	// Action is what really happens. In monitor mode it is never stricter
	// than Log.
	Action Action
	// Would is what enforce mode does. It equals Action in enforce mode.
	Would    Action
	Findings []Applied
}

// Evaluate applies the policy. Findings whose action is Allow are dropped.
func (p *Policy) Evaluate(dir scan.Direction, fs []finding.Finding) Decision {
	var d Decision
	for _, f := range fs {
		a, rule := p.ActionFor(dir, f.Type)
		if a == Allow {
			continue
		}
		d.Findings = append(d.Findings, Applied{Finding: f, Action: a, Rule: rule})
	}
	d.Findings = dropContained(d.Findings)
	for _, f := range d.Findings {
		d.Would = max(d.Would, f.Action)
	}
	d.Action = d.Would
	if p.mode == Monitor {
		d.Action = min(d.Action, Log)
	}
	return d
}

// dropContained removes a finding that lies fully inside a more severe one
// with an action at least as strict, for example the "email" in
// postgres://user:pw@db.corp.com. It never weakens the decision.
func dropContained(fs []Applied) []Applied {
	if len(fs) < 2 {
		return fs
	}
	// Sorted like this, a container always comes before what it contains, and
	// only the few findings that are still open have to be compared.
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		switch {
		case a.Segment != b.Segment:
			return a.Segment < b.Segment
		case a.Start != b.Start:
			return a.Start < b.Start
		case a.End != b.End:
			return a.End > b.End
		}
		return a.Severity > b.Severity
	})
	out := make([]Applied, 0, len(fs))
	var open []Applied
	for _, f := range fs {
		open = slices.DeleteFunc(open, func(g Applied) bool { return g.Segment != f.Segment || g.End <= f.Start })
		if !slices.ContainsFunc(open, func(g Applied) bool {
			return f.End <= g.End && g.Severity > f.Severity && g.Action >= f.Action
		}) {
			out = append(out, f)
		}
		open = append(open, f)
	}
	return out
}

// Strictest returns the finding that decided the action: the strictest action,
// then the highest severity.
func (d Decision) Strictest() (Applied, bool) {
	if len(d.Findings) == 0 {
		return Applied{}, false
	}
	best := d.Findings[0]
	for _, f := range d.Findings[1:] {
		if f.Action > best.Action || f.Action == best.Action && f.Severity > best.Severity {
			best = f
		}
	}
	return best, true
}

// RedactText replaces every finding with Action == Redact or stricter by its
// placeholder. Offsets must refer to text. Overlapping findings are merged and
// labelled with the most severe type.
func RedactText(text string, fs []Applied) string {
	spans := make([]Applied, 0, len(fs))
	for _, f := range fs {
		if f.Action >= Redact && f.Start < f.End && f.Start >= 0 && f.End <= len(text) {
			spans = append(spans, f)
		}
	}
	if len(spans) == 0 {
		return text
	}
	sort.SliceStable(spans, func(i, j int) bool { return spans[i].Start < spans[j].Start })
	var b strings.Builder
	pos := 0
	for i := 0; i < len(spans); {
		cur := spans[i]
		for i++; i < len(spans) && spans[i].Start < cur.End; i++ {
			if spans[i].Severity > cur.Severity {
				cur.Type, cur.Severity = spans[i].Type, spans[i].Severity
			}
			cur.End = max(cur.End, spans[i].End)
		}
		b.WriteString(text[pos:cur.Start])
		b.WriteString(cur.Placeholder())
		pos = cur.End
	}
	b.WriteString(text[pos:])
	return b.String()
}
