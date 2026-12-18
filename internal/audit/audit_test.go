package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/naveenchand06/llmseal/internal/finding"
	"github.com/naveenchand06/llmseal/internal/policy"
	"github.com/naveenchand06/llmseal/internal/scan"
)

func event(action string, types ...string) *Event {
	e := &Event{Event: "request", Tenant: "a", Action: action}
	for _, t := range types {
		e.AddFindings(scan.Input, []policy.Applied{{Finding: finding.Finding{Type: t, Severity: finding.High, Preview: "****"}, Action: policy.Redact, Rule: "x"}})
	}
	return e
}

func TestLoggerWritesOneLinePerEvent(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(&buf)
	l.Record(event(ActionBlock, "secret.jwt"))
	e := event(ActionAllow)
	e.Model = "evil\n{\"forged\":true}"
	l.Record(e)
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines", len(lines))
	}
	var got Event
	if err := json.Unmarshal([]byte(lines[0]), &got); err != nil || got.Findings[0].Type != "secret.jwt" || got.Findings[0].Direction != "input" {
		t.Errorf("got %+v, %v", got, err)
	}
}

func TestEventIsBounded(t *testing.T) {
	e := event(ActionAllow)
	e.AddFindings(scan.Output, make([]policy.Applied, MaxFindingsPerEvent+7))
	if len(e.Findings) != MaxFindingsPerEvent || e.FindingsDropped != 7 {
		t.Errorf("%d findings, %d dropped", len(e.Findings), e.FindingsDropped)
	}
}

func TestStore(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	s := NewStore(3, func() time.Time { return now })
	s.Record(event(ActionBlock, "secret.jwt"))
	now = now.Add(time.Hour)
	for i, a := range []string{ActionAllow, ActionRedact, ActionRejected, ActionError} {
		e := event(a, "pii.email")
		e.RequestID = fmt.Sprint(i)
		if a == ActionAllow {
			e.WouldAction, e.Tenant = ActionBlock, "b"
		}
		s.Record(e)
	}
	sum := s.Summary()
	if sum.Totals != (Counts{1, 1, 1, 1, 1}) || sum.Would.Blocked != 1 || sum.Findings["pii.email"] != 4 || len(sum.Hours) != 24 {
		t.Errorf("summary %+v", sum)
	}
	if sum.Hours[22].Blocked != 1 || sum.Hours[23].Allowed != 1 {
		t.Errorf("hours %+v", sum.Hours[22:])
	}
	// The ring holds three, newest first.
	if got := s.Findings(Filter{}); len(got) != 3 || got[0].RequestID != "3" || got[2].RequestID != "1" {
		t.Errorf("findings %+v", got)
	}
	for _, c := range []struct {
		f Filter
		n int
	}{{Filter{Type: "pii"}, 3}, {Filter{Type: "pii.email", Limit: 2}, 2}, {Filter{Type: "secret"}, 0}, {Filter{Tenant: "b"}, 0}, {Filter{Action: "redact"}, 3}, {Filter{Action: "block"}, 0}} {
		if got := s.Findings(c.f); len(got) != c.n {
			t.Errorf("%+v: got %d, want %d", c.f, len(got), c.n)
		}
	}
	now = now.Add(23 * time.Hour) // the first event is now 24 hours old
	if sum := s.Summary(); sum.Totals.Blocked != 0 || sum.Totals.Allowed != 1 {
		t.Errorf("old bucket still counted: %+v", sum.Totals)
	}
	if got := NewStore(1, nil).Findings(Filter{}); got == nil || len(got) != 0 {
		t.Error("an empty store must return an empty, non-nil slice")
	}
}
