package audit

import (
	"sync"
	"time"
)

const hours = 24

// Store keeps the newest findings in a ring buffer and request counters in 24
// hourly buckets. Memory use is fixed at construction.
type Store struct {
	now func() time.Time
	mu  sync.Mutex

	ring  []Record
	next  int
	count int

	buckets [hours]bucket
}

// Record is one finding as shown in the UI.
type Record struct {
	Time      time.Time `json:"time"`
	RequestID string    `json:"request_id"`
	Tenant    string    `json:"tenant"`
	Model     string    `json:"model"`
	Stream    bool      `json:"stream"`
	Mode      string    `json:"mode"`
	// RequestAction is what happened to the request as a whole.
	RequestAction string `json:"request_action"`
	Finding
}

// Counts are requests by outcome.
type Counts struct {
	Allowed  int64 `json:"allowed"`
	Redacted int64 `json:"redacted"`
	Blocked  int64 `json:"blocked"`
	Rejected int64 `json:"rejected"`
	Errors   int64 `json:"errors"`
}

func (c *Counts) add(o Counts) {
	c.Allowed += o.Allowed
	c.Redacted += o.Redacted
	c.Blocked += o.Blocked
	c.Rejected += o.Rejected
	c.Errors += o.Errors
}

type bucket struct {
	hour     int64 // hours since the Unix epoch
	counts   Counts
	would    Counts // monitor mode: what enforce mode would have done
	findings map[string]int64
}

// Hour is one bar of the overview chart.
type Hour struct {
	Start time.Time `json:"start"`
	Counts
}

// Summary is the content of the overview page.
type Summary struct {
	Totals   Counts           `json:"totals"`
	Would    Counts           `json:"would"`
	Hours    []Hour           `json:"hours"` // oldest first, always 24 entries
	Findings map[string]int64 `json:"findings_by_type"`
}

// NewStore creates a Store that keeps up to size findings.
func NewStore(size int, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{now: now, ring: make([]Record, size)}
}

func epochHour(t time.Time) int64 { return t.Unix() / 3600 }

// Record adds an event.
func (s *Store) Record(e *Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := epochHour(s.now())
	b := &s.buckets[h%hours]
	if b.hour != h {
		*b = bucket{hour: h, findings: map[string]int64{}}
	}
	b.counts.add(countOf(e.Action))
	if e.WouldAction != "" {
		b.would.add(countOf(e.WouldAction))
	}
	for _, f := range e.Findings {
		b.findings[f.Type]++
		s.ring[s.next] = Record{
			Time: e.Time, RequestID: e.RequestID, Tenant: e.Tenant, Model: e.Model, Stream: e.Stream,
			Mode: e.Mode, RequestAction: e.Action, Finding: f,
		}
		s.next = (s.next + 1) % len(s.ring)
		s.count = min(s.count+1, len(s.ring))
	}
}

func countOf(action string) Counts {
	switch action {
	case ActionRedact:
		return Counts{Redacted: 1}
	case ActionBlock:
		return Counts{Blocked: 1}
	case ActionRejected:
		return Counts{Rejected: 1}
	case ActionError:
		return Counts{Errors: 1}
	default:
		return Counts{Allowed: 1}
	}
}

// Summary aggregates the last 24 hours.
func (s *Store) Summary() Summary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := Summary{Findings: map[string]int64{}}
	cur := epochHour(s.now())
	for h := cur - hours + 1; h <= cur; h++ {
		hour := Hour{Start: time.Unix(h*3600, 0).UTC()}
		if b := &s.buckets[h%hours]; b.hour == h {
			hour.Counts = b.counts
			out.Totals.add(b.counts)
			out.Would.add(b.would)
			for t, n := range b.findings {
				out.Findings[t] += n
			}
		}
		out.Hours = append(out.Hours, hour)
	}
	return out
}

// Filter selects findings. Empty fields match everything. Type also matches a
// category.
type Filter struct {
	Type, Action, Tenant string
	Limit                int
}

// Findings returns matching findings, newest first.
func (s *Store) Findings(f Filter) []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Record{}
	for i := range s.count {
		r := s.ring[(s.next-1-i+len(s.ring))%len(s.ring)]
		if f.Type != "" && r.Type != f.Type && categoryOf(r.Type) != f.Type ||
			f.Action != "" && r.Action != f.Action || f.Tenant != "" && r.Tenant != f.Tenant {
			continue
		}
		out = append(out, r)
		if f.Limit > 0 && len(out) == f.Limit {
			break
		}
	}
	return out
}

func categoryOf(typ string) string {
	for i := range len(typ) {
		if typ[i] == '.' {
			return typ[:i]
		}
	}
	return typ
}
