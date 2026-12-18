package limit

import (
	"sync"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newClock() *clock { return &clock{time.Date(2026, 1, 2, 23, 0, 0, 0, time.UTC)} }

func TestRateLimit(t *testing.T) {
	c := newClock()
	l := New(map[string]Config{"a": {RequestsPerMinute: 60, Burst: 2}, "free": {}, "noburst": {RequestsPerMinute: 3}}, c.now)
	for i := range 2 {
		if ok, _ := l.AllowRequest("a"); !ok {
			t.Fatalf("request %d rejected", i)
		}
	}
	ok, wait := l.AllowRequest("a")
	if ok || wait != time.Second {
		t.Fatalf("got %v, %v; want rejection with 1s", ok, wait)
	}
	c.advance(time.Second)
	if ok, _ := l.AllowRequest("a"); !ok {
		t.Error("bucket did not refill")
	}
	c.advance(time.Hour) // never more than the burst
	n := 0
	for ok, _ := l.AllowRequest("a"); ok; ok, _ = l.AllowRequest("a") {
		n++
	}
	if n != 2 {
		t.Errorf("burst after idle = %d, want 2", n)
	}
	for range 100 {
		if ok, _ := l.AllowRequest("free"); !ok {
			t.Fatal("unlimited tenant rejected")
		}
	}
	for range 3 {
		if ok, _ := l.AllowRequest("noburst"); !ok {
			t.Fatal("default burst must equal the per-minute rate")
		}
	}
	if ok, _ := l.AllowRequest("unknown"); ok {
		t.Error("unknown tenant allowed")
	}
}

func TestBudget(t *testing.T) {
	c := newClock()
	l := New(map[string]Config{"a": {DailyTokens: 100}, "free": {}}, c.now)
	r1, ok := l.Reserve("a", 60)
	if !ok {
		t.Fatal("first reservation rejected")
	}
	if _, ok := l.Reserve("a", 50); ok {
		t.Fatal("concurrent reservation ignored the first one")
	}
	r1.Settle(30)
	r1.Settle(30) // no double counting
	if used, budget := l.Usage("a"); used != 30 || budget != 100 {
		t.Fatalf("used %d of %d", used, budget)
	}
	r2, ok := l.Reserve("a", 70)
	if !ok {
		t.Fatal("reservation within budget rejected")
	}
	r2.Settle(90) // output can overshoot; the next request is refused
	if _, ok := l.Reserve("a", 0); ok {
		t.Error("exhausted budget still accepts requests")
	}
	if d := l.UntilReset(); d != time.Hour {
		t.Errorf("reset in %v, want 1h", d)
	}
	c.advance(2 * time.Hour)
	r3, ok := l.Reserve("a", 100)
	if !ok {
		t.Fatal("budget did not reset at midnight")
	}
	c.advance(24 * time.Hour) // settled on the next day
	r3.Settle(40)
	if used, _ := l.Usage("a"); used != 40 {
		t.Errorf("used %d, want 40", used)
	}
	if _, ok := l.Reserve("a", 60); !ok {
		t.Error("stale reservation leaked into the new day")
	}
	if _, ok := l.Reserve("unknown", 1); ok {
		t.Error("unknown tenant has a budget")
	}
	if u, b := l.Usage("unknown"); u != 0 || b != 0 {
		t.Error("usage of unknown tenant")
	}
	(*Reservation)(nil).Settle(1)
	if r, ok := l.Reserve("free", 1<<40); !ok {
		t.Error("unlimited tenant rejected")
	} else {
		r.Settle(1)
	}
}

func TestConcurrentUse(t *testing.T) {
	l := New(map[string]Config{"a": {RequestsPerMinute: 1000, DailyTokens: 1000}}, nil)
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			l.AllowRequest("a")
			if r, ok := l.Reserve("a", 10); ok {
				r.Settle(10)
			}
		})
	}
	wg.Wait()
	if used, _ := l.Usage("a"); used != 500 {
		t.Errorf("used %d, want 500", used)
	}
}
