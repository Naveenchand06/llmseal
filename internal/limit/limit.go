// Package limit implements per-tenant request rate limits and daily token
// budgets. All state is in memory and bounded by the number of tenants.
package limit

import (
	"math"
	"sync"
	"time"
)

// Config holds the limits of one tenant. Zero means unlimited.
type Config struct {
	RequestsPerMinute int
	Burst             int
	DailyTokens       int64
}

// Limiter tracks all tenants.
type Limiter struct {
	now func() time.Time
	mu  sync.Mutex
	t   map[string]*state
}

type state struct {
	cfg      Config
	tokens   float64 // rate limiter tokens
	last     time.Time
	day      string
	used     int64
	reserved int64
}

// New creates a Limiter. now is the clock; nil means time.Now.
func New(cfgs map[string]Config, now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	l := &Limiter{now: now, t: make(map[string]*state, len(cfgs))}
	for name, c := range cfgs {
		if c.Burst < 1 {
			c.Burst = max(1, c.RequestsPerMinute)
		}
		l.t[name] = &state{cfg: c, tokens: float64(c.Burst), last: now(), day: dayOf(now())}
	}
	return l
}

func dayOf(t time.Time) string { return t.UTC().Format(time.DateOnly) }

// AllowRequest takes one token from the tenant's bucket. When the bucket is
// empty it returns how long to wait for the next token.
func (l *Limiter) AllowRequest(tenant string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.t[tenant]
	if s == nil {
		return false, time.Minute
	}
	if s.cfg.RequestsPerMinute <= 0 {
		return true, 0
	}
	now := l.now()
	perSecond := float64(s.cfg.RequestsPerMinute) / 60
	if elapsed := now.Sub(s.last).Seconds(); elapsed > 0 {
		s.tokens = math.Min(float64(s.cfg.Burst), s.tokens+elapsed*perSecond)
	}
	s.last = now
	if s.tokens >= 1 {
		s.tokens--
		return true, 0
	}
	return false, time.Duration((1 - s.tokens) / perSecond * float64(time.Second))
}

// Reservation holds estimated tokens until the real usage is known.
type Reservation struct {
	l      *Limiter
	tenant string
	day    string
	amount int64
	done   bool
}

// Reserve sets aside estimated tokens. Concurrent requests see each other's
// reservations, so a burst cannot run past the budget unnoticed. ok is false
// when the budget does not cover the estimate.
func (l *Limiter) Reserve(tenant string, estimate int64) (r *Reservation, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.t[tenant]
	if s == nil {
		return nil, false
	}
	l.roll(s)
	if b := s.cfg.DailyTokens; b > 0 && s.used+s.reserved+estimate > b {
		return nil, false
	}
	s.reserved += estimate
	return &Reservation{l: l, tenant: tenant, day: s.day, amount: estimate}, true
}

// Settle replaces the reservation with the tokens really used. Calling it more
// than once has no effect, so it can be deferred as a safety net.
func (r *Reservation) Settle(used int64) {
	if r == nil {
		return
	}
	r.l.mu.Lock()
	defer r.l.mu.Unlock()
	if r.done {
		return
	}
	r.done = true
	s := r.l.t[r.tenant]
	r.l.roll(s)
	if s.day == r.day {
		s.reserved -= r.amount
	}
	s.used += max(0, used)
}

// roll starts a new budget at midnight UTC.
func (l *Limiter) roll(s *state) {
	if d := dayOf(l.now()); d != s.day {
		s.day, s.used, s.reserved = d, 0, 0
	}
}

// Usage returns today's tokens and the daily budget (0 = unlimited).
func (l *Limiter) Usage(tenant string) (used, budget int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.t[tenant]
	if s == nil {
		return 0, 0
	}
	l.roll(s)
	return s.used, s.cfg.DailyTokens
}

// UntilReset returns the time until the next budget day.
func (l *Limiter) UntilReset() time.Duration {
	now := l.now().UTC()
	return now.Truncate(24 * time.Hour).Add(24 * time.Hour).Sub(now)
}
