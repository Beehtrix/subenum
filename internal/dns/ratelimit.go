package dns

import (
	"context"
	"errors"
	"sync"
	"time"
)

// RateLimiter spaces events at least 1/rate apart across all callers. It hands
// out reservations instead of draining a ticker, so a busy worker pool cannot
// lose ticks and fall below the configured rate. A nil *RateLimiter never
// waits.
type RateLimiter struct {
	mu       sync.Mutex
	next     time.Time
	interval time.Duration
	rate     int   // the rate as it was set; interval is rounded from it
	reserved int64 // slots handed out; read by tests
}

// NewRateLimiter returns a limiter for perSecond events, or nil (unlimited)
// when perSecond <= 0.
func NewRateLimiter(perSecond int) *RateLimiter {
	if perSecond <= 0 {
		return nil
	}
	interval := time.Second / time.Duration(perSecond)
	if interval <= 0 {
		interval = time.Nanosecond
	}
	return &RateLimiter{interval: interval, rate: perSecond}
}

// NewAdjustableRateLimiter is NewRateLimiter whose result is never nil, so
// SetRate can slow it down later (#220). perSecond <= 0 starts unlimited.
func NewAdjustableRateLimiter(perSecond int) *RateLimiter {
	if l := NewRateLimiter(perSecond); l != nil {
		return l
	}
	return &RateLimiter{}
}

// SetRate changes the rate for slots reserved from now on; perSecond <= 0 is
// unlimited. Slots already handed out keep their time.
func (l *RateLimiter) SetRate(perSecond int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if perSecond <= 0 {
		l.interval, l.rate = 0, 0
		return
	}
	l.interval, l.rate = max(time.Second/time.Duration(perSecond), time.Nanosecond), perSecond
}

// Rate returns the current rate in events per second, 0 when unlimited: the
// rate as it was set, since the interval is rounded down to whole
// nanoseconds and can read back one higher (#536).
func (l *RateLimiter) Rate() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.interval <= 0 {
		return 0
	}
	if l.rate > 0 {
		return l.rate
	}
	return int(time.Second / l.interval)
}

// ErrPastDeadline is returned by Wait when the caller's slot would come at or
// after the send deadline on its context (WithSendDeadline): the query is
// never sent. Classify maps it to OutcomeCanceled.
var ErrPastDeadline = errors.New("rate slot past the send deadline")

type sendDeadlineKey struct{}

// WithSendDeadline attaches a send deadline to ctx: from then on, rate-limiter
// waits under ctx return ErrPastDeadline instead of a slot at or after t, so a
// -max-duration budget is not overrun by queries still queued for the rate
// (#460). Lookups already sent finish under their own timeout. A zero t
// returns ctx unchanged.
func WithSendDeadline(ctx context.Context, t time.Time) context.Context {
	if t.IsZero() {
		return ctx
	}
	return context.WithValue(ctx, sendDeadlineKey{}, t)
}

// WithoutSendDeadline returns ctx with no send deadline, for the lookups
// that settle a name whose own lookup was sent before the deadline (the
// takeover target's, the near-miss wildcard probes): without them the name
// would be reported with a wrong hint, or as real when it is a wildcard's
// (#512). They are a few per name in flight when the deadline passes.
func WithoutSendDeadline(ctx context.Context) context.Context {
	if sendDeadlineFrom(ctx).IsZero() {
		return ctx
	}
	return context.WithValue(ctx, sendDeadlineKey{}, time.Time{})
}

func sendDeadlineFrom(ctx context.Context) time.Time {
	t, _ := ctx.Value(sendDeadlineKey{}).(time.Time)
	return t
}

// reserveN hands out n consecutive slots at once and returns the time of the
// first one and the spacing, or ErrPastDeadline, reserving none, when the last
// slot would come at or after the send deadline on ctx. A name's queries are
// thus all sent or none are, so the deadline cannot strand a half-sent lookup
// (#460).
func (l *RateLimiter) reserveN(ctx context.Context, n int) (time.Time, time.Duration, error) {
	deadline := sendDeadlineFrom(ctx)
	l.mu.Lock()
	defer l.mu.Unlock()
	slot := l.next
	if now := time.Now(); slot.Before(now) {
		slot = now
	}
	last := slot.Add(l.interval * time.Duration(n-1))
	if !deadline.IsZero() && !last.Before(deadline) {
		return time.Time{}, 0, ErrPastDeadline
	}
	l.next = last.Add(l.interval)
	l.reserved += int64(n)
	return slot, l.interval, nil
}

// sleepUntil blocks until t or until ctx is done.
func sleepUntil(ctx context.Context, t time.Time) error {
	d := time.Until(t)
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Wait blocks until the caller's reserved slot arrives or ctx is done. A slot
// that would come at or after the send deadline on ctx is not reserved, and
// Wait returns ErrPastDeadline at once.
func (l *RateLimiter) Wait(ctx context.Context) error {
	if l == nil {
		return ctx.Err()
	}
	deadline := sendDeadlineFrom(ctx)
	l.mu.Lock()
	now := time.Now()
	slot := l.next
	if slot.Before(now) {
		slot = now
	}
	if !deadline.IsZero() && !slot.Before(deadline) {
		l.mu.Unlock()
		return ErrPastDeadline
	}
	l.next = slot.Add(l.interval)
	l.reserved++
	l.mu.Unlock()
	return sleepUntil(ctx, slot)
}

// Charge takes one slot without waiting for it: the caller sends at once,
// and every later reservation moves back by one interval, so the average
// rate still holds. It is for a query sent inside a lookup's timeout, beyond
// the ones reserved before it started (Go's own retry after SERVFAIL or
// REFUSED, the TCP retry after a truncated answer): sleeping behind a long
// queue there would use up the timeout and record the lookup as a timeout
// instead of what the server answered (#502). Like Wait, it reserves nothing
// and returns ErrPastDeadline when the slot would come at or after the send
// deadline on ctx.
func (l *RateLimiter) Charge(ctx context.Context) error {
	if l == nil {
		return ctx.Err()
	}
	deadline := sendDeadlineFrom(ctx)
	l.mu.Lock()
	defer l.mu.Unlock()
	slot := l.next
	if now := time.Now(); slot.Before(now) {
		slot = now
	}
	if !deadline.IsZero() && !slot.Before(deadline) {
		return ErrPastDeadline
	}
	l.next = slot.Add(l.interval)
	l.reserved++
	return ctx.Err()
}

type limiterKey struct{}

// WithLimiter attaches l to ctx. Every lookup ResolveTypes performs under that
// ctx (scan jobs, retries, wildcard probes, the preflight) first takes one slot
// per DNS query it is about to send, before its own timeout starts, so waiting
// for the rate can never turn into a spurious timeout. A query the lookup
// sends beyond those is charged a slot without waiting (Charge).
func WithLimiter(ctx context.Context, l *RateLimiter) context.Context {
	if l == nil {
		return ctx
	}
	return context.WithValue(ctx, limiterKey{}, l)
}

func limiterFrom(ctx context.Context) *RateLimiter {
	l, _ := ctx.Value(limiterKey{}).(*RateLimiter)
	return l
}
