package dns

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestSetRate covers #220: an adjustable limiter starts at its rate (or
// unlimited), and SetRate changes what Rate reports.
func TestSetRate(t *testing.T) {
	l := NewAdjustableRateLimiter(0)
	if l == nil || l.Rate() != 0 {
		t.Fatalf("NewAdjustableRateLimiter(0) = %v, want an unlimited limiter", l)
	}
	if err := l.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, r := range []int{100, 7, 1000, 0} {
		l.SetRate(r)
		if got := l.Rate(); got != r {
			t.Errorf("SetRate(%d): Rate() = %d", r, got)
		}
	}
	if NewAdjustableRateLimiter(50).Rate() != 50 || (*RateLimiter)(nil).Rate() != 0 {
		t.Error("Rate of a 50/s limiter or a nil one is wrong")
	}
}

func TestNewRateLimiterUnlimited(t *testing.T) {
	if l := NewRateLimiter(0); l != nil {
		t.Fatalf("NewRateLimiter(0) = %v, want nil", l)
	}
	var l *RateLimiter
	if err := l.Wait(context.Background()); err != nil {
		t.Fatalf("nil limiter Wait: %v", err)
	}
}

// TestRateLimiterNoUnderDelivery covers ROADMAP N1: under contention a ticker
// dropped ticks and delivered below -rate. Reservations must keep pace.
func TestRateLimiterNoUnderDelivery(t *testing.T) {
	if testing.Short() {
		t.Skip("timing-sensitive")
	}
	const rate, n = 100, 50
	l := NewRateLimiter(rate)
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < n/16+1; j++ {
				_ = l.Wait(context.Background())
				time.Sleep(5 * time.Millisecond) // simulate a busy worker
			}
		}()
	}
	wg.Wait()
	calls := 16 * (n/16 + 1)
	ideal := time.Duration(calls-1) * time.Second / rate
	elapsed := time.Since(start)
	if elapsed < ideal*8/10 {
		t.Errorf("finished in %s, faster than the rate allows (ideal %s)", elapsed, ideal)
	}
	if elapsed > ideal*5 {
		t.Errorf("finished in %s, far beyond a hang-only ceiling (ideal %s)", elapsed, ideal)
	}
}

func TestRateLimiterCancel(t *testing.T) {
	l := NewRateLimiter(1)
	_ = l.Wait(context.Background()) // consume the immediate slot
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := l.Wait(ctx); err == nil {
		t.Fatal("Wait on a cancelled context returned nil")
	}
}

// TestRateLimiterSendDeadline covers #460: a slot at or after the send
// deadline is refused at once and not reserved, and reserveN hands out all of
// a name's slots or none.
//
// The slots are an hour apart and are reserved without being waited for, so
// no stall of the machine can move one across the deadline, and nothing is
// measured against the clock (#511). A refusal that slept for its slot
// first would run into the test's timeout.
func TestRateLimiterSendDeadline(t *testing.T) {
	l := NewRateLimiter(1)
	l.interval = time.Hour
	ctx := WithSendDeadline(context.Background(), time.Now().Add(150*time.Minute))
	if err := l.Wait(ctx); err != nil { // the slot is now: no wait
		t.Fatalf("slot 0: %v", err)
	}
	for i := 1; i < 3; i++ { // slots an hour and two hours ahead
		if _, _, err := l.reserveN(ctx, 1); err != nil {
			t.Fatalf("slot %d: %v", i, err)
		}
	}
	if err := l.Wait(ctx); !errors.Is(err, ErrPastDeadline) {
		t.Fatalf("slot past the deadline: %v, want ErrPastDeadline", err)
	}
	if l.reserved != 3 {
		t.Errorf("reserved %d slots, want the refused one left out", l.reserved)
	}
	if Classify(ErrPastDeadline) != OutcomeCanceled {
		t.Error("ErrPastDeadline must classify as canceled, not as a resolver failure")
	}

	m := NewRateLimiter(1)
	m.interval = time.Hour
	ctx = WithSendDeadline(context.Background(), time.Now().Add(90*time.Minute))
	if _, _, err := m.reserveN(ctx, 3); !errors.Is(err, ErrPastDeadline) || m.reserved != 0 {
		t.Errorf("reserveN(3) past the deadline: err %v, reserved %d; want ErrPastDeadline and none", err, m.reserved)
	}
	if _, step, err := m.reserveN(ctx, 2); err != nil || step != time.Hour || m.reserved != 2 {
		t.Errorf("reserveN(2): err %v, step %v, reserved %d", err, step, m.reserved)
	}
	if WithSendDeadline(context.Background(), time.Time{}) != context.Background() {
		t.Error("a zero send deadline must leave ctx unchanged")
	}
}

// TestResolverPacesWireQueries covers #32: -rate must bound DNS messages on the
// wire, not candidate names. Each name below costs two queries (A and AAAA),
// so a per-name limiter would finish in half the time this test requires. The
// 500ms per-type timeout is far shorter than the ~2s total wait, proving time
// spent queued for a slot does not count against the lookup timeout.
func TestResolverPacesWireQueries(t *testing.T) {
	if testing.Short() {
		t.Skip("timing-sensitive")
	}
	srv := startTestDNS(t, map[string]testReply{"*": {A: "192.0.2.7"}})
	const rate, names = 10, 10
	r := NewResolver(2*time.Second, srv.addr)
	ctx := WithLimiter(context.Background(), NewRateLimiter(rate))

	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < names; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			recs, _, err := Lookup{Resolver: r, Timeout: 500 * time.Millisecond, Types: DefaultTypes}.ResolveTypes(ctx, "h"+string(rune('a'+i))+".example.com")
			if len(recs) == 0 {
				t.Errorf("lookup %d: no records (err %v)", i, err)
			}
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(start)

	q := srv.Queries()
	if q < 2*names {
		t.Fatalf("server saw %d queries, want at least %d (A+AAAA per name)", q, 2*names)
	}
	minExpected := time.Duration(q-1) * time.Second / rate * 8 / 10
	if elapsed < minExpected {
		t.Errorf("%d wire queries in %s: faster than -rate %d allows (min %s)", q, elapsed, rate, minExpected)
	}
}

// TestRateChargesEveryWireQuery covers #50: the slots charged for a lookup
// equal the DNS queries the server receives, for every record type and when
// Go's resolver retries a SERVFAIL internally.
func TestRateChargesEveryWireQuery(t *testing.T) {
	srv := startTestDNS(t, map[string]testReply{
		"ok.example.com":    {A: "192.0.2.1", AAAA: "2001:db8::1"},
		"alias.example.com": {CNAME: "ok.example.com"},
		"bad.example.com":   {ServFailA: true},
	})
	for _, tc := range []struct{ name, typ string }{
		{"ok.example.com", "A"},
		{"ok.example.com", "AAAA"},
		{"alias.example.com", "CNAME"},
		{"ok.example.com", "CNAME"},
		{"bad.example.com", "A"},
	} {
		t.Run(tc.typ+" "+tc.name, func(t *testing.T) {
			lim := NewRateLimiter(1_000_000)
			ctx := WithLimiter(context.Background(), lim)
			before := srv.Queries()
			_, _, _ = Lookup{Resolver: srv.Resolver(time.Second), Timeout: time.Second, Types: []string{tc.typ}}.ResolveTypes(ctx, tc.name)
			wire := srv.Queries() - before
			lim.mu.Lock()
			charged := lim.reserved
			lim.mu.Unlock()
			t.Logf("wire queries %d, charged %d", wire, charged)
			if wire != charged {
				t.Fatalf("wire queries = %d, charged slots = %d; want equal", wire, charged)
			}
		})
	}
}

// TestExtraQueryDoesNotWaitOutTheTimeout covers #502: with the limiter's
// queue longer than the lookup's timeout, a query beyond the ones reserved
// up front (the TCP retry after a truncated answer) is still sent, so the
// lookup ends as what the server answered and not as a timeout. The slot is
// charged all the same.
func TestExtraQueryDoesNotWaitOutTheTimeout(t *testing.T) {
	srv := startTestDNS(t, map[string]testReply{
		"big.example.com": {A: "192.0.2.7", Truncated: true},
	})
	// One slot every two seconds: the slot after the lookup's own comes
	// long after its 500 ms timeout.
	lim := NewRateLimiter(1)
	lim.interval = 2 * time.Second
	ctx := WithLimiter(context.Background(), lim)
	before := srv.Queries()
	recs, _, err := Lookup{Resolver: srv.Resolver(500 * time.Millisecond), Timeout: 500 * time.Millisecond, Types: []string{"A"}}.ResolveTypes(ctx, "big.example.com")
	if err != nil || len(recs) != 1 || recs[0].Value != "192.0.2.7" {
		t.Errorf("records %v, error %v; want the answer fetched over TCP", recs, err)
	}
	wire := srv.Queries() - before
	lim.mu.Lock()
	defer lim.mu.Unlock()
	if wire != 2 || lim.reserved != 2 {
		t.Errorf("wire queries = %d, charged slots = %d; want 2 and 2", wire, lim.reserved)
	}
}

// TestFailedAnswerIsNotAskedAgain covers #505: Go's resolver asks again
// after REFUSED or SERVFAIL, once per attempt and system nameserver, and
// every one of those went to the same server. A lookup the server answered
// with a failure now costs one query per type, and its error still tells a
// refusal from another failure.
func TestFailedAnswerIsNotAskedAgain(t *testing.T) {
	srv := startTestDNS(t, map[string]testReply{
		"refused.example.com":  {Refused: true},
		"servfail.example.com": {ServFail: true},
	})
	for name, want := range map[string]Outcome{"refused.example.com": OutcomeRefused, "servfail.example.com": OutcomeOther} {
		for _, typ := range []string{"A", "AAAA", "NS", "MX", "TXT"} {
			t.Run(typ+" "+name, func(t *testing.T) {
				lim := NewRateLimiter(1_000_000)
				var sent atomic.Int64
				ctx := WithQueryCounter(WithLimiter(context.Background(), lim), &sent)
				before := srv.Queries()
				_, _, err := Lookup{Resolver: srv.Resolver(time.Second), Timeout: time.Second, Types: []string{typ}}.ResolveTypes(ctx, name)
				if got := Classify(err); got != want {
					t.Errorf("Classify(%v) = %v, want %v", err, got, want)
				}
				wire := srv.Queries() - before
				lim.mu.Lock()
				charged := lim.reserved
				lim.mu.Unlock()
				if wire != 1 || charged != 1 || sent.Load() != 1 {
					t.Errorf("wire queries %d, charged slots %d, counted %d; want 1 each", wire, charged, sent.Load())
				}
			})
		}
	}
}

// TestRefusedIsClassifiedRefused covers the second half of #50: RCODE REFUSED
// counts as refused (Go reports it as "server misbehaving"), and the error
// names the configured server.
func TestRefusedIsClassifiedRefused(t *testing.T) {
	srv := startTestDNS(t, map[string]testReply{"*": {Refused: true}})
	_, _, err := Lookup{Resolver: srv.Resolver(time.Second), Timeout: time.Second, Types: []string{"A"}}.ResolveTypes(context.Background(), "x.example.com")
	if got := Classify(err); got != OutcomeRefused {
		t.Fatalf("Classify(%v) = %v, want refused", err, got)
	}
	var de *net.DNSError
	if !errors.As(err, &de) || de.Server != srv.addr {
		t.Fatalf("error server = %q, want %q", de.Server, srv.addr)
	}
}
