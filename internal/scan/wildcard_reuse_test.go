package scan

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/dns"
)

// A pass given an earlier pass's WildcardCheck sends no wildcard probes and
// filters exactly as the first pass did (#464).
func TestWildcardCheckReusedByLaterPass(t *testing.T) {
	wild := [4]byte{192, 0, 2, 99}
	var probes atomic.Int64
	addr, stop := startUDPDNS(t, func(name string, _ uint16) ([4]byte, bool) {
		if isProbeLabel(name, "example.com") {
			probes.Add(1)
		}
		return wild, true
	})
	defer stop()

	cfg := Config{
		Domain:      "example.com",
		Entries:     []string{"www", "mail", "api"},
		Concurrency: 2,
		Timeout:     time.Second,
		Attempts:    1,
		Force:       true,
		Types:       []string{"A"},
		Resolver:    dns.NewResolver(time.Second, addr),
		DNSServer:   addr,
	}
	run := func(cfg Config) *Event {
		t.Helper()
		events := make(chan Event, 64)
		go Run(context.Background(), cfg, events)
		done, _, _ := collect(events)
		if done == nil {
			t.Fatal("no EventDone")
		}
		return done
	}

	first := run(cfg)
	if probes.Load() == 0 {
		t.Fatal("the first pass sent no wildcard probes")
	}
	wc := first.WildcardCheck
	if wc == nil || !wc.Wildcard || len(wc.Fingerprint) == 0 {
		t.Fatalf("first pass WildcardCheck = %+v, want a wildcard with a fingerprint", wc)
	}

	probes.Store(0)
	cfg.Entries = []string{"dev", "stage"}
	cfg.WildcardCheck = wc
	second := run(cfg)
	if n := probes.Load(); n != 0 {
		t.Errorf("the second pass sent %d wildcard probes, want 0", n)
	}
	if second.Stats.WildcardFiltered != 2 || second.Found != 0 {
		t.Errorf("second pass: WildcardFiltered = %d, Found = %d; want 2, 0", second.Stats.WildcardFiltered, second.Found)
	}
	if !second.Stats.Wildcard {
		t.Error("second pass Stats.Wildcard = false, want true")
	}
	if second.WildcardCheck == nil {
		t.Error("second pass WildcardCheck = nil, want it passed on")
	}
}

// A simulated scan makes no wildcard check, so it has none to pass on.
func TestWildcardCheckNilInSimulation(t *testing.T) {
	cfg := Config{Domain: "example.com", Entries: []string{"www"}, Concurrency: 1, Timeout: time.Second, Attempts: 1, Simulate: true, HitRate: 50}
	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)
	done, _, _ := collect(events)
	if done == nil {
		t.Fatal("no EventDone")
	}
	if done.WildcardCheck != nil {
		t.Errorf("WildcardCheck = %+v, want nil in simulation", done.WildcardCheck)
	}
}
