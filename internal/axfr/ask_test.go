package axfr

import (
	"testing"
	"time"
)

// TestAsk covers #472: the front ends' zone request builds one set of
// options, with the walk's bounds only when a walk is asked for, and names
// what a failed attempt leaves the scan without.
func TestAsk(t *testing.T) {
	deadline := time.Now().Add(time.Hour)
	skip := func(string) bool { return false }
	ask := Ask{Transfer: true, Walk: true, Resolver: "192.0.2.53:53", Port: "5353", Server: "127.0.0.1:53", Timeout: 2 * time.Second,
		MaxQueries: 100, Rate: 10, Attempts: 3, Deadline: deadline, Skip: skip}
	o := ask.Options()
	if o.Resolver != ask.Resolver || o.Port != "5353" || o.Server != ask.Server || o.Timeout != 2*time.Second || o.NoTransfer || o.Skip == nil {
		t.Errorf("options %+v do not carry the request", o)
	}
	w := o.Walk
	if w == nil || w.Timeout != 2*time.Second || w.MaxQueries != 100 || w.Attempts != 3 || !w.Deadline.Equal(deadline) || w.Limiter == nil || w.Skip == nil {
		t.Fatalf("walk options %+v do not carry the walk's bounds", w)
	}
	if got := ask.Without(); got != "a zone transfer or an NSEC walk" {
		t.Errorf("both: without %q", got)
	}

	ask.Walk = false
	if o := ask.Options(); o.Walk != nil || o.NoTransfer {
		t.Errorf("transfer only: options %+v", o)
	}
	if got := ask.Without(); got != "a zone transfer" {
		t.Errorf("transfer only: without %q", got)
	}

	ask.Transfer, ask.Walk = false, true
	if o := ask.Options(); o.Walk == nil || !o.NoTransfer {
		t.Errorf("walk only: options %+v", o)
	}
	if got := ask.Without(); got != "an NSEC walk" {
		t.Errorf("walk only: without %q", got)
	}
}
