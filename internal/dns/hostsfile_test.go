package dns

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dnstest"
)

// hostsFileName returns a name with more than one label that the machine's
// hosts file gives an IPv4 address, or "" when it holds none. Go's resolver
// answers such a name from the file and sends no query.
func hostsFileName() string {
	path := "/etc/hosts"
	if runtime.GOOS == "windows" {
		path = filepath.Join(os.Getenv("SystemRoot"), "System32", "drivers", "etc", "hosts")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(data)) {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if a, err := netip.ParseAddr(fields[0]); err != nil || !a.Is4() {
			continue
		}
		for _, name := range fields[1:] {
			name = strings.ToLower(name)
			if strings.Contains(name, ".") && !strings.HasSuffix(name, ".") && validTarget(name) {
				return name
			}
		}
	}
	return ""
}

// TestLookupsDoNotReadTheHostsFile covers #534: a lookup asks the chosen
// resolver and reports what it says, whatever the machine's hosts file
// holds. Go's resolver answers a name or an address listed there from the
// file and sends no query. The resolver here says nothing exists.
func TestLookupsDoNotReadTheHostsFile(t *testing.T) {
	srv := dnstest.Start(t, func(dnstest.Query) dnstest.Reply { return dnstest.NXDomain })
	l := Lookup{Resolver: NewResolver(2*time.Second, srv.Addr), Timeout: 2 * time.Second, Attempts: 1, Types: []string{"A"}}

	if name := hostsFileName(); name == "" {
		t.Log("the hosts file names no host with a dot in it; only the reverse lookup is checked")
	} else {
		recs, _, err := l.ResolveTypes(context.Background(), name)
		if len(recs) != 0 || Classify(err) != OutcomeNXDomain {
			t.Errorf("%s (in the hosts file): records %v, error %v; want what the resolver said, NXDOMAIN", name, recs, err)
		}
		if n := srv.QueriesFor(name, dnsmessage.TypeA); n != 1 {
			t.Errorf("%d A queries for %s reached the resolver, want 1", n, name)
		}
		if addrs, err := HostAddrs(context.Background(), l.Resolver, name); len(addrs) != 0 || err == nil {
			t.Errorf("HostAddrs(%s) = %v, %v; want no address from a resolver that has none", name, addrs, err)
		}
	}

	// 127.0.0.1 is "localhost" in the hosts file of nearly every Unix machine.
	names, err := l.LookupPTR(context.Background(), "127.0.0.1")
	if len(names) != 0 || Classify(err) != OutcomeNXDomain {
		t.Errorf("127.0.0.1: names %v, error %v; want what the resolver said, NXDOMAIN", names, err)
	}
	if n := srv.QueriesFor("1.0.0.127.in-addr.arpa", dnsmessage.TypePTR); n != 1 {
		t.Errorf("%d PTR queries for 127.0.0.1 reached the resolver, want 1", n)
	}
}

// TestValidRecordsSurviveAnInvalidOne covers #536: one NS or MX host that is
// not a valid name does not cost a name its valid records of that type, or
// turn the lookup into a failure.
func TestValidRecordsSurviveAnInvalidOne(t *testing.T) {
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		if q.Name != "zone.example.test" {
			return dnstest.NXDomain
		}
		return dnstest.Reply{
			NS: []string{"ns1.example.test", "bad*ns.example.test"},
			MX: []string{"10 mail.example.test", "20 bad*host.example.test"},
		}
	})
	l := Lookup{Resolver: NewResolver(2*time.Second, srv.Addr), Timeout: 2 * time.Second, Attempts: 1, Types: []string{"NS", "MX"}}
	recs, _, err := l.ResolveTypes(context.Background(), "zone.example.test")
	want := []Record{{Type: "NS", Value: "ns1.example.test"}, {Type: "MX", Value: "10 mail.example.test"}}
	if err != nil || len(recs) != 2 || recs[0] != want[0] || recs[1] != want[1] {
		t.Errorf("records %v, error %v; want %v and no error", recs, err, want)
	}
}

// TestResolvePartialKeepsRecordsOverALaterNegative covers #536: records an
// attempt saw, with another type unanswered, are not erased by a later
// attempt on which the resolver says the name does not exist.
func TestResolvePartialKeepsRecordsOverALaterNegative(t *testing.T) {
	var aQueries atomic.Int64
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch q.Type {
		case dnsmessage.TypeA:
			if aQueries.Add(1) == 1 {
				return dnstest.Reply{A: []string{"192.0.2.1"}}
			}
		case dnsmessage.TypeAAAA:
			if aQueries.Load() <= 1 {
				return dnstest.Dropped // the first attempt's AAAA times out
			}
		}
		return dnstest.NXDomain
	})
	l := Lookup{Resolver: NewResolver(300*time.Millisecond, srv.Addr), Timeout: 300 * time.Millisecond, Attempts: 2, Types: []string{"A", "AAAA"}}
	recs, outcome, partial := l.ResolvePartial(context.Background(), "www.example.test")
	if len(recs) != 1 || recs[0] != (Record{Type: "A", Value: "192.0.2.1"}) || outcome != OutcomeFound || !partial {
		t.Errorf("records %v, outcome %v, partial %v; want the A record of the first attempt, found and partial", recs, outcome, partial)
	}
}

// TestRateReadsBackAsSet covers #536: the interval is rounded down to whole
// nanoseconds, and a rate computed back from it could be one higher.
func TestRateReadsBackAsSet(t *testing.T) {
	if got := NewRateLimiter(60001).Rate(); got != 60001 {
		t.Errorf("NewRateLimiter(60001).Rate() = %d", got)
	}
	l := NewAdjustableRateLimiter(0)
	if got := l.Rate(); got != 0 {
		t.Errorf("an unlimited limiter reads %d", got)
	}
	l.SetRate(60001)
	if got := l.Rate(); got != 60001 {
		t.Errorf("after SetRate(60001), Rate() = %d", got)
	}
	l.SetRate(0)
	if got := l.Rate(); got != 0 {
		t.Errorf("after SetRate(0), Rate() = %d", got)
	}
}
