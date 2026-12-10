package dns

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
