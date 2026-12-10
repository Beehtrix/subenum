package labzone

import (
	"bytes"
	"slices"
	"testing"

	"github.com/TMHSDigital/subenum/internal/dnsserver"
	"golang.org/x/net/dns/dnsmessage"
)

// covers reports whether rec proves that no name of the zone hashes to h:
// h lies strictly between the record's hash and the next one, the last
// record of the chain wrapping round to the first.
func covers(rec dnsserver.NSEC3, h [20]byte) bool {
	after, before := bytes.Compare(rec.Hash[:], h[:]) < 0, bytes.Compare(h[:], rec.Next[:]) < 0
	if bytes.Compare(rec.Hash[:], rec.Next[:]) < 0 {
		return after && before
	}
	return after || before
}

// TestDNSSECNSEC3Chain covers #477: $DNSSEC nsec3 answers from a full NSEC3
// chain. A name that does not exist gets the closest encloser proof, an
// ancestor of a deeper name its own record, a wildcard's answer the record
// of the wildcard, and a name that owns records nothing. Every record's next
// hash is another record's, so the chain closes.
func TestDNSSECNSEC3Chain(t *testing.T) {
	z := mustParse(t, "$DNSSEC nsec3\nwww A 192.0.2.10\nvpn.corp A 192.0.2.30\n*.dev A 192.0.2.99\nslow TIMEOUT\n")
	ask := func(name string) dnsserver.Reply {
		return z.Handler([]string{"lab.example"})(dnsserver.Query{Name: name, Type: dnsmessage.TypeA})
	}
	hash := dnsserver.NSEC3Hash
	matches := func(recs []dnsserver.NSEC3, name string) bool {
		return slices.ContainsFunc(recs, func(r dnsserver.NSEC3) bool { return r.Hash == hash(name) })
	}
	covered := func(recs []dnsserver.NSEC3, name string) bool {
		return slices.ContainsFunc(recs, func(r dnsserver.NSEC3) bool { return covers(r, hash(name)) })
	}

	// The chain: the apex, the three names, and the two ancestors that own
	// no record (corp, dev). The failing name has none.
	chain := z.denialChain("lab.example")
	if len(chain.hashes) != 6 || !slices.IsSortedFunc(chain.hashes, func(a, b [20]byte) int { return bytes.Compare(a[:], b[:]) }) {
		t.Fatalf("chain of %d hashes, want 6, sorted", len(chain.hashes))
	}
	for _, name := range []string{"lab.example", "www.lab.example", "vpn.corp.lab.example", "corp.lab.example", "*.dev.lab.example", "dev.lab.example"} {
		rec := chain.nsec3Record(name)
		if rec.Hash != hash(name) || rec.Zone != "lab.example" || !slices.Contains(chain.hashes, rec.Next) || rec.Next == rec.Hash {
			t.Errorf("%q: record %+v does not match it or leads nowhere", name, rec)
		}
	}

	r := ask("zzz.lab.example")
	if r.RCode != dnsmessage.RCodeNameError || r.Denial != "" || r.NSEC != nil {
		t.Fatalf("a missing name: %+v", r)
	}
	if !matches(r.NSEC3, "lab.example") || !covered(r.NSEC3, "zzz.lab.example") || !covered(r.NSEC3, "*.lab.example") || len(r.NSEC3) > 3 {
		t.Errorf("a missing name: proof %+v lacks the closest encloser, the name or the wildcard", r.NSEC3)
	}
	r = ask("a.b.corp.lab.example")
	if !matches(r.NSEC3, "corp.lab.example") || !covered(r.NSEC3, "b.corp.lab.example") || !covered(r.NSEC3, "*.corp.lab.example") {
		t.Errorf("a name two labels below an ancestor: proof %+v", r.NSEC3)
	}
	if r = ask("corp.lab.example"); len(r.NSEC3) != 1 || !matches(r.NSEC3, "corp.lab.example") {
		t.Errorf("an ancestor only: proof %+v, want its own record", r.NSEC3)
	}
	r = ask("x.dev.lab.example")
	if len(r.A) == 0 || !matches(r.NSEC3, "dev.lab.example") || !covered(r.NSEC3, "x.dev.lab.example") || !matches(r.NSEC3, "*.dev.lab.example") {
		t.Errorf("a wildcard's answer: %+v", r)
	}
	for _, name := range []string{"www.lab.example", "lab.example"} {
		if r := ask(name); r.NSEC3 != nil || r.Denial != "" {
			t.Errorf("%q owns records but got %+v", name, r)
		}
	}
	if r := ask("slow.lab.example"); !r.Drop || r.NSEC3 != nil {
		t.Errorf("a TIMEOUT name: %+v", r)
	}
}
