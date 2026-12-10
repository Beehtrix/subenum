package labzone

import (
	"context"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/dnsserver"
	"golang.org/x/net/dns/dnsmessage"
)

// TestDNSSECDirective covers #437: $DNSSEC nsec makes the answer for a name
// that owns no record carry the NSEC record covering it, from a chain of the
// apex, the defined names (not failing ones) and the wildcards in canonical
// order, the last leading back to the apex. A name that owns records gets
// none. nsec3 adds NSEC3 records instead (TestDNSSECNSEC3Chain); none, the
// default, adds nothing.
func TestDNSSECDirective(t *testing.T) {
	const body = "www A 192.0.2.10\nvpn.corp A 192.0.2.30\n*.dev A 192.0.2.99\nslow TIMEOUT\n"
	ask := func(z *Zone, name string) dnsserver.Reply {
		return z.Handler([]string{"lab.example"})(dnsserver.Query{Name: name, Type: dnsmessage.TypeA})
	}
	z := mustParse(t, "$DNSSEC nsec\n"+body)
	if z.DNSSEC != "nsec" {
		t.Fatalf("DNSSEC = %q", z.DNSSEC)
	}
	for name, want := range map[string]dnsserver.NSEC{
		"\x00.lab.example":          {Owner: "lab.example", Next: "vpn.corp.lab.example"},
		"corp.lab.example":          {Owner: "lab.example", Next: "vpn.corp.lab.example"}, // an ancestor only: NODATA
		"\x00.vpn.corp.lab.example": {Owner: "vpn.corp.lab.example", Next: "*.dev.lab.example"},
		"x.dev.lab.example":         {Owner: "*.dev.lab.example", Next: "www.lab.example"}, // the wildcard's answer
		"zzz.lab.example":           {Owner: "www.lab.example", Next: "lab.example"},
	} {
		if r := ask(z, name); !slices.Equal(r.NSEC, []dnsserver.NSEC{want}) {
			t.Errorf("%q: NSEC %+v, want %+v", name, r.NSEC, want)
		}
	}
	for _, name := range []string{"www.lab.example", "lab.example"} {
		if r := ask(z, name); r.NSEC != nil || r.Denial != "" {
			t.Errorf("%q owns records but got %+v", name, r)
		}
	}
	if r := ask(z, "slow.lab.example"); !r.Drop || r.NSEC != nil {
		t.Errorf("a TIMEOUT name: %+v", r)
	}

	if r := ask(mustParse(t, "$DNSSEC nsec3\n"+body), "zzz.lab.example"); len(r.NSEC3) == 0 || r.Denial != "" || r.NSEC != nil {
		t.Errorf("nsec3: %+v", r)
	}
	for _, s := range []string{body, "$DNSSEC none\n" + body} {
		if r := ask(mustParse(t, s), "zzz.lab.example"); r.Denial != "" || r.NSEC != nil {
			t.Errorf("%q: %+v, want no proof", strings.SplitN(s, "\n", 2)[0], r)
		}
	}
	if _, err := Parse(strings.NewReader("$DNSSEC yes\n")); err == nil || !strings.Contains(err.Error(), "nsec, nsec3 or none") {
		t.Errorf("bad argument: %v", err)
	}
}

// TestWildcardProofOnTheWire covers #511: a signed lab zone's server puts
// the proof that the name itself does not exist in the authority section of
// a wildcard's answer, as the message a client parses, for NSEC and NSEC3.
func TestWildcardProofOnTheWire(t *testing.T) {
	const body = "www A 192.0.2.10\n*.dev A 192.0.2.99\n"
	for denial, proof := range map[string]dnsmessage.Type{"nsec": 47, "nsec3": 50} {
		t.Run(denial, func(t *testing.T) {
			srv, err := dnsserver.Listen(dnsserver.Options{}, mustParse(t, "$DNSSEC "+denial+"\n"+body).Handler([]string{"lab.example"}))
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7})
			if err := b.StartQuestions(); err != nil {
				t.Fatal(err)
			}
			if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("x.dev.lab.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
				t.Fatal(err)
			}
			query, err := b.Finish()
			if err != nil {
				t.Fatal(err)
			}
			var d net.Dialer
			conn, err := d.DialContext(context.Background(), "udp", srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := conn.Write(query); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 65535)
			n, err := conn.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			var p dnsmessage.Parser
			if _, err := p.Start(buf[:n]); err != nil {
				t.Fatal(err)
			}
			if err := p.SkipAllQuestions(); err != nil {
				t.Fatal(err)
			}
			answers, err := p.AllAnswers()
			if err != nil || len(answers) != 1 || answers[0].Header.Type != dnsmessage.TypeA {
				t.Fatalf("answer section %v (err %v), want the wildcard's A record", answers, err)
			}
			proofs := 0
			for {
				h, err := p.AuthorityHeader()
				if err != nil {
					break
				}
				if h.Type == proof {
					proofs++
				}
				if err := p.SkipAuthority(); err != nil {
					t.Fatal(err)
				}
			}
			if proofs == 0 {
				t.Errorf("the authority section has no type %d record", proof)
			}
		})
	}
}

// TestQuotedTXTValue covers #537: between double quotes a # is part of the
// value, not a comment, and repeated spaces are kept; a comment after the
// closing quote is still a comment, and a quote left open is an error.
func TestQuotedTXTValue(t *testing.T) {
	z := mustParse(t, "@ TXT \"color=#fff\"   # a comment with a \" in it\nspaced TXT \"a   b\"\nplain TXT v=spf1  -all # trailing\n")
	ask := func(name string) []string {
		return z.Handler([]string{"lab.example"})(dnsserver.Query{Name: name, Type: dnsmessage.TypeTXT}).TXT
	}
	for name, want := range map[string]string{"lab.example": "color=#fff", "spaced.lab.example": "a   b", "plain.lab.example": "v=spf1 -all"} {
		if got := ask(name); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: TXT %q, want %q", name, got, want)
		}
	}
	if _, err := Parse(strings.NewReader("@ TXT \"never closed # not a comment\n")); err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Errorf("an open quote: error %v, want one naming line 1", err)
	}
}

// TestEmptyTransferIsAllowed covers #537: a scenario that allows transfers
// but defines only the apex and a wildcard gives an empty transfer, not an
// answer a client reads as a refusal.
func TestEmptyTransferIsAllowed(t *testing.T) {
	z := mustParse(t, "$TRANSFER allow\n@ A 192.0.2.1\n*.dev A 192.0.2.9\n")
	srv, err := dnsserver.Listen(dnsserver.Options{}, z.Handler([]string{"lab.example"}))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	names, err := dns.Transfer(context.Background(), srv.Addr, "lab.example", 3*time.Second)
	if err != nil || len(names) != 0 {
		t.Errorf("Transfer = %v, %v; want an allowed transfer with no names", names, err)
	}
}
