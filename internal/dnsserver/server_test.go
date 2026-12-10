package dnsserver

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func query(t *testing.T, name string) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// TestCloseWaitsForHandlers covers #122: Close returns only once no handler
// can still run, including a delayed UDP answer, and it does not hang on a
// stream connection parked on a dropped query.
func TestCloseWaitsForHandlers(t *testing.T) {
	var running, finished atomic.Int32
	srv, err := Listen(Options{}, func(q Query) Reply {
		if q.TCP {
			return Dropped
		}
		running.Add(1)
		defer finished.Add(1)
		return Reply{Delay: 200 * time.Millisecond, A: []string{"192.0.2.1"}}
	})
	if err != nil {
		t.Fatal(err)
	}

	var d net.Dialer
	udp, err := d.DialContext(context.Background(), "udp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udp.Close() }()
	if _, err := udp.Write(query(t, "slow.example.com.")); err != nil {
		t.Fatal(err)
	}
	tcp, err := d.DialContext(context.Background(), "tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tcp.Close() }()
	msg := query(t, "dropped.example.com.")
	if _, err := tcp.Write(append([]byte{byte(len(msg) >> 8), byte(len(msg))}, msg...)); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for (running.Load() == 0 || srv.Queries() < 2) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	start := time.Now()
	srv.Close()
	if running.Load() != finished.Load() {
		t.Errorf("Close returned with %d handlers still running", running.Load()-finished.Load())
	}
	// Close normally takes ~200ms (the delayed UDP answer). Without Close
	// closing it, the parked stream connection holds until serveTCP's 5s read
	// deadline, so the ceiling must stay below that to catch the regression.
	if took := time.Since(start); took > 4*time.Second {
		t.Errorf("Close took %s; a parked stream connection held it", took)
	}
}

// TestCountNamesOptIn covers #321: a server keeps a count per name only when
// Options.CountNames asks for it, so a lab scan over a large wordlist does
// not hold one entry per candidate. The total is always kept.
func TestCountNamesOptIn(t *testing.T) {
	for _, count := range []bool{false, true} {
		srv, err := Listen(Options{CountNames: count}, func(Query) Reply { return Reply{A: []string{"192.0.2.1"}} })
		if err != nil {
			t.Fatal(err)
		}
		var d net.Dialer
		c, err := d.DialContext(context.Background(), "udp", srv.Addr)
		if err != nil {
			srv.Close()
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write(query(t, "www.example.com.")); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Read(make([]byte, 512)); err != nil {
			t.Fatalf("CountNames %v: no answer: %v", count, err)
		}
		_ = c.Close()
		srv.Close()
		if n := srv.Queries(); n != 1 {
			t.Errorf("CountNames %v: Queries = %d, want 1", count, n)
		}
		if got := len(srv.counts); count && got != 1 || !count && got != 0 {
			t.Errorf("CountNames %v: %d names counted", count, got)
		}
		if count {
			if n := srv.QueriesFor("WWW.example.com.", dnsmessage.TypeA); n != 1 {
				t.Errorf("QueriesFor = %d, want 1", n)
			}
		}
	}
}

// TestCloseStreamsAfter: a server can close each stream connection after n
// answers, like servers with a per-connection query limit.
func TestCloseStreamsAfter(t *testing.T) {
	srv, err := Listen(Options{}, func(Query) Reply { return Reply{A: []string{"192.0.2.1"}} })
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srv.CloseStreamsAfter(1)
	var d net.Dialer
	c, err := d.DialContext(context.Background(), "tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	msg := query(t, "www.example.com.")
	framed := append([]byte{byte(len(msg) >> 8), byte(len(msg))}, msg...)
	if _, err := c.Write(framed); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(buf); err != nil {
		t.Fatalf("first answer: %v", err)
	}
	_, _ = c.Write(framed)
	if n, err := c.Read(buf); err == nil {
		t.Errorf("second query on the connection was answered (%d bytes); want it closed", n)
	}
}

// TestWildcardAnswerCarriesItsProof covers #511: an answer with records
// that also carries NSEC or NSEC3 records, as a wildcard's answer from a
// signed zone does, puts the records in the answer section and the proof in
// the authority section of the message on the wire.
func TestWildcardAnswerCarriesItsProof(t *testing.T) {
	const typeNSEC, typeNSEC3 = dnsmessage.Type(47), dnsmessage.Type(50)
	for _, tc := range []struct {
		name  string
		reply Reply
		proof dnsmessage.Type
		owner string
	}{
		{"nsec", Reply{A: []string{"192.0.2.1"}, NSEC: []NSEC{{Owner: "*.dev.lab.example", Next: "www.lab.example"}}}, typeNSEC, "*.dev.lab.example."},
		{"nsec3", Reply{A: []string{"192.0.2.1"}, NSEC3: []NSEC3{{Zone: "lab.example", Hash: NSEC3Hash("*.dev.lab.example"), Next: NSEC3Hash("www.lab.example")}}}, typeNSEC3, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := Listen(Options{}, func(Query) Reply { return tc.reply })
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			var p dnsmessage.Parser
			if _, err := p.Start(exchangeUDP(t, srv.Addr, query(t, "x.dev.lab.example."))); err != nil {
				t.Fatal(err)
			}
			if err := p.SkipAllQuestions(); err != nil {
				t.Fatal(err)
			}
			answers, err := p.AllAnswers()
			if err != nil {
				t.Fatal(err)
			}
			if len(answers) != 1 || answers[0].Header.Type != dnsmessage.TypeA {
				t.Errorf("answer section %v, want the one A record", answers)
			}
			var proofs []string
			for {
				h, err := p.AuthorityHeader()
				if err != nil {
					break
				}
				if h.Type != tc.proof {
					t.Errorf("authority section holds a type %d record, want only type %d", h.Type, tc.proof)
				}
				proofs = append(proofs, h.Name.String())
				if err := p.SkipAuthority(); err != nil {
					t.Fatal(err)
				}
			}
			if len(proofs) != 1 || tc.owner != "" && proofs[0] != tc.owner {
				t.Errorf("authority section owners %q, want one type %d record (owner %q)", proofs, tc.proof, tc.owner)
			}
		})
	}
}
