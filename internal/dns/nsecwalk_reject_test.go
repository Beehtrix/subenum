package dns

import (
	"context"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/dnstest"
	"golang.org/x/net/dns/dnsmessage"
)

// TestNSECNextRejects covers #467: the next-name parser refuses what a
// hostile zone could use to feed over-long or dot-smuggling names into the
// results, and reads a well-formed name lowercased.
func TestNSECNextRejects(t *testing.T) {
	label := func(s string) []byte { return append([]byte{byte(len(s))}, s...) }
	name := func(labels ...string) []byte {
		var b []byte
		for _, l := range labels {
			b = append(b, label(l)...)
		}
		return append(b, 0)
	}
	long := strings.Repeat("a", 63)
	for _, c := range []struct {
		name string
		data []byte
		err  string
	}{
		{"empty", nil, "malformed NSEC record"},
		{"no root label", []byte{1, 'a'}, "malformed NSEC record"},
		{"truncated label", []byte{3, 'a', 'b'}, "malformed NSEC next name"},
		{"64-byte label", name(strings.Repeat("a", 64), "example"), "malformed NSEC next name"},
		{"name over 254 bytes", name(long, long, long, long), "malformed NSEC next name"},
		{"dot inside a label", name("a.b", "example"), "with a dot in it"},
	} {
		got, err := nsecNext(c.data)
		if err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: nsecNext = %q, %v; want an error with %q", c.name, got, err, c.err)
		}
	}
	// Followed by the type bitmap, as in a real record.
	data := append(name("WWW", "Example", "test"), 0, 1, 0x40)
	if got, err := nsecNext(data); err != nil || got != "www.example.test" {
		t.Errorf("nsecNext = %q, %v; want www.example.test", got, err)
	}
	// The longest name that fits: 3 x 63-byte labels plus one of 61.
	if got, err := nsecNext(name(long, long, long, strings.Repeat("b", 61))); err != nil || len(got) != 253 {
		t.Errorf("a 253-character name: %d characters, %v; want it accepted", len(got), err)
	}
}

// coveringReply builds a reply to qname with id, the response bit and rcode,
// and an NSEC record from owner to next in the authority section when owner
// is set.
func coveringReply(t testing.TB, id uint16, response bool, rcode dnsmessage.RCode, qname, owner, next string) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: response, RCode: rcode})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(qname + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	if err := b.StartAuthorities(); err != nil {
		t.Fatal(err)
	}
	if owner != "" {
		var data []byte
		for _, l := range strings.Split(next, ".") {
			data = append(append(data, byte(len(l))), l...)
		}
		data = append(data, 0, 0, 1, 0x40) // root, then a bitmap for A
		h := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(owner + "."), Type: typeNSEC, Class: dnsmessage.ClassINET, TTL: 60}
		if err := b.UnknownResource(h, dnsmessage.UnknownResource{Type: typeNSEC, Data: data}); err != nil {
			t.Fatal(err)
		}
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// TestReadCoveringNSECRejects covers #467: a reply that is not the answer to
// the query sent, or that proves nothing, gives no next name.
func TestReadCoveringNSECRejects(t *testing.T) {
	const id, qname = 0x1234, "\x00.example.test"
	nx := dnsmessage.RCodeNameError
	for _, c := range []struct {
		name string
		msg  []byte
		err  string
	}{
		{"wrong ID", coveringReply(t, id+1, true, nx, "x.example.test", "example.test", "api.example.test"), "unexpected message"},
		{"not a response", coveringReply(t, id, false, nx, "x.example.test", "example.test", "api.example.test"), "unexpected message"},
		{"no NSEC", coveringReply(t, id, true, dnsmessage.RCodeSuccess, "x.example.test", "", ""), "no NSEC record covers"},
		{"refused", coveringReply(t, id, true, dnsmessage.RCodeRefused, "x.example.test", "", ""), "answered"},
		{"garbage", []byte{1, 2, 3}, ""},
	} {
		next, err := readCoveringNSEC(c.msg, id, qname)
		if err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: next %q, err %v; want an error with %q", c.name, next, err, c.err)
		}
	}
	msg := coveringReply(t, id, true, nx, "x.example.test", "example.test", "api.example.test")
	if next, err := readCoveringNSEC(msg, id, qname); err != nil || next != "api.example.test" {
		t.Errorf("well-formed reply: next %q, err %v", next, err)
	}
}

// TestWalkNSECTruncated covers #467: a truncated UDP answer is asked again
// over TCP and the walk goes on; when TCP fails, the walk stops with that
// error after the one step.
func TestWalkNSECTruncated(t *testing.T) {
	t.Parallel()
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		if !q.TCP {
			return dnstest.Reply{Truncate: true}
		}
		i, owner := slices.BinarySearchFunc(testChain, q.Name, canonicalCompare)
		if owner {
			return dnstest.Reply{A: []string{"192.0.2.1"}}
		}
		return dnstest.Reply{RCode: 3, NSEC: []dnstest.NSEC{{Owner: testChain[i-1], Next: testChain[i%len(testChain)]}}}
	})
	res := WalkNSEC(context.Background(), srv.Addr, "example.test", WalkOptions{Timeout: 5 * time.Second})
	if want := []string{"a.corp", "api", "corp", "vpn.corp", "www"}; !slices.Equal(res.Names, want) || res.Stop != "" {
		t.Errorf("walk over TCP = %+v, want names %v and no stop", res, want)
	}

	// A UDP server that only truncates, with nothing listening on TCP.
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Truncated: true})
			if msg, err := b.Finish(); err == nil {
				_, _ = pc.WriteTo(msg, addr)
			}
		}
	}()
	res = WalkNSEC(context.Background(), pc.LocalAddr().String(), "example.test", WalkOptions{Timeout: 2 * time.Second})
	// The TCP attempt is a query of its own (#512).
	if res.Stop == "" || res.Queries != 2 || len(res.Names) != 0 {
		t.Errorf("TCP unreachable: walk = %+v, want two queries (UDP, then the TCP attempt), no names and a stop", res)
	}
}

// TestWalkNSECCanceled covers #467: a walk whose context is already done
// sends nothing and says why it stopped.
func TestWalkNSECCanceled(t *testing.T) {
	t.Parallel()
	srv, asked := chainServer(t, testChain, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := WalkNSEC(ctx, srv.Addr, "example.test", WalkOptions{Timeout: 5 * time.Second})
	if res.Stop != context.Canceled.Error() || res.Queries != 0 || len(asked()) != 0 {
		t.Errorf("walk = %+v with %d queries at the server, want Stop %q and none", res, len(asked()), context.Canceled)
	}
}

// TestWalkNSECRetriesDroppedStep covers #482: with Attempts 2, one dropped
// query mid-chain is sent again and the walk lists the whole zone; with one
// attempt the same drop ends it, keeping what it listed.
func TestWalkNSECRetriesDroppedStep(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		attempts int
		stopped  bool
	}{{2, false}, {1, true}} {
		var dropped atomic.Bool
		srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
			if q.Name == "\x00.corp.example.test" && dropped.CompareAndSwap(false, true) {
				return dnstest.Dropped
			}
			i, owner := slices.BinarySearchFunc(testChain, q.Name, canonicalCompare)
			if owner {
				return dnstest.Reply{A: []string{"192.0.2.1"}}
			}
			return dnstest.Reply{RCode: 3, NSEC: []dnstest.NSEC{{Owner: testChain[i-1], Next: testChain[i%len(testChain)]}}}
		})
		res := WalkNSEC(context.Background(), srv.Addr, "example.test", WalkOptions{Timeout: 300 * time.Millisecond, Attempts: c.attempts})
		if stopped := res.Stop != ""; stopped != c.stopped {
			t.Errorf("attempts %d: walk %+v, stopped %v, want %v", c.attempts, res, stopped, c.stopped)
		}
		if !c.stopped && (len(res.Names) != 5 || res.Queries != int64(len(testChain))+1) {
			t.Errorf("attempts %d: walk %+v, want every name and one extra query for the retry", c.attempts, res)
		}
	}
}

// TestWalkNSECResume covers #482: a walk a network failure ended says where
// it stopped, and a later walk goes on from there without asking for the
// chain before it, so the two together list the whole zone. A walk that
// finished, or that a wrong answer ended, has nowhere to resume.
func TestWalkNSECResume(t *testing.T) {
	t.Parallel()
	var dropped atomic.Bool
	var asked atomic.Int64
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		asked.Add(1)
		if q.Name == "\x00.corp.example.test" && dropped.CompareAndSwap(false, true) {
			return dnstest.Dropped
		}
		i, owner := slices.BinarySearchFunc(testChain, q.Name, canonicalCompare)
		if owner {
			return dnstest.Reply{A: []string{"192.0.2.1"}}
		}
		return dnstest.Reply{RCode: 3, NSEC: []dnstest.NSEC{{Owner: testChain[i-1], Next: testChain[i%len(testChain)]}}}
	})
	opts := WalkOptions{Timeout: 300 * time.Millisecond}
	first := WalkNSEC(context.Background(), srv.Addr, "example.test", opts)
	if first.Stop == "" || first.Resume != "corp.example.test" || !slices.Equal(first.Names, []string{"api", "corp"}) {
		t.Fatalf("first walk %+v, want api and corp listed and a resume point at corp", first)
	}
	opts.After = first.Resume
	second := WalkNSEC(context.Background(), srv.Addr, "example.test", opts)
	if second.Stop != "" || second.Resume != "" || !slices.Equal(second.Names, []string{"a.corp", "vpn.corp", "www"}) {
		t.Errorf("resumed walk %+v, want the rest of the chain and no stop", second)
	}
	// Two steps and the dropped one, then the five steps left of the seven.
	if first.Queries != 3 || second.Queries != 5 || asked.Load() != 8 {
		t.Errorf("queries %d then %d (%d reached the server), want 3 then 5: the resumed walk must not start over", first.Queries, second.Queries, asked.Load())
	}

	// A resume point outside the zone is ignored: the walk starts at the apex.
	opts.After = "corp.example.net"
	if full := WalkNSEC(context.Background(), srv.Addr, "example.test", opts); full.Stop != "" || len(full.Names) != 5 {
		t.Errorf("walk after a name outside the zone: %+v, want the whole chain", full)
	}

	// A chain that loops is not a network failure: nothing to resume.
	loop := dnstest.Start(t, func(dnstest.Query) dnstest.Reply {
		return dnstest.Reply{RCode: 3, NSEC: []dnstest.NSEC{{Owner: "example.test", Next: "example.test"}}}
	})
	bad := WalkNSEC(context.Background(), loop.Addr, "other.test", WalkOptions{Timeout: time.Second})
	if bad.Stop == "" || bad.Resume != "" {
		t.Errorf("malformed walk %+v, want a stop and no resume point", bad)
	}
}
