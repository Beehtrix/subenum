// Package ptrpass is the reverse-lookup half of a PTR pass (#436), shared by
// the command line, the library and through it the MCP server (#476): which
// addresses to look up, the PTR lookups themselves, and which of the names
// they give are new candidates under the target. The caller scans those
// candidates like any others, so a stale PTR record is never reported.
package ptrpass

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/scan"
	"github.com/TMHSDigital/subenum/internal/wordlist"
)

// Addresses returns the unique public A and AAAA values of the found names'
// records, sorted. Loopback, private, link-local, unspecified and CGNAT
// addresses (internal_address, #218) are left out, as are the wildcard
// fingerprints': their PTR records belong to no name the scan found.
func Addresses(found [][]dns.Record, fingerprints ...[]dns.Record) []string {
	skip := map[string]bool{}
	for _, fp := range fingerprints {
		for _, r := range fp {
			skip[r.Value] = true
		}
	}
	set := map[netip.Addr]bool{}
	for _, records := range found {
		for _, r := range records {
			if r.Type != "A" && r.Type != "AAAA" {
				continue
			}
			a, err := netip.ParseAddr(r.Value)
			if err != nil || skip[r.Value] || dns.AddressScope(r.Value) != "" || a.Unmap().IsMulticast() {
				continue
			}
			set[a.Unmap()] = true
		}
	}
	out := make([]netip.Addr, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	addrs := make([]string, len(out))
	for i, a := range out {
		addrs[i] = a.String()
	}
	return addrs
}

// Options bound the PTR lookups with the scan's own settings.
type Options struct {
	Resolver    string        // the scan's DNS server
	Timeout     time.Duration // of one lookup
	Rate        int           // queries per second; 0 is unlimited
	Concurrency int           // lookups at once
	MaxQueries  int           // the most addresses to ask; 0 is unlimited
	Deadline    time.Time     // no lookup starts after it; zero for none
	Exclude     []string      // reverse names in scope of these are not asked
	Pool        *dns.Pool     // the scan's resolver pool, or nil
}

// Lookups is what Lookup got: every name the answers gave, and how the
// lookups went.
type Lookups struct {
	Names    []string // sorted
	Asked    int      // addresses looked up
	Queries  int64    // PTR queries sent, retries included
	Excluded int      // addresses whose reverse name Exclude rules out
	Capped   int      // addresses left out by MaxQueries
	Expired  bool     // Deadline passed first
}

// Lookup asks for the PTR records of addrs: up to Concurrency at a time,
// paced by Rate (and the pool's per-resolver rate), at most MaxQueries
// addresses, none past Deadline, and none whose reverse name Exclude rules
// out.
func Lookup(ctx context.Context, addrs []string, o Options) Lookups {
	var res Lookups
	excluded := scan.Excluder(o.Exclude)
	todo := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if rev, err := dns.ReverseName(a); err != nil || excluded(rev) {
			res.Excluded++
			continue
		}
		todo = append(todo, a)
	}
	if m := o.MaxQueries; m > 0 && len(todo) > m {
		res.Capped = len(todo) - m
		todo = todo[:m]
	}
	l := dns.Lookup{Resolver: dns.NewResolver(o.Timeout, o.Resolver), Timeout: o.Timeout}
	defer dns.CloseIdleConnections(l.Resolver)
	var sent atomic.Int64
	ctx = dns.WithQueryCounter(dns.WithLimiter(ctx, dns.NewRateLimiter(o.Rate)), &sent)

	var (
		mu      sync.Mutex
		names   = map[string]bool{}
		asked   atomic.Int64
		expired atomic.Bool
		wg      sync.WaitGroup
	)
	next := make(chan string)
	for range max(min(o.Concurrency, len(todo)), 1) {
		wg.Go(func() {
			for a := range next {
				if !o.Deadline.IsZero() && !time.Now().Before(o.Deadline) {
					expired.Store(true)
					continue
				}
				if ctx.Err() != nil {
					continue
				}
				asked.Add(1)
				var got []string
				if o.Pool != nil {
					got, _ = o.Pool.LookupPTR(ctx, l, a)
				} else {
					got, _ = l.LookupPTR(ctx, a)
				}
				mu.Lock()
				for _, n := range got {
					names[n] = true
				}
				mu.Unlock()
			}
		})
	}
	for _, a := range todo {
		next <- a
	}
	close(next)
	wg.Wait()
	for n := range names {
		res.Names = append(res.Names, n)
	}
	slices.Sort(res.Names)
	res.Asked, res.Queries, res.Expired = int(asked.Load()), sent.Load(), expired.Load()
	return res
}

// Candidates returns the names under target, relative to it, that are in
// scope, not candidates of the earlier passes (entries and extra: already
// tested) and not found already (found holds full names).
func Candidates(target string, names, entries, extra, found, excludes []string) []string {
	have := make(map[string]bool, len(found))
	for _, n := range found {
		have[strings.ToLower(n)] = true
	}
	excluded := scan.Excluder(excludes)
	var rel []string
	for _, n := range names {
		r, ok := strings.CutSuffix(n, "."+target)
		if !ok || r == "" || have[n] || excluded(n) {
			continue
		}
		rel = append(rel, r)
	}
	built, _, _ := wordlist.Build(rel, target)
	return wordlist.NotIn(wordlist.NotIn(built, entries), extra)
}
