package cli

import (
	"context"
	"slices"
	"time"

	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/ptrpass"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// ptrResult is a target's -ptr pass (#436): the PTR lookups of the public
// addresses found, and the scan of the names under the target they gave.
type ptrResult struct {
	addresses  int   // addresses looked up
	failed     int   // of those, the ones whose lookup failed (#504)
	queries    int64 // PTR queries sent, retries included
	candidates int   // names the answers gave that were tested
	expired    bool  // -max-duration ran out before every address was looked up
	// pass is the scan of the candidates; zero when there were none.
	pass targetResult
}

// unfinished reports whether the pass stopped with addresses or names left,
// on -max-duration or a reliability abort.
func (p *ptrResult) unfinished() bool {
	return p.expired || p.pass.unfinished()
}

// ptrHit reports whether a result is one the -ptr pass found.
func ptrHit(r output.Result) bool {
	return slices.Equal(r.Sources, candidates.FromPTR)
}

// ptrAddresses returns the unique public A and AAAA values of results,
// sorted, without the wildcard fingerprint's (ptrpass.Addresses).
func ptrAddresses(results []output.Result, fingerprints ...[]dns.Record) []string {
	records := make([][]dns.Record, len(results))
	for i, r := range results {
		records[i] = r.Records
	}
	return ptrpass.Addresses(records, fingerprints...)
}

// lookupPTRs asks for the PTR records of addrs: up to -t at a time, paced
// by -rate (and -rate-per-resolver through the -r pool), at most
// -max-queries addresses, none past -max-duration, and none whose reverse
// name -exclude rules out.
func lookupPTRs(ctx context.Context, s *session, addrs []string) ptrpass.Lookups {
	return ptrpass.Lookup(ctx, addrs, ptrpass.Options{
		Resolver:    s.f.dnsServer,
		Timeout:     time.Duration(s.f.timeoutMs) * time.Millisecond,
		Rate:        s.f.rate,
		Concurrency: s.f.concurrency,
		MaxQueries:  s.f.maxQueries,
		Deadline:    s.in.deadline,
		Exclude:     s.in.excludes,
		Pool:        s.in.pool,
		Attempts:    s.in.maxAttempts,
	})
}

// ptrCandidates returns the names under target, relative to it, that are in
// scope, not candidates of the main pass (entries and extra: already
// tested) and not found already.
func ptrCandidates(target string, names, entries, extra []string, found []output.Result, excludes []string) []string {
	have := make([]string, len(found))
	for i, r := range found {
		have[i] = r.Subdomain
	}
	return ptrpass.Candidates(target, names, entries, extra, have, excludes)
}

// runPTRPass is the -ptr pass of a target (#436): after the main pass and
// any -permute pass, it looks up the PTR records of the public addresses
// found, and scans the names under the target they give as a flat pass, so
// a stale PTR record is not reported, and the results carry sources ["ptr"].
// The scan is fully guarded (preflight, wildcard filtering, -rate,
// -max-duration, -exclude) and tests what the passes before it left of
// -max-queries: spent is the names they tested (#478). The lookups are not
// names tested; they are capped at -max-queries addresses on their own, as
// the library's are. A resumed run does the pass again: its lookups are
// few, and names it already found are not reported twice.
func runPTRPass(ctx context.Context, s *session, target string, spent int64, entries, extra []string, wildcard *scan.WildcardCheck, fingerprints ...[]dns.Record) *ptrResult {
	out := s.out
	res := &ptrResult{}
	if s.f.testMode {
		return res
	}
	addrs := ptrAddresses(s.cur.log.results(), fingerprints...)
	if len(addrs) == 0 {
		out.Info("PTR pass for %s: no public addresses to look up", target)
		return res
	}
	lk := lookupPTRs(ctx, s, addrs)
	res.addresses, res.queries, res.expired, res.failed = lk.Asked, lk.Queries, lk.Expired, lk.Failed
	if lk.Failed > 0 {
		out.Info("Warning: PTR pass for %s: %s", target, ptrpass.FailedNote(int64(lk.Failed), int64(lk.Asked)))
	}
	if lk.Excluded > 0 {
		out.Info("PTR pass for %s: skipped %d addresses whose reverse names -exclude rules out", target, lk.Excluded)
	}
	if lk.Capped > 0 {
		out.Info("PTR pass for %s: the -max-queries budget of %d left %d addresses unasked", target, s.f.maxQueries, lk.Capped)
	}
	if lk.Expired {
		out.Info("PTR pass for %s: -max-duration ran out after %d of %d addresses", target, lk.Asked, len(addrs))
	}
	if ctx.Err() != nil {
		return res
	}
	cands := ptrCandidates(target, lk.Names, entries, extra, s.cur.log.results(), s.in.excludes)
	res.candidates = len(cands)
	out.Info("PTR pass for %s: %d addresses gave %d names, %d of them new under the target", target, lk.Asked, len(lk.Names), len(cands))
	if len(cands) == 0 {
		return res
	}
	left, ok := remainingBudget(s.f.maxQueries, spent)
	if !ok {
		out.Info("PTR pass for %s: the -max-queries budget of %d was spent by the scan; %d names the PTR records gave were not tested", target, s.f.maxQueries, len(cands))
		res.pass = untestedPass(len(cands))
		return res
	}
	var refound refoundCount
	res.pass, refound = s.runPass(ctx, scanPass{domain: target, entries: cands, maxQueries: left, flat: true, wildcard: wildcard}, s.emitPTR)
	if refound.names > 0 && res.pass.done {
		res.pass.final = withoutRefound(res.pass.final, refound)
	}
	return res
}
