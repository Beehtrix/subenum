package cli

import (
	"regexp"
	"strings"

	"github.com/TMHSDigital/subenum/internal/diff"
	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/scan"
	"github.com/TMHSDigital/subenum/internal/wordlist"
)

// stateLabel is what a saved marker or source label may hold: a takeover
// hint ("dangling:heroku"), an internal-address scope, a source name.
var stateLabel = regexp.MustCompile(`^[a-z0-9][a-z0-9:_-]*$`)

// sanitize drops what a resume state holds that the run it came from could
// not have written: names that are not host names under their target, or
// that -exclude rules out, records of an unknown type or with unprintable
// values, and odd markers. A state file is read back like any other input,
// so it is checked like one. It returns how many entries were dropped.
func (st *resumeState) sanitize(excludes []string) (dropped int) {
	if st == nil {
		return 0
	}
	excluded := scan.Excluder(excludes)
	for i := range st.Targets {
		t := &st.Targets[i]
		target := strings.ToLower(strings.TrimSuffix(t.Domain, "."))
		// A full name under the target, made of host-name labels, in scope.
		full := func(name string) bool {
			rel, ok := strings.CutSuffix(name, "."+target)
			return ok && relOK(rel) && !excluded(name)
		}
		keepNames := func(names []string, ok func(string) bool) []string {
			kept := names[:0]
			for _, n := range names {
				if ok(n) {
					kept = append(kept, n)
				} else {
					dropped++
				}
			}
			return kept
		}
		results := t.Results[:0]
		for _, r := range t.Results {
			if !full(r.Subdomain) {
				dropped++
				continue
			}
			results = append(results, cleanResult(r, &dropped))
		}
		t.Results = results
		keepPending := func(ps []savedPending) []savedPending {
			kept := ps[:0]
			for _, p := range ps {
				if full(p.Name) {
					kept = append(kept, p)
				} else {
					dropped++
				}
			}
			return kept
		}
		t.Pending = keepPending(t.Pending)
		if t.Permute != nil {
			t.Permute.Pending = keepPending(t.Permute.Pending)
			t.Permute.Stats.Inconclusive = keepNames(t.Permute.Stats.Inconclusive, full)
		}
		t.Stats.Inconclusive = keepNames(t.Stats.Inconclusive, full)
		t.CT = keepNames(t.CT, relOK)
		t.AXFR = keepNames(t.AXFR, relOK)
		t.NSEC = keepNames(t.NSEC, relOK)
		t.NSECLate = keepNames(t.NSECLate, relOK)
		// A resume point is a name of the chain under the target; the walk
		// asks the name server about the name after it.
		if rel, ok := strings.CutSuffix(t.NSECResume, "."+t.Domain); t.NSECResume != "" && (!ok || !printable(rel)) {
			t.NSECResume = ""
			dropped++
		}
		for src, names := range t.Sources {
			if !stateLabel.MatchString(src) {
				delete(t.Sources, src)
				dropped++
				continue
			}
			t.Sources[src] = keepNames(names, relOK)
		}
		t.AXFRServers = keepNames(t.AXFRServers, relOK) // host names
		if t.Denial != "" && !stateLabel.MatchString(t.Denial) {
			t.Denial = ""
			dropped++
		}
		if t.NSECStop != "" && !printable(t.NSECStop) {
			t.NSECStop = ""
			dropped++
		}
	}
	return dropped
}

// relOK reports whether rel is a name relative to a target that the scan
// could have produced: every label a normalized wordlist entry would be.
func relOK(rel string) bool {
	if rel == "" {
		return false
	}
	norm, ok := wordlist.Normalize(rel)
	return ok && norm == rel
}

// printable reports whether s is printable text, as a stop reason is.
func printable(s string) bool {
	return diff.ValidRecord(dns.Record{Type: "TXT", Value: s})
}

// cleanResult drops a restored result's records that are not valid, and
// markers and source labels that are not plain labels.
func cleanResult(r output.Result, dropped *int) output.Result {
	records := r.Records[:0]
	for _, rec := range r.Records {
		if diff.ValidRecord(rec) {
			records = append(records, rec)
		} else {
			*dropped++
		}
	}
	r.Records = records
	if r.Takeover != "" && !stateLabel.MatchString(r.Takeover) {
		r.Takeover = ""
		*dropped++
	}
	if r.Internal != "" && !stateLabel.MatchString(r.Internal) {
		r.Internal = ""
		*dropped++
	}
	sources := r.Sources[:0]
	for _, s := range r.Sources {
		if stateLabel.MatchString(s) {
			sources = append(sources, s)
		} else {
			*dropped++
		}
	}
	r.Sources = sources
	switch r.Change {
	case "", "added", "removed", "changed":
	default:
		r.Change = ""
		*dropped++
	}
	previous := r.PreviousRecords[:0]
	for _, rec := range r.PreviousRecords {
		if diff.ValidRecord(rec) {
			previous = append(previous, rec)
		} else {
			*dropped++
		}
	}
	r.PreviousRecords = previous
	return r
}
