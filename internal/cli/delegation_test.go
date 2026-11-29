package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestE2ELabDanglingDelegation covers #406 on the built-in Lab 9: legacy's
// every name server is gone, so the lab's resolver answers SERVFAIL for it;
// under -type NS the zone's own server is asked for the delegation, and
// legacy is flagged dangling-ns, with the check in the run-quality report.
// staging, whose name server answers, is not flagged; without NS in -type,
// legacy stays inconclusive and nothing is asked.
func TestE2ELabDanglingDelegation(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "w.txt", "www\nlegacy\nstaging\n")
	stats := filepath.Join(t.TempDir(), "run.json")
	args := append([]string{"-simulate-zone", "lab9", "-w", wl, "-format", "jsonl", "-progress=false", "-rate", "200", "-stats", stats}, labTimingArgs...)
	code, out := runCLIMerged(t, append(args, "-type", "A,NS", "lab.example")...)
	got := seenResults(t, lastJSONLines(out))
	if code != exitOK || got["legacy.lab.example"].Takeover != "dangling-ns" {
		t.Fatalf("exit %d, results %v, want legacy flagged dangling-ns\n%s", code, got, out)
	}
	if recs := got["legacy.lab.example"].Records; len(recs) != 2 || recs[0].Value != "ns1.legacy-dns.example" {
		t.Errorf("legacy records = %v, want its two gone name servers", recs)
	}
	if r, ok := got["staging.lab.example"]; !ok || r.Takeover != "" {
		t.Errorf("staging = %+v (found %v), want reported without a hint", r, ok)
	}
	tg := axfrSummary(t, stats).Targets[0]
	if tg.ParentChecks != 1 || tg.ParentQueries != 1 || tg.Takeover != 1 || tg.Outcomes.Other != 0 {
		t.Errorf("report: parent_checks %d, parent_queries %d, takeover %d, other %d; want 1, 1, 1, 0", tg.ParentChecks, tg.ParentQueries, tg.Takeover, tg.Outcomes.Other)
	}

	code, out = runCLIMerged(t, append(args, "lab.example")...)
	got = seenResults(t, lastJSONLines(out))
	if _, ok := got["legacy.lab.example"]; code != exitOK || ok {
		t.Errorf("without NS: exit %d, results %v, want legacy not reported\n%s", code, got, out)
	}
	if tg := axfrSummary(t, stats).Targets[0]; tg.ParentChecks != 0 || tg.Outcomes.Other != 1 || strings.Contains(out, "parent_checks") {
		t.Errorf("without NS: parent_checks %d, other %d; want 0 and 1", tg.ParentChecks, tg.Outcomes.Other)
	}
}

// TestE2ELabDanglingCNAME covers #450 on the built-in Lab 10: with CNAME in
// -type, shop and docs point at deleted apps on known providers and are
// flagged dangling:<provider>, old points at a gone host on no provider and
// is plain dangling, and blog, whose target exists, has no hint. Without
// CNAME the three dangling names end NXDOMAIN and are not reported.
func TestE2ELabDanglingCNAME(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "w.txt", "www\nblog\nshop\ndocs\nold\n")
	stats := filepath.Join(t.TempDir(), "run.json")
	args := append([]string{"-simulate-zone", "lab10", "-w", wl, "-format", "jsonl", "-progress=false", "-rate", "200", "-stats", stats}, labTimingArgs...)
	code, out := runCLIMerged(t, append(args, "-type", "A,CNAME", "lab.example")...)
	got := seenResults(t, lastJSONLines(out))
	want := map[string]string{
		"shop.lab.example": "dangling:heroku",
		"docs.lab.example": "dangling:github-pages",
		"old.lab.example":  "dangling",
		"blog.lab.example": "",
		"www.lab.example":  "",
	}
	for name, hint := range want {
		if r, ok := got[name]; !ok || r.Takeover != hint {
			t.Errorf("%s = %+v (found %v), want takeover_candidate %q", name, r, ok, hint)
		}
	}
	if code != exitOK || len(got) != len(want) {
		t.Fatalf("exit %d, %d results, want %d\n%s", code, len(got), len(want), out)
	}
	if tg := axfrSummary(t, stats).Targets[0]; tg.Takeover != 3 {
		t.Errorf("report: takeover_candidates %d, want 3", tg.Takeover)
	}

	code, out = runCLIMerged(t, append(args, "lab.example")...)
	got = seenResults(t, lastJSONLines(out))
	for _, name := range []string{"shop.lab.example", "docs.lab.example", "old.lab.example"} {
		if _, ok := got[name]; ok {
			t.Errorf("without CNAME: %s reported, want it NXDOMAIN", name)
		}
	}
	if _, ok := got["blog.lab.example"]; code != exitOK || !ok {
		t.Errorf("without CNAME: exit %d, blog reported %v, want it found through its alias", code, ok)
	}
}

// TestE2ELabSRV covers #451 on the built-in Lab 11: -srv finds the three SRV
// services a host-name wordlist misses, labelled srv, and flags the
// autodiscover record whose target is gone as dangling-srv.
func TestE2ELabSRV(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "w.txt", "www\n")
	args := append([]string{"-simulate-zone", "lab11", "-w", wl, "-type", "A,SRV", "-format", "jsonl", "-progress=false", "-rate", "200"}, labTimingArgs...)
	code, out := runCLIMerged(t, append(args, "-srv", "lab.example")...)
	got := seenResults(t, lastJSONLines(out))
	want := map[string]string{
		"_sip._tcp.lab.example":          "",
		"_ldap._tcp.lab.example":         "",
		"_autodiscover._tcp.lab.example": "dangling-srv",
	}
	for name, hint := range want {
		r, ok := got[name]
		if !ok || r.Takeover != hint || strings.Join(r.Sources, ",") != "srv" {
			t.Errorf("%s = %+v (found %v), want sources [srv] and takeover_candidate %q", name, r, ok, hint)
		}
	}
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}

	code, out = runCLIMerged(t, append(args, "lab.example")...)
	got = seenResults(t, lastJSONLines(out))
	if _, ok := got["_sip._tcp.lab.example"]; code != exitOK || ok || len(got) != 1 {
		t.Errorf("without -srv: exit %d, results %v, want www alone", code, got)
	}
}
