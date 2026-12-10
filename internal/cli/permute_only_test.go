package cli

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/dnstest"
	"github.com/TMHSDigital/subenum/internal/permute"
	"golang.org/x/net/dns/dnsmessage"
)

// TestE2EPermuteOnly covers #376: -permute-only skips the wordlist scan and
// tests only the permutations of the -seeds names, with the -permute-w words
// in place of the built-in list.
func TestE2EPermuteOnly(t *testing.T) {
	t.Parallel()
	zone := map[string]bool{"api-k8s.example.com": true, "www.example.com": true}
	var mu sync.Mutex
	asked := map[string]bool{}
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		mu.Lock()
		asked[q.Name] = true
		mu.Unlock()
		if !zone[q.Name] {
			return dnstest.NXDomain
		}
		if q.Type == dnsmessage.TypeA {
			return dnstest.Reply{A: []string{"192.0.2.10"}}
		}
		return dnstest.Reply{}
	})
	seeds := writeFile(t, "seeds.txt", "api.example.com\nother.test\n")
	words := writeFile(t, "words.txt", "k8s\n# a comment\neu1\n")
	code, out := runCLI(t, "", append(localArgs("-dns-server", srv.Addr, "-type", "A", "-progress=false", "-format", "jsonl",
		"-permute-only", "-seeds", seeds, "-permute-w", words), "example.com")...)
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	results, summary := jsonlRecords(t, out)
	if len(results) != 1 || results[0].Subdomain != "api-k8s.example.com" || !results[0].Permutation {
		t.Errorf("results = %+v, want only the permutation api-k8s.example.com", results)
	}
	// api with two words: three forms each, and three numbered variants.
	want := permute.PerSeedFor([]string{"k8s", "eu1"})
	if p := summary.Targets[0].Permutation; p == nil || p.Seeds != 1 || p.Candidates != want || p.Processed != int64(want) {
		t.Errorf("permutation summary = %+v, want 1 seed and %d candidates processed", p, want)
	}
	if tg := summary.Targets[0]; tg.Processed != 0 || !strings.HasPrefix(tg.Reason, "permutation pass: ") {
		t.Errorf("target processed %d with reason %q; want no main pass and the permutation pass's reason", tg.Processed, tg.Reason)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, name := range []string{"www.example.com", "mail.example.com", "api-dev.example.com"} {
		if asked[name] {
			t.Errorf("%s was queried: not a -permute-w permutation of a seed", name)
		}
	}
}

// TestPermuteOnlyFlagChecks covers #376: -permute-only needs -seeds and
// refuses every flag that feeds the main pass it skips.
func TestPermuteOnlyFlagChecks(t *testing.T) {
	t.Parallel()
	seeds := writeFile(t, "seeds.txt", "api.example.com\n")
	wl := writeFile(t, "wl.txt", "www\n")
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no -seeds", []string{"-permute-only"}, "-permute-only needs -seeds"},
		{"-w", []string{"-permute-only", "-seeds", seeds, "-w", wl}, "cannot be used with -w"},
		{"-hosts", []string{"-permute-only", "-seeds", seeds, "-hosts", wl}, "cannot be used with -hosts"},
		{"-recursive", []string{"-permute-only", "-seeds", seeds, "-recursive"}, "cannot be used with -recursive"},
		{"-recursive-w", []string{"-permute-only", "-seeds", seeds, "-recursive", "-depth", "2", "-recursive-w", wl}, "cannot be used with -recursive"},
		{"-ct", []string{"-permute-only", "-seeds", seeds, "-ct"}, "cannot be used with -ct"},
		{"-srv", []string{"-permute-only", "-seeds", seeds, "-srv", "-type", "SRV"}, "cannot be used with -srv"},
	} {
		args := append(append([]string{"-simulate"}, tc.args...), "example.com")
		if code, out := runCLIMerged(t, args...); code == exitOK || !strings.Contains(out, tc.want) {
			t.Errorf("%s: exit %d, want a failure saying %q\n%s", tc.name, code, tc.want, out)
		}
	}
	// -recursive-w alone is refused as well, before its own -recursive check.
	if code, out := runCLIMerged(t, "-simulate", "-permute-only", "-seeds", seeds, "-recursive-w", wl, "example.com"); code == exitOK || !strings.Contains(out, "-recursive-w") {
		t.Errorf("-recursive-w: exit %d\n%s", code, out)
	}
}

// TestPermuteWordsFlagChecks covers #376: -permute-w needs a permute pass,
// reads standard input once, and must have a valid word.
func TestPermuteWordsFlagChecks(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "wl.txt", "www\n")
	bad := writeFile(t, "bad.txt", "bad_word!\n# only a comment\n")
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no -permute", []string{"-simulate", "-w", wl, "-permute-w", wl, "example.com"}, "-permute-w needs -permute"},
		{"stdin twice", []string{"-simulate", "-permute", "-w", wl, "-permute-w", "-", "-permute-w", "-", "example.com"}, "standard input"},
		{"stdin with -w", []string{"-simulate", "-permute", "-w", "-", "-permute-w", "-", "example.com"}, "standard input"},
		{"no valid entries", []string{"-simulate", "-permute", "-w", wl, "-permute-w", bad, "example.com"}, "has no valid entries"},
		{"missing file", []string{"-simulate", "-permute", "-w", wl, "-permute-w", wl + ".missing", "example.com"}, "reading -permute-w file"},
	} {
		if code, out := runCLIMerged(t, tc.args...); code == exitOK || !strings.Contains(out, tc.want) {
			t.Errorf("%s: exit %d, want a failure saying %q\n%s", tc.name, code, tc.want, out)
		}
	}
}

// TestE2EPermuteWords covers #376: with -permute-w, a -permute pass after a
// main scan combines the found names with those words only, and stdin works.
func TestE2EPermuteWords(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "wl.txt", "api\nwww\n")
	args := []string{"-simulate", "-seed", "5", "-hit-rate", "100", "-progress=false", "-format", "jsonl", "-permute", "-w", wl, "-permute-w", "-", "example.com"}
	code, out := runCLI(t, "k8s\n", args...)
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	results, summary := jsonlRecords(t, out)
	want, _, _ := candidates.Permutations("example.com", []string{"k8s"}, []string{"api", "www"}, []string{"api", "www"})
	if p := summary.Targets[0].Permutation; p == nil || p.Candidates != len(want) {
		t.Fatalf("permutation summary = %+v, want %d candidates", p, len(want))
	}
	built := map[string]bool{}
	for _, c := range want {
		built[c+".example.com"] = true
	}
	for _, r := range results {
		if r.Permutation && !built[r.Subdomain] {
			t.Errorf("permutation %s is not built from -permute-w", r.Subdomain)
		}
	}
}

// TestPermuteWordsDefaults covers #376: -permute-w can come from the config
// file or SUBENUM_PERMUTE_W, is repeatable, and a command-line value
// replaces those defaults.
func TestPermuteWordsDefaults(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, []byte(`{"permute-w": ["c1.txt", "c2.txt"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		env  map[string]string
		args []string
		want []string
	}{
		{"config", nil, nil, []string{"c1.txt", "c2.txt"}},
		{"env beats config", map[string]string{"SUBENUM_PERMUTE_W": "e1.txt,e2.txt"}, nil, []string{"e1.txt", "e2.txt"}},
		{"flags beat env", map[string]string{"SUBENUM_PERMUTE_W": "e1.txt"}, []string{"-permute-w", "a.txt", "-permute-w", "b.txt"}, []string{"a.txt", "b.txt"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &defaultsLoader{path: cfg, getenv: func(k string) string { return tc.env[k] }}
			f, _, _, err := parseFlagsWith(append(tc.args, "example.com"), d.apply, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(f.permuteWords.paths, tc.want) {
				t.Errorf("permute-w = %q, want %q", f.permuteWords.paths, tc.want)
			}
		})
	}
	// A default needs no -permute: it applies to the runs that have one.
	words := writeFile(t, "words.txt", "k8s\n")
	t.Setenv("SUBENUM_PERMUTE_W", words)
	if code, out := runCLIMerged(t, "-simulate", "-w", writeFile(t, "wl.txt", "www\n"), "example.com"); code != exitOK {
		t.Errorf("SUBENUM_PERMUTE_W without -permute: exit %d\n%s", code, out)
	}
}

// TestDryRunPermuteOnly covers #376: under -permute-only the dry run counts
// the permutation candidates, which are known without a scan, and -permute-w
// changes the per-name bound of a -permute pass.
func TestDryRunPermuteOnly(t *testing.T) {
	t.Parallel()
	seeds := writeFile(t, "seeds.txt", "api.example.com\nwww.example.com\nother.test\n")
	words := writeFile(t, "words.txt", "k8s\neu1\n")
	code, out := runCLIMerged(t, "-dry-run", "-simulate", "-permute-only", "-seeds", seeds, "-permute-w", words, "-exclude", "api-k8s.example.com", "example.com")
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	perms, _, _ := candidates.Permutations("example.com", []string{"k8s", "eu1"}, nil, []string{"api", "www"})
	if want := fmt.Sprintf("candidates  %d (0 duplicates removed, 0 invalid skipped, 1 excluded)", len(perms)-1); !strings.Contains(out, want) {
		t.Errorf("dry run does not count the permutations (want %q):\n%s", want, out)
	}
	if strings.Contains(out, "the -permute pass") {
		t.Errorf("a counted -permute-only pass is still listed as not included:\n%s", out)
	}
	_, out = runCLIMerged(t, "-dry-run", "-simulate", "-permute", "-seeds", seeds, "-permute-w", words, "-w", writeFile(t, "wl.txt", "www\n"), "example.com")
	if want := fmt.Sprintf("up to %d candidates per name", permute.PerSeedFor([]string{"k8s", "eu1"})); !strings.Contains(out, want) {
		t.Errorf("dry run without -permute-only: want %q\n%s", want, out)
	}
}

// TestE2EResumePermuteOnly covers #376: a -permute-only run resumes in its
// pass, and gives the uninterrupted run's results.
func TestE2EResumePermuteOnly(t *testing.T) {
	t.Parallel()
	seedsFile := writeFile(t, "seeds.txt", "api.example.com\nshop.example.com\n")
	words := writeFile(t, "words.txt", "k8s\neu1\nlegacy\n")
	args := []string{"-simulate", "-seed", "11", "-hit-rate", "40", "-progress=false", "-format", "jsonl", "-permute-only", "-seeds", seedsFile, "-permute-w", words, "example.com"}
	code, ref := runCLI(t, "", args...)
	if code != exitOK {
		t.Fatalf("reference run: exit %d", code)
	}
	refResults, _ := jsonlRecords(t, ref)
	if len(refResults) == 0 {
		t.Fatal("reference run found nothing; adjust the seed")
	}
	want := resultNames(refResults)

	// Interrupted before the pass reported anything.
	path := writeState(t, resumeState{Args: args, Targets: []resumeTarget{{Domain: "example.com"}}})
	if code, out := runCLI(t, "", "-resume", path); code != exitOK {
		t.Fatalf("resume before the pass: exit %d", code)
	} else if got, _ := jsonlRecords(t, out); !maps.Equal(resultNames(got), want) {
		t.Errorf("resume before the pass: %d names, want %d", len(got), len(want))
	}

	// Interrupted halfway through the pass.
	perms, _, _ := candidates.Permutations("example.com", []string{"k8s", "eu1", "legacy"}, nil, []string{"api", "shop"})
	half := len(perms) / 2
	before := map[string]bool{}
	for _, c := range perms[:half] {
		before[c+".example.com"] = true
	}
	partial := resumeTarget{Domain: "example.com", MainDone: true, Permute: &resumePass{RootDone: half, Processed: int64(half)}}
	for _, r := range refResults {
		if before[r.Subdomain] {
			partial.Results = append(partial.Results, r)
		}
	}
	path = writeState(t, resumeState{Args: args, Targets: []resumeTarget{partial}})
	code, out := runCLI(t, "", "-resume", path)
	if code != exitOK {
		t.Fatalf("resume in the pass: exit %d", code)
	}
	got, summary := jsonlRecords(t, out)
	if !maps.Equal(resultNames(got), want) {
		t.Errorf("resume in the pass: %d names, want %d", len(got), len(want))
	}
	if p := summary.Targets[0].Permutation; p == nil || p.Found != len(refResults) || p.Candidates != len(perms) {
		t.Errorf("permutation summary %+v, want %d found of %d candidates", p, len(refResults), len(perms))
	}
}

// TestE2EResumeRefusesChangedPermuteWords covers #376: a -permute-w file
// that changed since the interrupt refuses to resume, since the pass's saved
// position indexes candidates built from it.
func TestE2EResumeRefusesChangedPermuteWords(t *testing.T) {
	t.Parallel()
	seeds := writeFile(t, "seeds.txt", "api.example.com\n")
	words := writeFile(t, "words.txt", "k8s\n")
	args := []string{"-simulate", "-seed", "3", "-progress=false", "-permute-only", "-seeds", seeds, "-permute-w", words, "example.com"}
	digests, err := inputDigests(cliFlags{seedsFile: seeds})
	if err != nil {
		t.Fatal(err)
	}
	digests[words] = "digest-of-the-old-file"
	path := writeState(t, resumeState{Args: args, Inputs: digests, Targets: []resumeTarget{{Domain: "example.com"}}})
	if code, out := runCLIMerged(t, "-resume", path); code != exitFailure || !strings.Contains(out, words+" changed since the stopped run") {
		t.Errorf("exit %d, want a refusal naming %s\n%s", code, words, out)
	}
}
