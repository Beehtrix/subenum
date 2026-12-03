package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/subenum/internal/output"
)

func TestE2EExpiredMainPassDefersPermutation(t *testing.T) {
	t.Parallel()
	words := writeFile(t, "words.txt", "www\nmail\nweb\n")
	seeds := writeFile(t, "seeds.txt", "api.example.com\n")
	state := filepath.Join(t.TempDir(), "state.json")
	// One worker at 10 names/s cannot reach the third name before the budget
	// expires, even with coarse clock resolution: its second lookup may
	// finish in flight, but the third must be skipped. An explicit seed also
	// makes the old gate build a second pass if no main-pass name resolves.
	code, stdout, stderr := runCLIStreams(t, "-simulate", "-seed", "7", "-hit-rate", "100",
		"-permute", "-w", words, "-seeds", seeds, "-format", "jsonl", "-progress=false",
		"-t", "1", "-rate", "10", "-max-duration", "1ms", "-state", state, "example.com")
	if code != exitOK {
		t.Fatalf("budget stop: exit %d\n%s", code, stderr)
	}
	_, summary := jsonlRecords(t, stdout)
	if len(summary.Targets) != 1 || summary.Targets[0].StoppedBy != "duration" {
		t.Fatalf("expected a duration stop, got %+v", summary)
	}
	if summary.Targets[0].Permutation != nil || strings.Contains(stderr, "Permutation pass for") {
		t.Errorf("expired main pass started permutation: %+v\n%s", summary.Targets[0].Permutation, stderr)
	}
	data, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	var saved resumeState
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved.Targets) != 1 || saved.Targets[0].Done || saved.Targets[0].Permute != nil {
		t.Errorf("state should leave the permutation pass unstarted: %+v", saved.Targets)
	}

	// The deferred pass must still run after resuming the main pass.
	code, stdout, stderr = runCLIStreams(t, "-resume", state, "-max-duration", "0", "-rate", "0")
	if code != exitOK {
		t.Fatalf("resume: exit %d\n%s", code, stderr)
	}
	_, summary = jsonlRecords(t, stdout)
	if len(summary.Targets) != 1 || summary.Targets[0].Permutation == nil || summary.Targets[0].Permutation.Found == 0 || summary.Verdict != "complete" {
		t.Errorf("resumed scan did not finish the deferred pass: %+v", summary)
	}
}

// TestE2EMaxQueriesIsOneBudgetPerTarget covers #478: -max-queries is the
// most names a target's passes test between them, not a cap each pass gets
// in full. The permutation pass tests what the main pass left, and when
// nothing is left its candidates are counted as skipped by the cap.
func TestE2EMaxQueriesIsOneBudgetPerTarget(t *testing.T) {
	t.Parallel()
	words := writeFile(t, "words.txt", "www\nmail\nweb\n")
	run := func(maxQueries string) (output.TargetSummary, string) {
		t.Helper()
		code, stdout, stderr := runCLIStreams(t, "-simulate", "-seed", "7", "-hit-rate", "100",
			"-permute", "-w", words, "-format", "jsonl", "-progress=false", "-max-queries", maxQueries, "example.com")
		if code != exitOK {
			t.Fatalf("-max-queries %s: exit %d\n%s", maxQueries, code, stderr)
		}
		_, summary := jsonlRecords(t, stdout)
		if len(summary.Targets) != 1 || summary.Targets[0].Permutation == nil {
			t.Fatalf("-max-queries %s: want one target with a permutation pass, got %+v", maxQueries, summary)
		}
		return summary.Targets[0], stderr
	}

	ts, _ := run("5")
	if p := ts.Permutation; ts.Processed != 3 || p.Processed != 2 || int64(p.Candidates) <= p.Processed {
		t.Errorf("-max-queries 5: main pass tested %d and the permutation pass %d of %d; want 3 and 2, 5 in all",
			ts.Processed, p.Processed, p.Candidates)
	}
	if ts.Verdict != "degraded" || !strings.Contains(ts.Reason, "permutation pass: -max-queries reached") {
		t.Errorf("-max-queries 5: verdict %q (%s), want degraded by the capped permutation pass", ts.Verdict, ts.Reason)
	}

	ts, stderr := run("3")
	if p := ts.Permutation; ts.Processed != 3 || p.Processed != 0 || p.Candidates == 0 {
		t.Errorf("-max-queries 3: main pass tested %d and the permutation pass %d of %d; want 3 and 0",
			ts.Processed, p.Processed, p.Candidates)
	}
	if !strings.Contains(stderr, "the -max-queries budget of 3 was spent by the scan") {
		t.Errorf("-max-queries 3: want the untested permutation pass named:\n%s", stderr)
	}
	if ts.Verdict != "degraded" || !strings.Contains(ts.Reason, "candidates not tested") {
		t.Errorf("-max-queries 3: verdict %q (%s), want degraded: no candidate was tested", ts.Verdict, ts.Reason)
	}
}
