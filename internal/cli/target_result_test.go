package cli

import (
	"testing"

	"github.com/TMHSDigital/subenum/internal/scan"
)

// TestTargetResultComplete covers #473's pass gate: a later pass (-permute,
// -ptr) may follow only when the main pass is done and neither it nor the
// -permute pass stopped on -max-duration or a reliability abort.
func TestTargetResultComplete(t *testing.T) {
	t.Parallel()
	expired := scan.Event{Kind: scan.EventDone, Stats: scan.Stats{Expired: true}}
	done := targetResult{done: true}
	for name, tc := range map[string]struct {
		res  targetResult
		want bool
	}{
		"main pass done":              {done, true},
		"main pass never started":     {targetResult{}, false},
		"main pass out of time":       {targetResult{done: true, final: expired}, false},
		"main pass aborted":           {targetResult{done: true, resolverAbort: true}, false},
		"permutation pass done":       {targetResult{done: true, permutation: &permutationResult{pass: done}}, true},
		"permutation pass not needed": {targetResult{done: true, permutation: &permutationResult{}}, true},
		"permutation out of time":     {targetResult{done: true, permutation: &permutationResult{pass: targetResult{done: true, final: expired}}}, false},
		"permutation pass aborted":    {targetResult{done: true, permutation: &permutationResult{pass: targetResult{resolverAbort: true}}}, false},
	} {
		if got := tc.res.complete(); got != tc.want {
			t.Errorf("%s: complete() = %v, want %v", name, got, tc.want)
		}
	}
}
