package cli

import (
	"strings"
	"sync/atomic"
	"testing"

	"github.com/TMHSDigital/subenum/internal/dnstest"
)

// isWildcardProbe reports whether name is a wildcard probe directly under
// example.com: a 32-character random hex label.
func isWildcardProbe(name string) bool {
	label, ok := strings.CutSuffix(name, ".example.com")
	if !ok || len(label) != 32 || strings.Contains(label, ".") {
		return false
	}
	return strings.Trim(label, "0123456789abcdef") == ""
}

// The -permute and -ptr passes reuse the main pass's wildcard check of the
// same target instead of probing it again (#464), so a run with both sends
// the same wildcard probes as a run with neither.
func TestLaterPassesReuseWildcardCheck(t *testing.T) {
	t.Parallel()
	z := &ptrZone{seen: map[string]int{}}
	var probes atomic.Int64
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		if isWildcardProbe(q.Name) {
			probes.Add(1)
		}
		return z.answer(q)
	})
	wl := writeFile(t, "wl.txt", "www\napi\ndb\n")
	run := func(extra ...string) int64 {
		t.Helper()
		probes.Store(0)
		args := append(localArgs(append([]string{"-dns-server", srv.Addr, "-type", "A", "-progress=false", "-format", "jsonl",
			"-w", wl, "-exclude", "*.corp.example.com"}, extra...)...), "example.com")
		code, out := runCLIWith(t, runArgs{args: args})
		if code != exitOK {
			t.Fatalf("exit %d\n%s", code, out)
		}
		return probes.Load()
	}

	base := run()
	if base == 0 {
		t.Fatal("the main pass sent no wildcard probes")
	}
	if got := run("-permute", "-ptr"); got != base {
		t.Errorf("with -permute -ptr: %d wildcard probes, want the main pass's %d", got, base)
	}
}
