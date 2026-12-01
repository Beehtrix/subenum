package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/dnstest"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// The sources' names reach the scan as Extra, after the wordlist's entries,
// instead of in a copy of the whole wordlist, as on the command line (#365,
// #472).
func TestSourceNamesKeptApartFromWordlist(t *testing.T) {
	redirectConfig(t)
	srv := dnstest.Start(t, func(dnstest.Query) dnstest.Reply { return dnstest.NXDomain })
	urls, _ := sourceServers(t)
	wl := filepath.Join(t.TempDir(), "wl.txt")
	if err := os.WriteFile(wl, []byte("www\nmail\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := New(Options{Version: "test", SourceURLs: urls})
	for f, v := range map[int]string{
		fieldDomain: "example.com", fieldWordlist: wl, fieldSources: "ct,wayback", fieldDNSServer: srv.Addr, fieldTypes: "A",
	} {
		m.form.inputs[f].SetValue(v)
	}
	_, load := m.Update(keyCtrlR)
	if load == nil {
		t.Fatalf("ctrl+r started no load: %q", m.form.err)
	}
	loaded, ok := load().(wordlistLoadedMsg)
	if !ok {
		t.Fatal("the load did not return a wordlistLoadedMsg")
	}
	if !slices.Equal(loaded.entries, []string{"www", "mail"}) {
		t.Errorf("entries = %v, want the wordlist's only", loaded.entries)
	}
	extra := slices.Sorted(slices.Values(loaded.extra))
	if !slices.Equal(extra, []string{"legacy-billing", "old-shop"}) {
		t.Errorf("extra = %v, want the sources' new names", loaded.extra)
	}
}

// The permutation pass says when its candidates stopped at MaxPermutations,
// as the command line does (#472).
func TestPermutationCappedNotice(t *testing.T) {
	found := make([]string, candidates.MaxPermutations/90+100)
	for i := range found {
		found[i] = fmt.Sprintf("h%06d.example.com", i)
	}
	msg, ok := permutationCmd("example.com", nil, nil, found, nil)().(permutationReadyMsg)
	if !ok || !msg.capped || len(msg.candidates) != candidates.MaxPermutations {
		t.Fatalf("capped %v with %d candidates; want capped at %d", msg.capped, len(msg.candidates), candidates.MaxPermutations)
	}

	m := New(Options{Version: "test"})
	m.vals.Options = scan.Options{Config: scan.Config{Domain: "example.com", Simulate: true, Concurrency: 1, Timeout: time.Second, Attempts: 1}}
	m.scanView = newScanViewModel(120, 40, true)
	main := scan.Event{Kind: scan.EventDone}
	m.scanView.main = &main
	next, _ := m.beginPermutation(permutationReadyMsg{seeds: msg.seeds, candidates: []string{"a-dev"}, capped: true})
	got := next.(Model)
	if got.cancel != nil {
		got.cancel()
	}
	notices := strings.Join(got.scanView.messages, "\n")
	if !strings.Contains(notices, fmt.Sprintf("give more than %d candidates", candidates.MaxPermutations)) {
		t.Errorf("no capped notice in:\n%s", notices)
	}
}
