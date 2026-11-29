package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// expiredRunArgs is a -simulate run whose -max-duration runs out before any
// name is tested, so it always saves a resume state.
func expiredRunArgs(wl string, extra ...string) []string {
	args := []string{"-simulate", "-rate", "1", "-max-duration", "1ms", "-progress=false", "-w", wl}
	return append(append(args, extra...), "example.com")
}

// TestE2EDefaultStateReplacesSymlink covers GHSA-3q36-5f35-4779 (#469): the
// default resume state, a file the user never named, replaces a symlink at
// its path instead of writing through it, while an explicit -state path that
// is a symlink is followed, as documented.
func TestE2EDefaultStateReplacesSymlink(t *testing.T) {
	dir := t.TempDir()
	wl := writeFile(t, "wl.txt", "a\nb\nc\nd\n")
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	// The package's tests point SUBENUM_STATE elsewhere; this one needs the
	// built-in default.
	t.Setenv("SUBENUM_STATE", "")
	if err := os.Unsetenv("SUBENUM_STATE"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, defaultStateFile); err != nil {
		t.Skipf("cannot create a symlink here: %v", err)
	}
	_, out := runCLIMerged(t, expiredRunArgs(wl)...)
	if !strings.Contains(out, "Saved resume state to "+defaultStateFile) {
		t.Fatalf("no resume state saved:\n%s", out)
	}
	if data, _ := os.ReadFile(victim); string(data) != "keep\n" {
		t.Errorf("the state was written through the symlink: its target holds %d bytes, want %q untouched", len(data), "keep\n")
	}
	fi, err := os.Lstat(defaultStateFile)
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("%s: mode %v (err %v), want a regular file in place of the link", defaultStateFile, fi.Mode(), err)
	}
	var st resumeState
	if data, err := os.ReadFile(defaultStateFile); err != nil || json.Unmarshal(data, &st) != nil || len(st.Targets) != 1 {
		t.Errorf("%s does not hold the run's state: %s (err %v)", defaultStateFile, data, err)
	}

	// An explicit -state the user named is written through the link.
	named := filepath.Join(dir, "named.txt")
	if err := os.WriteFile(named, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(named, "link.json"); err != nil {
		t.Fatal(err)
	}
	if _, out := runCLIMerged(t, expiredRunArgs(wl, "-state", "link.json")...); !strings.Contains(out, "Saved resume state to link.json") {
		t.Fatalf("no resume state saved to link.json:\n%s", out)
	}
	if fi, err := os.Lstat("link.json"); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("link.json was replaced (mode %v, err %v), want the link kept", fi.Mode(), err)
	}
	if data, _ := os.ReadFile(named); !strings.Contains(string(data), `"targets"`) {
		t.Errorf("the named state's link target holds %q, want the state", data)
	}
}

// TestE2EResumeStateFailures covers #469: resuming after an input file was
// deleted refuses with an error instead of scanning, and a -state in a
// missing directory reports the failed save without touching anything else.
func TestE2EResumeStateFailures(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	wl := filepath.Join(dir, "wl.txt")
	if err := os.WriteFile(wl, []byte("a\nb\nc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state.json")
	if _, out := runCLIMerged(t, expiredRunArgs(wl, "-state", state)...); !strings.Contains(out, "Saved resume state") {
		t.Fatalf("no resume state saved:\n%s", out)
	}
	saved, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(wl); err != nil {
		t.Fatal(err)
	}
	code, out := runCLIMerged(t, "-resume", state)
	if code == exitOK || !strings.Contains(out, "wl.txt") || strings.Contains(out, "Scan complete") {
		t.Errorf("resume with its wordlist deleted: exit %d, want a refusal naming wl.txt and no scan\n%s", code, out)
	}
	if now, _ := os.ReadFile(state); string(now) != string(saved) {
		t.Error("a refused resume changed the state file")
	}

	if err := os.WriteFile(wl, []byte("a\nb\nc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "no-such-dir", "state.json")
	_, out = runCLIMerged(t, expiredRunArgs(wl, "-state", missing)...)
	if !strings.Contains(out, "saving resume state") || strings.Contains(out, "Saved resume state") {
		t.Errorf("-state in a missing directory: want the failed save reported\n%s", out)
	}
	if _, err := os.Stat(filepath.Dir(missing)); !os.IsNotExist(err) {
		t.Errorf("the missing directory was created (err %v)", err)
	}
}

// TestE2EResumeIgnoresUnreadWordFiles covers #480: a -recursive-w or
// -permute-w default from the environment (or a config file) that the run
// does not read (no -recursive, no permute pass) is neither required to save
// the state nor checked on -resume.
func TestE2EResumeIgnoresUnreadWordFiles(t *testing.T) {
	dir := t.TempDir()
	wl := filepath.Join(dir, "wl.txt")
	perm := filepath.Join(dir, "perm.txt")
	for p, body := range map[string]string{wl: "a\nb\nc\n", perm: "dev\n"} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	state := filepath.Join(dir, "state.json")
	missing := filepath.Join(dir, "missing.txt")
	t.Setenv("SUBENUM_RECURSIVE_W", missing)
	t.Setenv("SUBENUM_PERMUTE_W", perm)
	_, out := runCLIMerged(t, expiredRunArgs(wl, "-state", state)...)
	if !strings.Contains(out, "Saved resume state") || strings.Contains(out, "saving resume state") {
		t.Fatalf("an unread -recursive-w that does not exist kept the state from being saved:\n%s", out)
	}
	if err := os.WriteFile(perm, []byte("staging\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := runCLIMerged(t, "-resume", state); code != exitOK || strings.Contains(out, "changed since the stopped run") {
		t.Errorf("resume after an unread -permute-w changed: exit %d\n%s", code, out)
	}
}

// TestE2EOutputFormatFromExtension covers #490: without -format, -o picks
// the format its extension names; a name without a known extension follows
// -format; with -format set it wins, and a disagreeing extension is noted.
func TestE2EOutputFormatFromExtension(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	wl := writeFile(t, "wl.txt", e2eWords)
	p := func(name string) string { return filepath.Join(dir, name) }
	run := func(extra ...string) string {
		t.Helper()
		args := append([]string{"-simulate", "-seed", "3", "-hit-rate", "100", "-progress=false", "-w", wl}, extra...)
		code, out := runCLIMerged(t, append(args, "example.com")...)
		if code != exitOK {
			t.Fatalf("exit %d\n%s", code, out)
		}
		return out
	}
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(p(name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	run("-o", p("out.json"), "-o", p("out.csv"), "-o", p("out.ndjson"), "-o", p("out"), "-o", "jsonl:"+p("pref.txt"))
	if s := read("out.json"); !strings.HasPrefix(strings.TrimSpace(s), "[") {
		t.Errorf("out.json is not a JSON array:\n%s", s)
	}
	if s := read("out.csv"); !strings.HasPrefix(s, "subdomain,") {
		t.Errorf("out.csv is not CSV:\n%s", s)
	}
	if s := read("out.ndjson"); !strings.HasPrefix(s, "{") {
		t.Errorf("out.ndjson is not JSONL:\n%s", s)
	}
	if s := read("out"); strings.ContainsAny(s, "{[,") {
		t.Errorf("out (no extension) is not text:\n%s", s)
	}
	if s := read("pref.txt"); !strings.HasPrefix(s, "{") {
		t.Errorf("a jsonl: prefix lost to the .txt extension:\n%s", s)
	}

	out := run("-format", "text", "-o", p("forced.json"))
	if s := read("forced.json"); strings.HasPrefix(strings.TrimSpace(s), "[") {
		t.Errorf("-format text did not win over the .json extension:\n%s", s)
	}
	if !strings.Contains(out, "is written as text, as -format says") {
		t.Errorf("no note about the disagreeing extension:\n%s", out)
	}
}
