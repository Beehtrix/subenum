package tui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/dnstest"
	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/ptrpass"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// drive runs cmd, and every command the messages it produces lead to,
// through the model until none is left: the scan has ended.
func drive(t *testing.T, m Model, cmd tea.Cmd) Model {
	t.Helper()
	queue := []tea.Cmd{cmd}
	for len(queue) > 0 {
		c := queue[0]
		queue = queue[1:]
		if c == nil {
			continue
		}
		switch msg := c().(type) {
		case nil:
		case tea.BatchMsg:
			queue = append(queue, msg...)
		default:
			next, nc := m.Update(msg)
			m = next.(Model)
			queue = append(queue, nc)
		}
	}
	return m
}

// sourceServers starts a crt.sh and a Wayback Machine stand-in and returns
// their endpoints by source name, and the number of requests they got.
func sourceServers(t *testing.T) (map[string]string, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	serve := func(body string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	return map[string]string{
		"ct":      serve(`[{"name_value": "legacy-billing.example.com"}]`) + "/",
		"wayback": serve("http://old-shop.example.com/cart\nhttps://www.example.com/\n"),
	}, &hits
}

// TestSourcesAndPermuteFields covers #274: the Sources field takes what
// -sources does, an unknown source is rejected on the form, and both fields
// are saved for the next session.
func TestSourcesAndPermuteFields(t *testing.T) {
	redirectConfig(t)
	m := newFormModel(savedConfig{})
	m.inputs[fieldDomain].SetValue("example.com")
	m.inputs[fieldSources].SetValue(" Wayback, ct ")
	m.toggles[fieldPermute] = true
	vals, errStr := m.validate()
	if errStr != "" {
		t.Fatalf("validate: %s", errStr)
	}
	if !reflect.DeepEqual(vals.sources, []string{"ct", "wayback"}) || !vals.permute {
		t.Errorf("sources %q, permute %v; want ct and wayback in their running order, and permute on", vals.sources, vals.permute)
	}
	if err := saveConfig(vals.saved); err != nil {
		t.Fatal(err)
	}
	saved, _ := loadSavedConfig()
	again := newFormModel(saved)
	if got := again.inputs[fieldSources].Value(); got != "ct,wayback" || !again.toggles[fieldPermute] {
		t.Errorf("reloaded form: sources %q, permute %v", got, again.toggles[fieldPermute])
	}

	m.inputs[fieldSources].SetValue("ct,shodan")
	if _, errStr := m.validate(); !strings.HasPrefix(errStr, `Sources: unknown source "shodan"`) {
		t.Errorf("unknown source: got %q", errStr)
	}
	m.inputs[fieldSources].SetValue("")
	if vals, errStr := m.validate(); errStr != "" || len(vals.sources) != 0 {
		t.Errorf("blank sources: %q, %q; want no error and no sources", errStr, vals.sources)
	}
}

// TestSourcesAndPermutationScan covers #274 end to end: with Sources and
// Permute set, the TUI asks the sources before the scan, scans their names
// with the wordlist's, runs the permutation pass after it, and writes what
// proposed each result and the report the CLI writes.
func TestSourcesAndPermutationScan(t *testing.T) {
	redirectConfig(t)
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch q.Name {
		case "www.example.com", "legacy-billing.example.com", "old-shop.example.com", "www-dev.example.com":
			if q.Type == dnsmessage.TypeA {
				return dnstest.Reply{A: []string{"192.0.2.10"}}
			}
			return dnstest.Reply{}
		}
		return dnstest.NXDomain
	})
	urls, _ := sourceServers(t)
	dir := t.TempDir()
	wl := filepath.Join(dir, "wl.txt")
	if err := os.WriteFile(wl, []byte("www\nmail\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out.jsonl")

	m := New(Options{Version: "test", SourceURLs: urls})
	sized, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m = sized.(Model)
	for f, v := range map[int]string{
		fieldDomain: "example.com", fieldWordlist: wl, fieldSources: "ct,wayback", fieldDNSServer: srv.Addr,
		fieldTypes: "A", fieldOutput: out, fieldFormat: "jsonl",
	} {
		m.form.inputs[f].SetValue(v)
	}
	m.form.toggles[fieldPermute] = true

	next, load := m.Update(keyCtrlR)
	m = next.(Model)
	if m.form.err != "" || load == nil {
		t.Fatalf("ctrl+r: error %q, load started %v", m.form.err, load != nil)
	}
	if !strings.Contains(m.form.View(), "asking the passive sources") {
		t.Error("the form does not say the sources are being asked")
	}
	next, listen := m.Update(load())
	m = drive(t, next.(Model), listen)

	sv := m.scanView
	if !sv.done || sv.failed() || sv.found != 4 {
		t.Fatalf("done %v, failed %v, found %d; want a finished scan with 4 names\n%s", sv.done, sv.failed(), sv.found, sv.View())
	}
	notices := strings.Join(sv.messages, "\n")
	for _, want := range []string{
		"Certificate Transparency: 1 names under example.com, 1 of them new candidates",
		"Wayback Machine: 2 names under example.com, 1 of them new candidates",
		"Permutation pass: ",
	} {
		if !strings.Contains(notices, want) {
			t.Errorf("scan notices lack %q:\n%s", want, notices)
		}
	}
	if view := sv.View(); !strings.Contains(view, "Verdict: ") || !strings.Contains(view, "found 4") {
		t.Errorf("finished screen:\n%s", view)
	}

	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	got := map[string][]string{}
	for _, line := range lines[:len(lines)-1] {
		var r output.Result
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("result line %q: %v", line, err)
		}
		if r.Permutation != (r.Subdomain == "www-dev.example.com") {
			t.Errorf("%s: permutation = %v", r.Subdomain, r.Permutation)
		}
		got[r.Subdomain] = r.Sources
	}
	want := map[string][]string{
		"www.example.com":            {"wordlist", "wayback"},
		"legacy-billing.example.com": {"ct"},
		"old-shop.example.com":       {"wayback"},
		"www-dev.example.com":        {"permute"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("result sources:\n got %v\nwant %v", got, want)
	}

	var s output.Summary
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &s); err != nil || len(s.Targets) != 1 {
		t.Fatalf("summary line (err %v): %s", err, lines[len(lines)-1])
	}
	tg := s.Targets[0]
	wantSources := []output.SourceSummary{{Name: "ct", Names: 1, Found: 1}, {Name: "wayback", Names: 2, Found: 2}}
	if !reflect.DeepEqual(tg.Sources, wantSources) || tg.CTNames != 1 {
		t.Errorf("report sources = %+v, ct_names %d; want %+v", tg.Sources, tg.CTNames, wantSources)
	}
	p := tg.Permutation
	if p == nil || p.Seeds != 3 || p.Found != 1 || p.Candidates == 0 || p.Processed != int64(p.Candidates) || p.Verdict == "" {
		t.Errorf("report permutation = %+v; want 3 seeds, 1 found and every candidate processed", p)
	}
	// The report's counts are the main pass's: the wordlist's two names and
	// the two new ones from the sources.
	if tg.Processed != 4 || tg.Found != 3 {
		t.Errorf("report: processed %d, found %d; want the main pass's 4 and 3", tg.Processed, tg.Found)
	}
}

// TestSourcesNotAskedInSimulation covers #274: simulation mode sends nothing
// off the machine, so the sources are not asked and the scan screen says so;
// the permutation pass still runs.
func TestSourcesNotAskedInSimulation(t *testing.T) {
	redirectConfig(t)
	urls, hits := sourceServers(t)
	vals := formValues{
		Options: scan.Options{Config: scan.Config{
			Domain: "example.com", DNSServer: "8.8.8.8:53", Concurrency: 4, Timeout: time.Second, Attempts: 1,
			HitRate: 100, Types: []string{"A"}, Depth: 1, Simulate: true,
		}},
		sources: []string{"ct", "wayback"}, permute: true,
		wordlist: filepath.Join(t.TempDir(), "wl.txt"),
	}
	if err := os.WriteFile(vals.wordlist, []byte("www\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded := loadWordlistCmd(context.Background(), vals, Options{SourceURLs: urls})().(wordlistLoadedMsg)
	if hits.Load() != 0 || len(loaded.lookups) != 0 || len(loaded.entries) != 1 {
		t.Fatalf("simulation: %d source requests, lookups %+v, %d entries; want no request", hits.Load(), loaded.lookups, len(loaded.entries))
	}
	next, listen := Model{state: stateForm, form: newFormModel(savedConfig{})}.Update(loaded)
	m := drive(t, next.(Model), listen)
	sv := m.scanView
	if !strings.Contains(strings.Join(sv.messages, "\n"), "passive sources are ignored in simulation mode") {
		t.Errorf("no note that the sources were ignored:\n%s", strings.Join(sv.messages, "\n"))
	}
	if !sv.done || sv.failed() || sv.perm == nil || !sv.perm.done || sv.perm.seeds != 1 {
		t.Errorf("done %v, failed %v, permutation %+v; want a finished permutation pass from one seed", sv.done, sv.failed(), sv.perm)
	}
	if want := int64(1 + sv.perm.candidates); sv.processed != want || sv.total != want {
		t.Errorf("finished counters %d/%d, want both passes' %d", sv.processed, sv.total, want)
	}
}

// TestFailedSourceDoesNotStopTheScan covers #274: a source that cannot be
// reached is a warning on the scan screen and an error in the report, and
// the scan runs with the wordlist's names.
func TestFailedSourceDoesNotStopTheScan(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer down.Close()
	lookups := fetchSources(t.Context(), "example.com", []string{"wayback"}, Options{SourceURLs: map[string]string{"wayback": down.URL}})
	if len(lookups) != 1 || lookups[0].Fetched || lookups[0].Err == "" {
		t.Fatalf("lookups = %+v, want one failed lookup", lookups)
	}
	cands := candidates.New("example.com", []string{"www"}, nil)
	if added := cands.Add(lookups[0].Source, lookups[0].Names); added != 0 || !reflect.DeepEqual(cands.Entries(), []string{"www"}) ||
		!reflect.DeepEqual(cands.SourcesOf("www.example.com"), candidates.FromWordlist) {
		t.Errorf("entries %q, sources of www %v; want the wordlist's names alone", cands.Entries(), cands.SourcesOf("www.example.com"))
	}

	m := Model{scanView: newScanViewModel(120, 40, false), lookups: lookups, vals: formValues{Options: scan.Options{Config: scan.Config{Domain: "example.com"}}}}
	if tg := m.summary(scan.Event{Kind: scan.EventDone}).Targets[0]; len(tg.Sources) != 1 || tg.Sources[0].Error == "" {
		t.Errorf("report sources = %+v, want the failed lookup's error", tg.Sources)
	}
}

// TestPermutationPassStates covers #274 on the scan screen: when the main
// pass leads to a permutation pass and when it does not, and how a pass that
// did not run to completion ends the scan.
func TestPermutationPassStates(t *testing.T) {
	mainDone := eventMsg{scan.Event{Kind: scan.EventDone, Processed: 5, Total: 5, Found: 1, Stats: scan.Stats{Found: 1, NXDomain: 4}}}
	start := func(setup func(*scanViewModel)) Model {
		sv := newScanViewModel(120, 40, false)
		sv.permute = true
		if setup != nil {
			setup(&sv)
		}
		return Model{state: stateScan, scanView: sv, vals: formValues{Options: scan.Options{Config: scan.Config{Domain: "example.com"}}, permute: true}, foundBy: map[string]int{}}
	}
	update := func(m Model, msgs ...tea.Msg) Model {
		for _, msg := range msgs {
			next, _ := m.updateScan(msg)
			m = next.(Model)
		}
		return m
	}

	// The main pass's end is not the scan's: the permutation pass follows.
	m := update(start(nil), mainDone)
	if m.scanView.done || m.scanView.main == nil || !strings.Contains(m.scanView.View(), "permutation pass") {
		t.Fatalf("after the main pass: done %v, want the permutation pass announced\n%s", m.scanView.done, m.scanView.View())
	}
	// Nothing was found, so there is nothing to permute and the scan ends.
	m = update(m, permutationReadyMsg{})
	if !m.scanView.done || m.scanView.perm != nil || m.scanView.failed() || !strings.Contains(m.scanView.View(), "Done - processed 5/5") {
		t.Errorf("nothing to permute: done %v, perm %+v\n%s", m.scanView.done, m.scanView.perm, m.scanView.View())
	}

	// A user abort or a reliability abort of the main pass ends the scan.
	if m := update(start(func(sv *scanViewModel) { sv.aborted = true }), mainDone); !m.scanView.done || m.scanView.main != nil {
		t.Error("an aborted main pass was followed by a permutation pass")
	}
	abortedDone := mainDone
	abortedDone.Failed, abortedDone.Stats.Aborted = true, true
	if m := update(start(nil), eventMsg{scan.Event{Kind: scan.EventError, Fatal: true, Message: "too many failures"}}, abortedDone); !m.scanView.done || !m.scanView.failed() {
		t.Error("a main pass the reliability guard aborted was followed by a permutation pass")
	}
	expiredDone := mainDone
	expiredDone.Stats.Expired, expiredDone.Stats.Skipped = true, 5
	if m := update(start(nil), expiredDone); !m.scanView.done || m.scanView.main != nil || !m.final.Stats.Expired {
		t.Error("a main pass stopped by its time budget was followed by a permutation pass")
	}

	// ctrl+c while the candidates are built: the pass does not start, and
	// the scan ends as an interrupted one.
	m = update(start(nil), mainDone)
	m.scanView.aborted = true
	m = update(m, permutationReadyMsg{seeds: 1, candidates: []string{"www-dev"}})
	if !m.scanView.done || m.events != nil || !m.scanView.perm.unfinished() || !strings.Contains(m.scanView.View(), "Aborted - processed 5/5") {
		t.Errorf("abort before the permutation pass: done %v, perm %+v", m.scanView.done, m.scanView.perm)
	}
	// Without an interrupt, a pass that did not run degrades the verdict.
	var tg output.TargetSummary
	tg.Verdict = scan.VerdictComplete
	m.scanView.perm.summarize(&tg, false, "")
	if tg.Verdict != scan.VerdictDegraded || tg.Reason != "permutation pass: it did not run to completion" {
		t.Errorf("unfinished pass: verdict %q, reason %q", tg.Verdict, tg.Reason)
	}

	// A permutation pass that fails before its candidates fails the scan,
	// but the main pass's results are still written.
	path := filepath.Join(t.TempDir(), "out.json")
	f, err := output.CreateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	m = update(start(nil), mainDone)
	m.out, m.outFile = output.NewFile(f.Writer, false, output.FormatJSON), f
	m.out.Emit(found("www.example.com", nil))
	m.scanView.perm = &permutationPass{seeds: 1, candidates: 90}
	m = update(m, eventMsg{scan.Event{Kind: scan.EventError, Fatal: true, Message: "resolver failed preflight"}}, eventMsg{scan.Event{Kind: scan.EventDone, Stopped: true, Failed: true}})
	if !m.scanView.done || !m.scanView.failed() || exitCode(m) != 1 || !strings.Contains(m.scanView.View(), "processed 5/5") {
		t.Errorf("failed permutation pass: done %v, failed %v\n%s", m.scanView.done, m.scanView.failed(), m.scanView.View())
	}
	if data, err := os.ReadFile(path); err != nil || !strings.Contains(string(data), "www.example.com") {
		t.Errorf("results file after a failed permutation pass (err %v): %q", err, data)
	}
}

// TestPermutationPassSharesMaxNames covers #478: Max Names is one budget
// for the scan's passes. With two wordlist names tested, a budget of three
// leaves the permutation pass one candidate, and a budget of two leaves it
// none, which the report counts as skipped by the cap.
func TestPermutationPassSharesMaxNames(t *testing.T) {
	redirectConfig(t)
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		if q.Name == "www.example.com" {
			if q.Type == dnsmessage.TypeA {
				return dnstest.Reply{A: []string{"192.0.2.10"}}
			}
			return dnstest.Reply{}
		}
		return dnstest.NXDomain
	})
	run := func(maxNames string) (scanViewModel, output.TargetSummary) {
		t.Helper()
		dir := t.TempDir()
		wl, out := filepath.Join(dir, "wl.txt"), filepath.Join(dir, "out.jsonl")
		if err := os.WriteFile(wl, []byte("www\nmail\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		m := New(Options{Version: "test"})
		sized, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
		m = sized.(Model)
		for f, v := range map[int]string{
			fieldDomain: "example.com", fieldWordlist: wl, fieldDNSServer: srv.Addr,
			fieldTypes: "A", fieldOutput: out, fieldFormat: "jsonl", fieldMaxQueries: maxNames,
		} {
			m.form.inputs[f].SetValue(v)
		}
		m.form.toggles[fieldPermute] = true
		next, load := m.Update(keyCtrlR)
		m = next.(Model)
		if m.form.err != "" || load == nil {
			t.Fatalf("ctrl+r: error %q, load started %v", m.form.err, load != nil)
		}
		next, listen := m.Update(load())
		m = drive(t, next.(Model), listen)
		if !m.scanView.done || m.scanView.failed() {
			t.Fatalf("Max Names %s: done %v, failed %v\n%s", maxNames, m.scanView.done, m.scanView.failed(), m.scanView.View())
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		var summary output.Summary
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &summary); err != nil || len(summary.Targets) != 1 || summary.Targets[0].Permutation == nil {
			t.Fatalf("Max Names %s: no report with a permutation pass (err %v): %s", maxNames, err, lines[len(lines)-1])
		}
		return m.scanView, summary.Targets[0]
	}

	_, ts := run("3")
	if p := ts.Permutation; ts.Processed != 2 || p.Processed != 1 || p.Candidates < 2 {
		t.Errorf("Max Names 3: main pass tested %d and the permutation pass %d of %d; want 2 and 1", ts.Processed, p.Processed, p.Candidates)
	}
	if ts.Verdict != scan.VerdictDegraded || !strings.Contains(ts.Reason, "permutation pass: ") {
		t.Errorf("Max Names 3: verdict %q (%s), want degraded by the capped permutation pass", ts.Verdict, ts.Reason)
	}

	sv, ts := run("2")
	if p := ts.Permutation; ts.Processed != 2 || p.Processed != 0 || p.Candidates < 2 {
		t.Errorf("Max Names 2: main pass tested %d and the permutation pass %d of %d; want 2 and 0", ts.Processed, p.Processed, p.Candidates)
	}
	if notices := strings.Join(sv.messages, "\n"); !strings.Contains(notices, "of 2 was spent by the scan") {
		t.Errorf("Max Names 2: want the untested pass named:\n%s", notices)
	}
	if ts.Verdict != scan.VerdictDegraded || !strings.Contains(ts.Reason, "candidates not tested") {
		t.Errorf("Max Names 2: verdict %q (%s), want degraded: no candidate was tested", ts.Verdict, ts.Reason)
	}
}

// TestPTRPass covers #476's PTR Lookups toggle end to end: after the scan,
// and after the permutation pass when Permute is on, the PTR records of the
// public addresses found are looked up and the names under the domain they
// give are tested, attributed to "ptr" and counted in the report as -ptr's
// are. The names tested share Max Names with the passes before (#478).
func TestPTRPass(t *testing.T) {
	redirectConfig(t)
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		if q.Type == dnsmessage.TypePTR {
			if rest, ok := strings.CutSuffix(q.Name, ".2.0.192.in-addr.arpa"); ok {
				return dnstest.Reply{PTR: []string{"host-" + rest + ".example.com"}}
			}
			return dnstest.NXDomain
		}
		switch q.Name {
		case "example.com":
			return dnstest.Reply{}
		case "trio.example.com":
			return dnstest.Reply{A: []string{"192.0.2.10", "192.0.2.11", "192.0.2.12"}}
		case "host-10.example.com", "host-11.example.com", "host-12.example.com":
			return dnstest.Reply{A: []string{"198.51.100.1"}}
		}
		return dnstest.NXDomain
	})
	run := func(permute bool, maxNames string) (scanViewModel, output.TargetSummary, map[string][]string) {
		t.Helper()
		dir := t.TempDir()
		wl, out := filepath.Join(dir, "wl.txt"), filepath.Join(dir, "out.jsonl")
		if err := os.WriteFile(wl, []byte("trio\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		m := New(Options{Version: "test"})
		sized, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
		m = sized.(Model)
		for f, v := range map[int]string{
			fieldDomain: "example.com", fieldWordlist: wl, fieldDNSServer: srv.Addr,
			fieldTypes: "A", fieldOutput: out, fieldFormat: "jsonl", fieldMaxQueries: maxNames,
		} {
			m.form.inputs[f].SetValue(v)
		}
		m.form.toggles[fieldPTR], m.form.toggles[fieldPermute] = true, permute
		next, load := m.Update(keyCtrlR)
		m = next.(Model)
		if m.form.err != "" || load == nil {
			t.Fatalf("ctrl+r: error %q, load started %v", m.form.err, load != nil)
		}
		next, listen := m.Update(load())
		m = drive(t, next.(Model), listen)
		if !m.scanView.done || m.scanView.failed() {
			t.Fatalf("done %v, failed %v\n%s", m.scanView.done, m.scanView.failed(), m.scanView.View())
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		sources := map[string][]string{}
		for _, line := range lines[:len(lines)-1] {
			var r output.Result
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				t.Fatalf("result line %q: %v", line, err)
			}
			sources[r.Subdomain] = r.Sources
		}
		var summary output.Summary
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &summary); err != nil || len(summary.Targets) != 1 {
			t.Fatalf("no report (err %v): %s", err, lines[len(lines)-1])
		}
		return m.scanView, summary.Targets[0], sources
	}

	for _, permute := range []bool{false, true} {
		sv, ts, sources := run(permute, "0")
		if sv.found != 4 || ts.PTRAddresses != 3 || ts.PTRQueries < 3 || ts.PTRNames != 3 || ts.PTRFound != 3 || ts.Verdict != scan.VerdictComplete {
			t.Errorf("permute %v: found %d, ptr_addresses %d, ptr_queries %d, ptr_names %d, ptr_found %d, verdict %q (%s); want 4 names, 3 of them from 3 addresses",
				permute, sv.found, ts.PTRAddresses, ts.PTRQueries, ts.PTRNames, ts.PTRFound, ts.Verdict, ts.Reason)
		}
		if got := sources["host-11.example.com"]; !slices.Equal(got, candidates.FromPTR) {
			t.Errorf("permute %v: sources of host-11 = %v, want [ptr] (results: %v)", permute, got, sources)
		}
		if got := sources["trio.example.com"]; !slices.Equal(got, candidates.FromWordlist) {
			t.Errorf("permute %v: sources of trio = %v, want [wordlist]", permute, got)
		}
		if (ts.Permutation != nil) != permute {
			t.Errorf("permute %v: report's permutation pass is %+v", permute, ts.Permutation)
		}
		notices := strings.Join(sv.messages, "\n")
		if !strings.Contains(notices, "PTR pass: 3 addresses gave 3 names, 3 of them new under example.com") {
			t.Errorf("permute %v: scan notices lack the PTR pass's line:\n%s", permute, notices)
		}
		if view := sv.View(); !strings.Contains(view, "Done - processed") || !strings.Contains(view, "found 4") {
			t.Errorf("permute %v: finished screen:\n%s", permute, view)
		}
	}

	// One name tested by the scan leaves two of Max Names 3 for the pass.
	sv, ts, _ := run(false, "3")
	if sv.found != 3 || ts.PTRNames != 3 || ts.PTRFound != 2 || ts.Verdict != scan.VerdictDegraded || !strings.Contains(ts.Reason, "PTR pass: ") {
		t.Errorf("Max Names 3: found %d, ptr_names %d, ptr_found %d, verdict %q (%s); want 2 of the 3 names tested and a degraded PTR pass",
			sv.found, ts.PTRNames, ts.PTRFound, ts.Verdict, ts.Reason)
	}
	// Max Names 1 is spent by the scan: one address is asked, its name is not tested.
	sv, ts, _ = run(false, "1")
	if sv.found != 1 || ts.PTRAddresses != 1 || ts.PTRNames != 1 || ts.PTRFound != 0 || ts.Verdict != scan.VerdictDegraded {
		t.Errorf("Max Names 1: found %d, ptr_addresses %d, ptr_names %d, ptr_found %d, verdict %q (%s); want nothing tested by the pass",
			sv.found, ts.PTRAddresses, ts.PTRNames, ts.PTRFound, ts.Verdict, ts.Reason)
	}
	if notices := strings.Join(sv.messages, "\n"); !strings.Contains(notices, "was spent by the scan; 1 names the PTR records gave were not tested") {
		t.Errorf("Max Names 1: want the untested name counted:\n%s", notices)
	}
}

// TestPTRToggleChecks covers the PTR Lookups toggle's form checks (#476):
// like -ptr it needs A or AAAA among the record types, and it sends no
// reverse lookups in simulation mode, which the scan screen says.
func TestPTRToggleChecks(t *testing.T) {
	redirectConfig(t)
	wl := filepath.Join(t.TempDir(), "wl.txt")
	if err := os.WriteFile(wl, []byte("www\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := New(Options{Version: "test"})
	sized, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m = sized.(Model)
	for f, v := range map[int]string{fieldDomain: "example.com", fieldWordlist: wl, fieldTypes: "CNAME"} {
		m.form.inputs[f].SetValue(v)
	}
	m.form.toggles[fieldSimulate], m.form.toggles[fieldPTR] = true, true
	if _, errStr := m.form.validate(); !strings.Contains(errStr, "PTR Lookups needs A or AAAA") {
		t.Errorf("PTR Lookups without A or AAAA: error %q", errStr)
	}

	m.form.inputs[fieldTypes].SetValue("A")
	next, load := m.Update(keyCtrlR)
	m = next.(Model)
	if m.form.err != "" || load == nil {
		t.Fatalf("ctrl+r: error %q, load started %v", m.form.err, load != nil)
	}
	next, listen := m.Update(load())
	m = drive(t, next.(Model), listen)
	sv := m.scanView
	if !sv.done || sv.failed() || sv.ptr || sv.ptrp != nil {
		t.Errorf("simulated scan: done %v, failed %v, PTR pass planned %v, ran %+v", sv.done, sv.failed(), sv.ptr, sv.ptrp)
	}
	if notices := strings.Join(sv.messages, "\n"); !strings.Contains(notices, "PTR Lookups sends no reverse lookups in simulation mode") {
		t.Errorf("simulated scan: want the note about PTR Lookups:\n%s", notices)
	}
}

// TestPTRPassStates covers #476 on the scan screen: the main pass's end
// leads to the PTR pass, and ctrl+c while the addresses are looked up ends
// the scan with the names they gave untested, which degrades the verdict.
func TestPTRPassStates(t *testing.T) {
	sv := newScanViewModel(120, 40, false)
	sv.ptr = true
	m := Model{state: stateScan, scanView: sv, foundBy: map[string]int{},
		vals: formValues{Options: scan.Options{Config: scan.Config{Domain: "example.com"}}, ptr: true}}
	next, lookups := m.updateScan(eventMsg{scan.Event{Kind: scan.EventDone, Processed: 5, Total: 5, Found: 1, Stats: scan.Stats{Found: 1, NXDomain: 4}}})
	m = next.(Model)
	if m.scanView.done || m.scanView.stage != stagePTR || lookups == nil || !strings.Contains(m.scanView.View(), "PTR pass") {
		t.Fatalf("after the main pass: done %v, stage %d, lookups started %v; want the PTR pass announced\n%s",
			m.scanView.done, m.scanView.stage, lookups != nil, m.scanView.View())
	}

	m.scanView.aborted = true
	next, _ = m.updateScan(ptrReadyMsg{addresses: 2, lookups: ptrpass.Lookups{Asked: 1, Queries: 1, Names: []string{"a.example.com"}}, candidates: []string{"a"}})
	m = next.(Model)
	if p := m.scanView.ptrp; !m.scanView.done || m.events != nil || p == nil || p.done || p.addresses != 1 || p.candidates != 1 {
		t.Fatalf("abort during the lookups: done %v, PTR pass %+v; want the scan ended and the pass not run", m.scanView.done, p)
	}
	if view := m.scanView.View(); !strings.Contains(view, "Aborted - processed 5/5") {
		t.Errorf("abort during the lookups: finished screen:\n%s", view)
	}
	var tg output.TargetSummary
	tg.Verdict = scan.VerdictComplete
	m.scanView.ptrp.summarize(&tg, false, "")
	if tg.Verdict != scan.VerdictDegraded || tg.Reason != "PTR pass: it did not run to completion" || tg.PTRAddresses != 1 || tg.PTRNames != 1 {
		t.Errorf("unfinished pass: verdict %q, reason %q, ptr_addresses %d, ptr_names %d", tg.Verdict, tg.Reason, tg.PTRAddresses, tg.PTRNames)
	}
}
