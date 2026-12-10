package tui

import (
	"os"
	"path/filepath"
	"testing"
)

// TestEscCancelsTheLoad covers #518: esc stops the lookups a ctrl+r started
// before the scan and brings the form back; what the cancelled load sends
// afterwards starts no scan. ctrl+r works again.
func TestEscCancelsTheLoad(t *testing.T) {
	redirectConfig(t)
	wl := filepath.Join(t.TempDir(), "wl.txt")
	if err := os.WriteFile(wl, []byte("www\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := New(Options{Version: "test"})
	m.form.inputs[fieldDomain].SetValue("example.com")
	m.form.inputs[fieldWordlist].SetValue(wl)
	m.form.toggles[fieldSimulate] = true

	next, load := m.Update(keyCtrlR)
	m = next.(Model)
	if load == nil || !m.form.loading || m.loadCancel == nil {
		t.Fatalf("ctrl+r started no cancellable load: loading %v, error %q", m.form.loading, m.form.err)
	}
	next, _ = m.Update(keyEsc)
	m = next.(Model)
	if m.form.loading || m.loadCancel != nil || m.state != stateForm {
		t.Fatalf("esc did not cancel the load: loading %v, state %v", m.form.loading, m.state)
	}
	// The cancelled load still finishes and reports; that must start nothing.
	next, cmd := m.Update(load())
	m = next.(Model)
	if m.state != stateForm || cmd != nil || m.form.err != "" {
		t.Errorf("a cancelled load's message was acted on: state %v, error %q", m.state, m.form.err)
	}

	next, load = m.Update(keyCtrlR)
	m = next.(Model)
	if load == nil || !m.form.loading {
		t.Fatalf("ctrl+r after a cancelled load started nothing: %q", m.form.err)
	}
	next, _ = m.Update(load())
	if m = next.(Model); m.state != stateScan {
		t.Errorf("the second load did not start the scan: state %v, error %q", m.state, m.form.err)
	}
	if m.cancel != nil {
		m.cancel()
	}
}

// TestNewScanKeepsTheValuesJustScanned covers #518: "r" after a scan
// rebuilds the form from the values the model holds, not from the saved
// file, which could not be written or holds another instance's scan.
func TestNewScanKeepsTheValuesJustScanned(t *testing.T) {
	redirectConfig(t)
	if err := saveConfig(savedConfig{Domain: "other.example.org"}); err != nil {
		t.Fatal(err)
	}
	m := Model{state: stateScan, form: newFormModel(savedConfig{})}
	m.vals.saved = savedConfig{Domain: "scanned.example.com"}
	m.scanView.done = true
	next, _ := m.Update(typeText("r"))
	m = next.(Model)
	if got := m.form.inputs[fieldDomain].Value(); m.state != stateForm || got != "scanned.example.com" {
		t.Errorf("new scan: state %v, Domain %q; want the form with scanned.example.com", m.state, got)
	}
}
