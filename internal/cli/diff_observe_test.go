package cli

import (
	"testing"

	"github.com/TMHSDigital/subenum/internal/dns"
)

// TestDifferCountsANameOnce covers #514: nested -dL targets can both find a
// name, and each reports it; the -diff counts and prints it once.
func TestDifferCountsANameOnce(t *testing.T) {
	old := []dns.Record{{Type: "A", Value: "192.0.2.1"}}
	moved := []dns.Record{{Type: "A", Value: "192.0.2.2"}}
	d := &differ{
		previous: map[string]struct{}{"www.dev.example.com": {}},
		current:  map[string]struct{}{},
		records:  map[string][]dns.Record{"www.dev.example.com": old},
		types:    []string{"A"},
	}
	if change, _ := d.observe("api.dev.example.com", moved, false); change != "added" {
		t.Errorf("first sighting of a new name: %q, want added", change)
	}
	if change, _ := d.observe("API.dev.example.com", moved, false); change != "" {
		t.Errorf("second sighting of a new name: %q, want no change", change)
	}
	if change, prev := d.observe("www.dev.example.com", moved, false); change != "changed" || len(prev) != 1 {
		t.Errorf("first sighting of a changed name: %q with %v, want changed and the old records", change, prev)
	}
	if change, _ := d.observe("www.dev.example.com", moved, false); change != "" {
		t.Errorf("second sighting of a changed name: %q, want no change", change)
	}
	if d.added != 1 || d.changed != 1 {
		t.Errorf("added %d, changed %d; want 1 and 1", d.added, d.changed)
	}
}
