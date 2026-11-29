package report

import (
	"reflect"
	"testing"

	"github.com/TMHSDigital/subenum/internal/axfr"
	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/output"
)

// TestZone pins the zone fields the CLI and the TUI both fill through Zone
// (#474): a new field set here reaches both reports.
func TestZone(t *testing.T) {
	r := axfr.Result{
		Names: []string{"a", "b", "c"}, Allowed: []string{"ns1.example.test"}, Tried: 2,
		Denial: dns.Denial("nsec"), Queries: 9, Err: "",
		Walked: []string{"a", "d"}, WalkStop: "it reached its limit of 2 queries",
	}
	got := output.TargetSummary{QueriesSent: 100}
	Zone(&got, r, map[string]int{candidates.AXFR: 2, candidates.NSEC: 1, "ct": 5})
	want := output.TargetSummary{
		QueriesSent: 109,
		AXFRAllowed: []string{"ns1.example.test"}, AXFRNames: 3, AXFRFound: 2,
		NSECNames: 2, NSECStop: "it reached its limit of 2 queries", NSECFound: 1,
		ZoneDenial: "nsec",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Zone =\n%+v\nwant\n%+v", got, want)
	}
}

func TestSimulationNote(t *testing.T) {
	if got := SimulationNote("-axfr is", false); got != "Note: -axfr is ignored in simulation mode, which sends no DNS queries" {
		t.Errorf("got %q", got)
	}
	if got := SimulationNote("-ct is", true); got != "Note: -ct is ignored in simulation mode, which sends nothing off the machine" {
		t.Errorf("got %q", got)
	}
}
