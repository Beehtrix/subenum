package report

import (
	"github.com/TMHSDigital/subenum/internal/axfr"
	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/output"
)

// Zone adds a target's zone transfer and NSEC walk to t, the same way for
// the command line and the TUI (#85, #234, #437, #474): the servers that
// allowed a transfer, the names transferred and walked, why the walk stopped,
// how the zone denies names, and their queries. foundBy counts, per
// candidate source, the found names it proposed.
func Zone(t *output.TargetSummary, r axfr.Result, foundBy map[string]int) {
	t.AXFRAllowed, t.AXFRNames, t.AXFRError = r.Allowed, len(r.Names), r.Err
	t.AXFRFound = foundBy[candidates.AXFR]
	t.NSECNames, t.NSECStop = len(r.Walked), r.WalkStop
	t.NSECFound = foundBy[candidates.NSEC]
	t.ZoneDenial = string(r.Denial)
	t.QueriesSent += r.Queries
}

// SimulationNote is the notice that subject (a flag or a form field, with
// its verb: "-axfr is") is ignored in simulation mode. offMachine says why:
// it would send something off the machine (passive sources) rather than DNS
// queries. The CLI and the TUI print the same sentence (#474).
func SimulationNote(subject string, offMachine bool) string {
	why := "sends no DNS queries"
	if offMachine {
		why = "sends nothing off the machine"
	}
	return "Note: " + subject + " ignored in simulation mode, which " + why
}
