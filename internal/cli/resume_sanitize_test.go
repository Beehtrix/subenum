package cli

import (
	"reflect"
	"testing"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/output"
)

// TestSanitizeResumeState covers #508: each marker, label and record of a
// resume state is checked before it is used, one hostile value at a time on
// an otherwise valid target, and valid values are left alone, so a check
// that dropped everything would fail too.
func TestSanitizeResumeState(t *testing.T) {
	valid := func() resumeTarget {
		r := output.Result{Sources: []string{"wordlist", "ct"}, Change: "changed",
			PreviousRecords: []dns.Record{{Type: "A", Value: "192.0.2.9"}}}
		r.Subdomain = "www.example.com"
		r.Records = []dns.Record{{Type: "A", Value: "192.0.2.1"}}
		r.Takeover, r.Internal = "dangling:heroku", "private"
		return resumeTarget{
			Domain:  "example.com",
			Results: []output.Result{r},
			Sources: map[string][]string{"ct": {"www", "api"}},
			Denial:  "nsec3", NSECStop: "it reached its limit of 5 queries",
		}
	}
	for _, tc := range []struct {
		name    string
		change  func(*resumeTarget)
		dropped int
		check   func(*testing.T, resumeTarget)
	}{
		{name: "valid values", change: func(*resumeTarget) {}, check: func(t *testing.T, got resumeTarget) {
			if want := valid(); !reflect.DeepEqual(got, want) {
				t.Errorf("a valid target was changed:\n got %+v\nwant %+v", got, want)
			}
		}},
		{name: "takeover", dropped: 1, change: func(rt *resumeTarget) { rt.Results[0].Takeover = "x\x1b[2J" },
			check: func(t *testing.T, got resumeTarget) {
				if got.Results[0].Takeover != "" {
					t.Errorf("Takeover %q kept", got.Results[0].Takeover)
				}
			}},
		{name: "internal", dropped: 1, change: func(rt *resumeTarget) { rt.Results[0].Internal = "Private Net" },
			check: func(t *testing.T, got resumeTarget) {
				if got.Results[0].Internal != "" {
					t.Errorf("Internal %q kept", got.Results[0].Internal)
				}
			}},
		{name: "result source label", dropped: 1, change: func(rt *resumeTarget) { rt.Results[0].Sources = []string{"wordlist", "ct\n"} },
			check: func(t *testing.T, got resumeTarget) {
				if want := []string{"wordlist"}; !reflect.DeepEqual(got.Results[0].Sources, want) {
					t.Errorf("Sources %q, want %q", got.Results[0].Sources, want)
				}
			}},
		{name: "change", dropped: 1, change: func(rt *resumeTarget) { rt.Results[0].Change = "deleted" },
			check: func(t *testing.T, got resumeTarget) {
				if got.Results[0].Change != "" {
					t.Errorf("Change %q kept", got.Results[0].Change)
				}
			}},
		{name: "previous records", dropped: 1, change: func(rt *resumeTarget) {
			rt.Results[0].PreviousRecords = []dns.Record{{Type: "A", Value: "192.0.2.9"}, {Type: "TXT", Value: "v=spf1\x1b[31m"}}
		}, check: func(t *testing.T, got resumeTarget) {
			if want := []dns.Record{{Type: "A", Value: "192.0.2.9"}}; !reflect.DeepEqual(got.Results[0].PreviousRecords, want) {
				t.Errorf("PreviousRecords %v, want %v", got.Results[0].PreviousRecords, want)
			}
		}},
		{name: "source key", dropped: 1, change: func(rt *resumeTarget) { rt.Sources["bad label"] = []string{"x"} },
			check: func(t *testing.T, got resumeTarget) {
				if _, ok := got.Sources["bad label"]; ok || len(got.Sources["ct"]) != 2 {
					t.Errorf("Sources %v, want the bad key gone and ct kept", got.Sources)
				}
			}},
		{name: "source name", dropped: 1, change: func(rt *resumeTarget) { rt.Sources["ct"] = []string{"www", "BAD_NAME!"} },
			check: func(t *testing.T, got resumeTarget) {
				if want := []string{"www"}; !reflect.DeepEqual(got.Sources["ct"], want) {
					t.Errorf("Sources[ct] %q, want %q", got.Sources["ct"], want)
				}
			}},
		{name: "denial", dropped: 1, change: func(rt *resumeTarget) { rt.Denial = "nsec\x07" },
			check: func(t *testing.T, got resumeTarget) {
				if got.Denial != "" {
					t.Errorf("Denial %q kept", got.Denial)
				}
			}},
		{name: "nsec stop", dropped: 1, change: func(rt *resumeTarget) { rt.NSECStop = "stopped\x1b[31m" },
			check: func(t *testing.T, got resumeTarget) {
				if got.NSECStop != "" {
					t.Errorf("NSECStop %q kept", got.NSECStop)
				}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := valid()
			tc.change(&rt)
			st := &resumeState{Targets: []resumeTarget{rt}}
			if got := st.sanitize(nil); got != tc.dropped {
				t.Errorf("dropped %d, want %d", got, tc.dropped)
			}
			tc.check(t, st.Targets[0])
		})
	}
	if got := (*resumeState)(nil).sanitize(nil); got != 0 {
		t.Errorf("a nil state dropped %d", got)
	}
}
