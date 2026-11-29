package diff

import (
	"bytes"
	"testing"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// TestCSVBaselineRoundTrip covers #479: values the CSV writer guards against
// formula injection read back as they were, so an unchanged TXT record is
// not reported changed against a CSV baseline, including one that starts
// with a quote itself.
func TestCSVBaselineRoundTrip(t *testing.T) {
	values := []string{"=abc", "+1", "-x", "@home", "\tlead", "\rcr", "'quoted", "''=", "'=x", "'", "plain", "v=spf1 -all"}
	var out bytes.Buffer
	w := output.New(nil, false, output.FormatCSV)
	w.SetStdout(&out)
	for i, v := range values {
		w.Emit(output.Result{Result: scan.Result{
			Subdomain: string(rune('a'+i)) + ".example.com",
			Records:   []dns.Record{{Type: "TXT", Value: v}},
		}})
	}
	if err := w.Finish(); err != nil {
		t.Fatal(err)
	}
	b, err := Parse(out.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	for i, v := range values {
		name := string(rune('a'+i)) + ".example.com"
		if got := b.Records[name]; len(got) != 1 || got[0].Value != v {
			t.Errorf("%s: read back %q, wrote %q", name, got, v)
		}
	}
}
