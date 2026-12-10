package diff

import "testing"

// FuzzParse (#511): no results file, in any of the formats Parse reads,
// makes it panic, and every name and record it returns is one subenum could
// have written. The -diff baseline comes from a file the run does not
// control, such as an artifact a workflow restores.
func FuzzParse(f *testing.F) {
	for _, seed := range []string{
		"www.example.com\nFound: api.example.com\n+ new.example.com\n- gone.example.com\n",
		"www.example.com A=192.0.2.1 AAAA=2001:db8::1\n",
		`[{"subdomain":"www.example.com","records":[{"type":"A","value":"192.0.2.1"}]}]`,
		`{"subdomain":"www.example.com","records":[{"type":"TXT","value":"v=spf1 -all"}],"first_seen":"2026-01-02T03:04:05Z","last_seen":"2026-02-02T03:04:05Z"}` + "\n" + `{"summary":true}` + "\n",
		"subdomain,type,value,first_seen,last_seen\nwww.example.com,A,192.0.2.1,2026-01-02T03:04:05Z,2026-02-02T03:04:05Z\n",
		"subdomain,type,value\n\"bad\x1b[2J.example.com\",TXT,\"x\x1b[31m\"\n",
		"[",
		"",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := Parse(data)
		if err != nil {
			return
		}
		for name := range b.Names {
			if !plausibleName(name) {
				t.Errorf("accepted name %q", name)
			}
		}
		for name, records := range b.Records {
			if _, ok := b.Names[name]; !ok {
				t.Errorf("records for %q, which is not among the names", name)
			}
			for _, r := range records {
				if !ValidRecord(r) {
					t.Errorf("accepted record %+v of %q", r, name)
				}
			}
		}
	})
}
