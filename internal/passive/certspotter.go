package passive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/TMHSDigital/subenum/internal/retryhttp"
	"github.com/TMHSDigital/subenum/internal/wordlist"
)

// CertSpotterURL is SSLMate Cert Spotter's issuances endpoint.
const CertSpotterURL = "https://api.certspotter.com/v1/issuances"

// CertSpotterKeyEnv names the environment variable an optional Cert Spotter
// API key is read from. Without one the service's small unauthenticated
// hourly quota applies.
const CertSpotterKeyEnv = "CERTSPOTTER_API_KEY"

// Cert Spotter bounds. Every page is one request against an hourly quota
// (a free account gets 10 full-domain queries an hour), so a large domain
// stops at certSpotterMaxPages. Variables so tests can lower them.
var (
	certSpotterMaxPages       = 10
	certSpotterMaxBody  int64 = 16 << 20 // bytes read per page
)

// CertSpotter finds names in Certificate Transparency logs through SSLMate
// Cert Spotter's issuances API (#416): a second CT index beside crt.sh, for
// when crt.sh is down or overloaded. No API key is needed; APIKey, when set,
// is sent as a Bearer token for a higher quota and is never logged. The
// zero value uses CertSpotterURL and http.DefaultClient.
type CertSpotter struct {
	BaseURL   string
	HTTP      *http.Client
	UserAgent string
	APIKey    string
	Timeout   time.Duration // per lookup, every page included; 0 means 60s
}

// Name is the source's -sources name.
func (CertSpotter) Name() string { return "certspotter" }

// certSpotterIssuance is the part of one issuance the source reads.
type certSpotterIssuance struct {
	ID       string   `json:"id"`
	DNSNames []string `json:"dns_names"`
}

// Names returns the names under domain in the certificates Cert Spotter
// knows, relative to it, sorted and deduplicated. Wildcard names give their
// parent ("*.dev" gives "dev"); the domain itself, names outside it and
// invalid names are dropped. It reads page after page until an empty one;
// stopping early (the page limit, a spent quota, a failed later page) keeps
// the names read so far as Truncated.
func (c CertSpotter) Names(ctx context.Context, domain string) ([]string, error) {
	base := c.BaseURL
	if base == "" {
		base = CertSpotterURL
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	if c.APIKey != "" {
		// The key is not sent anywhere a redirect points: Go keeps the
		// Authorization header on a redirect to the same host or a
		// subdomain whatever the scheme, plain http included. The 3xx
		// answer is the lookup's failure instead (#543).
		keyed := *hc
		keyed.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		hc = &keyed
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	set := map[string]bool{}
	after := ""
	for page := 1; ; page++ {
		if page > certSpotterMaxPages {
			return sortedSet(set), &Truncated{Source: "certspotter", Why: fmt.Sprintf("stopped after %d pages", certSpotterMaxPages)}
		}
		issuances, err := c.page(ctx, hc, base, domain, after)
		if err != nil {
			var se *retryhttp.StatusError
			if errors.As(err, &se) && se.Code == http.StatusTooManyRequests {
				err = fmt.Errorf("%w (the hourly quota is spent; try later, or set %s)", err, CertSpotterKeyEnv)
			}
			if page == 1 {
				return nil, err
			}
			return sortedSet(set), &Truncated{Source: "certspotter", Why: fmt.Sprintf("page %d failed: %v", page, err)}
		}
		if len(issuances) == 0 {
			return sortedSet(set), nil
		}
		for _, is := range issuances {
			addCertNames(set, is.DNSNames, domain)
		}
		last := issuances[len(issuances)-1].ID
		if last == "" || last == after {
			// No cursor to go on from: stop rather than ask for the same
			// page again.
			return sortedSet(set), nil
		}
		after = last
	}
}

// page fetches one page of issuances, those after the issuance id after
// (none for the first page).
func (c CertSpotter) page(ctx context.Context, hc *http.Client, base, domain, after string) ([]certSpotterIssuance, error) {
	q := url.Values{
		"domain":             {domain},
		"include_subdomains": {"true"},
		"expand":             {"dns_names"},
	}
	if after != "" {
		q.Set("after", after)
	}
	resp, err := retryhttp.GetQuota(ctx, hc, "cert spotter lookup", func(ctx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		if c.UserAgent != "" {
			req.Header.Set("User-Agent", c.UserAgent)
		}
		if c.APIKey != "" {
			req.Header.Set("Authorization", "Bearer "+c.APIKey)
		}
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body := &io.LimitedReader{R: resp.Body, N: certSpotterMaxBody}
	var out []certSpotterIssuance
	if err := json.NewDecoder(body).Decode(&out); err != nil {
		if body.N <= 0 {
			return nil, fmt.Errorf("cert spotter lookup: %s's answer reached the %d MiB read limit", resp.Request.URL.Host, certSpotterMaxBody>>20)
		}
		return nil, fmt.Errorf("cert spotter lookup: reading %s's answer: %w", resp.Request.URL.Host, err)
	}
	return out, nil
}

// addCertNames adds the certificate names under domain to set, relative to
// it. Wildcard names give their parent ("*.dev" gives "dev").
func addCertNames(set map[string]bool, names []string, domain string) {
	for _, name := range names {
		name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		name = strings.TrimPrefix(name, "*.")
		rel, ok := strings.CutSuffix(name, "."+domain)
		if !ok || rel == "" {
			continue
		}
		if norm, ok := wordlist.Normalize(rel); ok {
			set[norm] = true
		}
	}
}

func sortedSet(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
