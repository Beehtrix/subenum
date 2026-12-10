package passive

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// certSpotterServer serves pages of issuances, keyed by the after parameter
// ("" for the first page), and records each request.
type certSpotterServer struct {
	mu       sync.Mutex
	queries  []string
	auths    []string
	pages    map[string]string // after -> JSON body
	statuses map[string]int    // after -> status to answer instead
}

func (s *certSpotterServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.queries = append(s.queries, r.URL.RawQuery)
	s.auths = append(s.auths, r.Header.Get("Authorization"))
	s.mu.Unlock()
	after := r.URL.Query().Get("after")
	if code := s.statuses[after]; code != 0 {
		w.WriteHeader(code)
		_, _ = w.Write([]byte(`{"code":"rate_limited","message":"slow down"}`))
		return
	}
	body, ok := s.pages[after]
	if !ok {
		body = "[]"
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(body))
}

func (s *certSpotterServer) requests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.queries)
}

// TestCertSpotter covers #416: names come from every page's dns_names,
// under the domain only, lowercase, wildcards giving their parent, relative,
// sorted and deduplicated, and paging follows the last id until an empty
// page.
func TestCertSpotter(t *testing.T) {
	fake := &certSpotterServer{pages: map[string]string{
		"": `[{"id":"1","dns_names":["Example.com","WWW.example.com","*.dev.example.com"]},
		      {"id":"2","dns_names":["api.example.com.","example.com.evil.test","bad_name!.example.com"]}]`,
		"2": `[{"id":"3","dns_names":["mail.example.com","www.example.com"],"tbs_sha256":"x"}]`,
	}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	t.Setenv(CertSpotterKeyEnv, "")

	src, err := New("certspotter", Options{BaseURLs: map[string]string{"certspotter": srv.URL}, UserAgent: "test"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := src.Names(context.Background(), "Example.com.")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"api", "dev", "mail", "www"}; !slices.Equal(got, want) {
		t.Errorf("Names = %q; want %q", got, want)
	}
	if len(fake.queries) != 3 {
		t.Fatalf("made %d requests (%q); want 3: two pages and the empty one", len(fake.queries), fake.queries)
	}
	for _, want := range []string{"domain=example.com", "include_subdomains=true", "expand=dns_names"} {
		if !strings.Contains(fake.queries[0], want) {
			t.Errorf("first query %q lacks %s", fake.queries[0], want)
		}
	}
	if strings.Contains(fake.queries[0], "after=") || !strings.Contains(fake.queries[1], "after=2") || !strings.Contains(fake.queries[2], "after=3") {
		t.Errorf("queries %q do not page by the last id", fake.queries)
	}
	if fake.auths[0] != "" {
		t.Errorf("sent Authorization %q without an API key", fake.auths[0])
	}
}

// TestCertSpotterAPIKey checks that CERTSPOTTER_API_KEY is sent as a Bearer
// token and never appears in an error.
func TestCertSpotterAPIKey(t *testing.T) {
	fake := &certSpotterServer{statuses: map[string]int{"": http.StatusUnauthorized}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	t.Setenv(CertSpotterKeyEnv, "k_secret123")

	src, _ := New("certspotter", Options{BaseURLs: map[string]string{"certspotter": srv.URL}})
	_, err := src.Names(context.Background(), "example.com")
	if err == nil || strings.Contains(err.Error(), "k_secret123") {
		t.Fatalf("err = %v; want a failure that does not name the key", err)
	}
	if fake.auths[0] != "Bearer k_secret123" {
		t.Errorf("Authorization = %q; want the key as a Bearer token", fake.auths[0])
	}
}

// TestCertSpotterKeyDoesNotFollowRedirects covers #543: with a key set, a
// redirect is the lookup's failure, and the key is not sent to where it
// points. Without a key a redirect is followed as before.
func TestCertSpotterKeyDoesNotFollowRedirects(t *testing.T) {
	target := &certSpotterServer{}
	dst := httptest.NewServer(target)
	defer dst.Close()
	var hops atomic.Int64
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hops.Add(1)
		http.Redirect(w, r, dst.URL+r.URL.RequestURI(), http.StatusFound)
	}))
	defer redirector.Close()

	t.Setenv(CertSpotterKeyEnv, "k_secret123")
	src, _ := New("certspotter", Options{BaseURLs: map[string]string{"certspotter": redirector.URL}})
	if _, err := src.Names(context.Background(), "example.com"); err == nil || strings.Contains(err.Error(), "k_secret123") {
		t.Errorf("err = %v; want the redirect reported as a failure that does not name the key", err)
	}
	if hops.Load() == 0 || len(target.auths) != 0 {
		t.Errorf("%d requests at the redirector, %d followed to its target (Authorization %q); want none followed", hops.Load(), len(target.auths), target.auths)
	}

	t.Setenv(CertSpotterKeyEnv, "")
	src, _ = New("certspotter", Options{BaseURLs: map[string]string{"certspotter": redirector.URL}})
	if _, err := src.Names(context.Background(), "example.com"); err != nil {
		t.Errorf("without a key the redirect is followed: err = %v", err)
	}
	if len(target.auths) == 0 {
		t.Error("without a key the redirect was not followed")
	}
}

// TestCertSpotterRateLimited: a 429 is not retried; on the first page it is
// the source's error, after it the names read so far are kept as Truncated.
func TestCertSpotterRateLimited(t *testing.T) {
	t.Setenv(CertSpotterKeyEnv, "")
	t.Run("first page", func(t *testing.T) {
		fake := &certSpotterServer{statuses: map[string]int{"": http.StatusTooManyRequests}}
		srv := httptest.NewServer(fake)
		defer srv.Close()
		names, err := CertSpotter{BaseURL: srv.URL}.Names(context.Background(), "example.com")
		var tr *Truncated
		if err == nil || errors.As(err, &tr) || names != nil {
			t.Fatalf("Names = %q, %v; want no names and an error", names, err)
		}
		if !strings.Contains(err.Error(), "429") || !strings.Contains(err.Error(), CertSpotterKeyEnv) {
			t.Errorf("err = %v; want the status and a hint about %s", err, CertSpotterKeyEnv)
		}
		if n := fake.requests(); n != 1 {
			t.Errorf("made %d requests; a 429 must not be retried", n)
		}
	})
	t.Run("later page", func(t *testing.T) {
		fake := &certSpotterServer{
			pages:    map[string]string{"": `[{"id":"7","dns_names":["www.example.com"]}]`},
			statuses: map[string]int{"7": http.StatusTooManyRequests},
		}
		srv := httptest.NewServer(fake)
		defer srv.Close()
		names, err := CertSpotter{BaseURL: srv.URL}.Names(context.Background(), "example.com")
		var tr *Truncated
		if !errors.As(err, &tr) || tr.Source != "certspotter" || !slices.Equal(names, []string{"www"}) {
			t.Fatalf("Names = %q, %v; want [www] and Truncated", names, err)
		}
		if !strings.Contains(err.Error(), "page 2") || !strings.Contains(err.Error(), "Cert Spotter") {
			t.Errorf("err = %v; want the source's label and the failed page", err)
		}
		if n := fake.requests(); n != 2 {
			t.Errorf("made %d requests; want 2, with no retry of the 429", n)
		}
	})
}

// TestCertSpotterPageLimit: a domain with more pages than the limit stops
// there, keeping its names as Truncated.
func TestCertSpotterPageLimit(t *testing.T) {
	old := certSpotterMaxPages
	certSpotterMaxPages = 3
	t.Cleanup(func() { certSpotterMaxPages = old })
	pages := map[string]string{}
	for i := range 10 {
		after := ""
		if i > 0 {
			after = fmt.Sprint(i)
		}
		pages[after] = fmt.Sprintf(`[{"id":"%d","dns_names":["h%d.example.com"]}]`, i+1, i+1)
	}
	fake := &certSpotterServer{pages: pages}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	names, err := CertSpotter{BaseURL: srv.URL}.Names(context.Background(), "example.com")
	var tr *Truncated
	if !errors.As(err, &tr) || !strings.Contains(err.Error(), "3 pages") {
		t.Fatalf("err = %v; want Truncated at the page limit", err)
	}
	if !slices.Equal(names, []string{"h1", "h2", "h3"}) {
		t.Errorf("names = %q; want the first three pages'", names)
	}
	if n := fake.requests(); n != 3 {
		t.Errorf("made %d requests; want 3", n)
	}
}

// TestCertSpotterErrors covers a server error, a body that is not a JSON
// array, one over the read limit, and a page whose last id repeats.
func TestCertSpotterErrors(t *testing.T) {
	t.Run("server error", func(t *testing.T) {
		fake := &certSpotterServer{statuses: map[string]int{"": http.StatusServiceUnavailable}}
		srv := httptest.NewServer(fake)
		defer srv.Close()
		if _, err := (CertSpotter{BaseURL: srv.URL}).Names(context.Background(), "example.com"); err == nil || !strings.Contains(err.Error(), "503") {
			t.Errorf("err = %v; want the 503", err)
		}
		if n := fake.requests(); n != 3 {
			t.Errorf("made %d requests; a 503 is retried twice", n)
		}
	})
	t.Run("not JSON", func(t *testing.T) {
		srv := httptest.NewServer(&certSpotterServer{pages: map[string]string{"": `<html>busy</html>`}})
		defer srv.Close()
		if _, err := (CertSpotter{BaseURL: srv.URL}).Names(context.Background(), "example.com"); err == nil || !strings.Contains(err.Error(), "reading") {
			t.Errorf("err = %v; want a read error", err)
		}
	})
	t.Run("read limit", func(t *testing.T) {
		old := certSpotterMaxBody
		certSpotterMaxBody = 64
		t.Cleanup(func() { certSpotterMaxBody = old })
		big := `[{"id":"1","dns_names":["` + strings.Repeat("a", 200) + `.example.com"]}]`
		srv := httptest.NewServer(&certSpotterServer{pages: map[string]string{"": big}})
		defer srv.Close()
		if _, err := (CertSpotter{BaseURL: srv.URL}).Names(context.Background(), "example.com"); err == nil || !strings.Contains(err.Error(), "read limit") {
			t.Errorf("err = %v; want the read limit", err)
		}
	})
	t.Run("repeated cursor", func(t *testing.T) {
		fake := &certSpotterServer{pages: map[string]string{
			"":  `[{"id":"5","dns_names":["a.example.com"]}]`,
			"5": `[{"id":"5","dns_names":["b.example.com"]}]`,
		}}
		srv := httptest.NewServer(fake)
		defer srv.Close()
		names, err := CertSpotter{BaseURL: srv.URL}.Names(context.Background(), "example.com")
		if err != nil || !slices.Equal(names, []string{"a", "b"}) {
			t.Errorf("Names = %q, %v; want [a b]", names, err)
		}
		if n := fake.requests(); n != 2 {
			t.Errorf("made %d requests; want 2, stopping at the repeated id", n)
		}
	})
}
