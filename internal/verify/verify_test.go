package verify

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SuppieRK/rfc-tests/contracts"
)

const identity = "0123456789"

func fixture(t *testing.T, server *httptest.Server, paths ...string) contracts.Target {
	t.Helper()
	b := contracts.Binding{ID: "clear", Protocol: "HTTP/1.1", Transport: "tcp", Destination: server.Listener.Addr().String(), Authority: "app.example.test"}
	target := contracts.Target{Container: "origin", TargetRevision: "demo", Endpoints: []contracts.Binding{b}, Suites: map[string][]contracts.Fixture{}}
	for _, path := range paths {
		target.Suites["http1"] = append(target.Suites["http1"], contracts.Fixture{Endpoint: b.ID, Path: path, IdentityHex: fmt.Sprintf("%x", identity)})
	}
	return target
}
func evaluate(t *testing.T, target contracts.Target, o Options) Report {
	t.Helper()
	jobs, err := target.Select(nil)
	if err != nil {
		t.Fatal(err)
	}
	if o.Timeout == 0 {
		o.Timeout = 2 * time.Second
	}
	// Exercise the strict incomplete-work gate in protocol tests.
	o.FailOn = "incomplete"
	result := Run(context.Background(), target, jobs, o)
	recordNegativeExamples(t, result)
	b, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if err = contracts.ValidateReport(b); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	return result
}

func writeFixture(t *testing.T, w io.Writer, text string) {
	t.Helper()
	if _, err := io.WriteString(w, text); err != nil {
		t.Errorf("writing fixture response: %v", err)
	}
}

func closeFixture(t *testing.T, c io.Closer) {
	t.Helper()
	if err := c.Close(); err != nil {
		t.Errorf("closing fixture: %v", err)
	}
}

func raw(t *testing.T, w http.ResponseWriter, msg string) {
	t.Helper()
	c, _, err := w.(http.Hijacker).Hijack()
	if err != nil {
		t.Error(err)
		return
	}
	defer closeFixture(t, c)
	writeFixture(t, c, msg)
}

func headHandler(t *testing.T, fields string, interim bool) http.HandlerFunc {
	reply := "HTTP/1.1 200 OK\r\n" + fields
	if interim {
		reply = "HTTP/1.1 103 Early Hints\r\n\r\n" + reply
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == "*" {
			w.WriteHeader(304)
			return
		}
		if r.Method != "HEAD" {
			w.Header().Set("ETag", "\"v1\"")
			writeFixture(t, w, identity)
			return
		}
		if r.Host != "app.example.test" || r.Header.Get("Accept-Encoding") != "identity" || !r.Close {
			t.Error("wrong request", r)
		}
		raw(t, w, reply)
	}
}

func headCounts(r Report) (failures, findings int) {
	for _, f := range r.Findings {
		if f.Scenario == "head" && (f.Rule == headLength || f.Rule == noBody || f.Rule == statusLine) {
			findings++
			if f.Outcome == "fail" {
				failures++
			}
		}
	}
	return failures, findings
}

func TestHeadEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, reply        string
		failures, findings int
		gap                string
	}{
		{"passes", "Content-Length: 10\r\n\r\n", 0, 3, ""},
		{"omission", "\r\n", 0, 2, "inapplicable"},
		{"bad length", "Content-Length: 9\r\n\r\n", 1, 3, ""},
		{"actual content", "Content-Length: 10\r\n\r\nx", 1, 3, ""},
		{"two violations", "Content-Length: 1\r\n\r\nx", 2, 3, ""},
		{"different representation", "ETag: \"changed\"\r\nContent-Length: 4\r\n\r\n", 0, 2, "blocked"},
		{"interim response", "Content-Length: 10\r\n\r\n", 0, 3, ""},
		{"invalid length", "Content-Length: invalid\r\n\r\n", 0, 2, "blocked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewServer(headHandler(t, tc.reply, tc.name == "interim response"))
			defer s.Close()
			r := evaluate(t, fixture(t, s, "/static/file"), Options{})
			failures, findings := headCounts(r)
			if failures != tc.failures || findings != tc.findings || r.Complete != (tc.gap != "blocked") {
				t.Fatalf("head findings %d, failures %d, gaps %v", findings, failures, r.Gaps)
			}
			if tc.gap != "" && (len(r.Gaps) == 0 || r.Gaps[0].State != tc.gap) {
				t.Fatal(r.Gaps)
			}
			if tc.failures > 0 && r.ExitCode() != 1 {
				t.Fatal(r)
			}
		})
	}
}

func expectGateRequests(t *testing.T, seen []string) {
	t.Helper()
	if len(seen) < 5 || strings.Join(seen[:4], ",") != "GET/good,GET/bad,GET/redirect,GET/old" {
		t.Fatal(seen)
	}
	for _, req := range seen[4:] {
		if strings.HasSuffix(req, "/bad") || strings.HasSuffix(req, "/redirect") || strings.HasSuffix(req, "/old") || strings.HasSuffix(req, "/other") {
			t.Fatal(req)
		}
	}
}

func TestIndependentGates(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == "*" {
			w.WriteHeader(304)
			return
		}

		mu.Lock()
		seen = append(seen, r.Method+r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/bad":
			writeFixture(t, w, "wrong")
		case "/redirect":
			http.Redirect(w, r, "/other", http.StatusFound)
		case "/old":
			raw(t, w, "HTTP/1.0 200 OK\r\n\r\n"+identity)
		default:
			writeFixture(t, w, identity)
		}
	}))
	defer s.Close()
	target := fixture(t, s, "/good", "/bad", "/redirect", "/old")
	target.Suites["sse"] = []contracts.Fixture{{Endpoint: "clear", Path: "/events", Sample: "finite"}}
	r := evaluate(t, target, Options{})
	mu.Lock()
	defer mu.Unlock()
	expectGateRequests(t, seen)
	if r.ExitCode() != 2 || r.Complete || len(r.Scopes) != 5 || len(r.Findings) < 3 || r.Violations["RFC"] != 0 {
		t.Fatal(r)
	}
	for _, f := range r.Findings {
		if f.Scope != 0 && (f.Scope != 4 || f.Standard != "WHATWG-HTML") {
			t.Fatal(f)
		}
	}
}
func TestInconclusiveEOF(t *testing.T) {
	done := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == "*" {
			w.WriteHeader(304)
			return
		}

		if r.Method == "GET" {
			writeFixture(t, w, identity)
			return
		}
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer closeFixture(t, c)
		writeFixture(t, c, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n")
		<-done
	}))
	defer s.Close()
	defer close(done)
	r := evaluate(t, fixture(t, s, "/"), Options{Timeout: 300 * time.Millisecond})
	expectRule(t, r, headLength, "head", "pass")
	blocked := false
	for _, g := range r.Gaps {
		if g.Rule == noBody && g.State == "blocked" {
			blocked = true
		}
	}
	if r.ExitCode() != 2 || !blocked {
		t.Fatal(r)
	}
}
func TestTLS(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bare" {
			c, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer closeFixture(t, c.(*tls.Conn).NetConn())
			writeFixture(t, c, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n"+identity)
			return
		}
		if r.Header.Get("If-None-Match") == "*" {
			w.WriteHeader(304)
			return
		}
		writeFixture(t, w, identity)
	}))
	defer s.Close()
	d := t.TempDir()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
	if err := os.WriteFile(filepath.Join(d, "local.pem"), ca, 0600); err != nil {
		t.Fatal(err)
	}
	target := fixture(t, s, "/")
	e := &target.Endpoints[0]
	e.Transport = "tls/tcp"
	e.ServerName = "example.com"
	e.Trust = "local"
	e.ALPN = "http/1.1"
	r := evaluate(t, target, Options{CADir: d})
	expectRule(t, r, "R9112-9.8-02.01", "get", "pass")
	expectRule(t, r, "R9112-9.7-01.01", "get", "pass")
	if r.ExitCode() != 0 {
		t.Fatal(r)
	}
	target.Suites["http1"][0].Path = "/bare"
	bare := evaluate(t, target, Options{CADir: d})
	for _, f := range bare.Findings {
		if f.Rule == "R9112-9.8-02.01" {
			t.Fatal("bare TCP EOF cannot prove an alert")
		}
	}
	if bare.Complete {
		t.Fatal("missing TLS closure evidence")
	}
	e.ServerName = "wrong.invalid"
	if r := evaluate(t, target, Options{CADir: d}); r.ExitCode() != 2 || len(r.Findings) != 0 {
		t.Fatal(r)
	}
}

func TestStatusLine(t *testing.T) {
	for _, line := range []string{"HTTP/1.1 200 \r\n", "HTTP/1.1 200 OK\r\n", "HTTP/1.1 200 \t\xff\r\n"} {
		if !validStatus([]byte(line), 200) {
			t.Error(line)
		}
	}
	for _, line := range []string{"HTTP/1.1 200\r\n", "HTTP/1.1 200 OK\n", "HTTP/1.1  200 OK\r\n", "HTTP/1.1 200 \x7f\r\n"} {
		if validStatus([]byte(line), 200) {
			t.Error(line)
		}
	}
}
func TestMissingStatusSpace(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == "*" {
			w.WriteHeader(304)
			return
		}

		if r.Method == "GET" {
			writeFixture(t, w, identity)
			return
		}
		raw(t, w, "HTTP/1.1 200\r\nContent-Length: 10\r\n\r\n")
	}))
	defer s.Close()
	r := evaluate(t, fixture(t, s, "/"), Options{})
	expectRule(t, r, statusLine, "head", "fail")
	if r.ExitCode() != 1 {
		t.Fatal(r)
	}
}
