package verify

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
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
		// Requests with content belong to other checks and use other fields.
		if r.ContentLength == 0 && (r.Host != "app.example.test" || r.Header.Get("Accept-Encoding") != "identity" || !r.Close) {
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
			if tc.gap != "" {
				expectCoverageGap(t, r, headLength, tc.gap)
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
	s := httptest.NewServer(closeCoded(func(w http.ResponseWriter, r *http.Request) {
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
	checkGateFindings(t, r)
}
func checkGateFindings(t *testing.T, r Report) {
	t.Helper()
	for _, f := range r.Findings {
		// A readable header on a mismatched file is still evidence.
		if (f.Scope == 1 || f.Scope == 2) && f.Scenario == "get" {
			continue
		}
		if f.Scope != 0 && (f.Scope != 4 || f.Standard != "WHATWG-HTML") {
			t.Fatal(f)
		}
	}
}
func TestInconclusiveEOF(t *testing.T) {
	done := make(chan struct{})
	s := httptest.NewServer(closeCoded(func(w http.ResponseWriter, r *http.Request) {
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
	s := httptest.NewTLSServer(closeCoded(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == "*" {
			w.WriteHeader(304)
			return
		}
		writeFixture(t, w, identity)
	}))
	defer s.Close()
	target := fixture(t, s, "/")
	e := &target.Endpoints[0]
	options := trustServer(t, s, e, "http/1.1")
	r := evaluate(t, target, options)
	expectRule(t, r, "R9112-9.8-02.01", "get", "pass")
	expectRule(t, r, "R9112-9.7-01.01", "get", "pass")
	if r.ExitCode() != 0 {
		t.Fatal(r)
	}
	e.ServerName = "wrong.invalid"
	if r := evaluate(t, target, options); r.ExitCode() != 2 || len(r.Findings) != 0 {
		t.Fatal(r)
	}
}

// RFC 9112 section 9.8. A missing alert is independent of HTTP framing.
func TestTLSWithoutAlert(t *testing.T) {
	s := httptest.NewTLSServer(closeCoded(withoutTLSAlert(t)))
	defer s.Close()
	for _, path := range []string{"/length", "/chunked", "/uncertain"} {
		t.Run(path, func(t *testing.T) {
			target := fixture(t, s, path)
			opt := trustServer(t, s, &target.Endpoints[0], "http/1.1")
			r := evaluate(t, target, opt)
			expectCoverageGap(t, r, "R9112-9.8-02.01", "unobservable")
			expectRule(t, r, "R9112-9.6-02.01", "get", "pass")
			expectRule(t, r, "R9110-9.3.2-01.01", "head", "pass")
			expectRule(t, r, "R9110-15.4.5-01.02", "not-modified", "pass")
			if path == "/uncertain" {
				expectCoverageGap(t, r, "R9112-9.6-02.01", "unobservable")
			}
			if !r.Complete {
				t.Error("independently framed file should complete")
			}
			for _, f := range r.Findings {
				if f.Rule == "R9112-9.8-02.01" {
					t.Fatal("bare TCP EOF cannot prove an alert")
				}
			}
		})
	}
}

func withoutTLSAlert(t *testing.T) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, q *http.Request) {
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		tcp := c.(*tls.Conn).NetConn().(*net.TCPConn)
		defer closeFixture(t, tcp)
		writeFixture(t, c, tlsReply(q))
		// Send TCP FIN without close_notify. Drain outstanding writes
		// to prevent a TCP reset from masking the missing alert.
		if tcp.CloseWrite() == nil {
			waitForClientClose(t, tcp)
		}
	}
}

func tlsReply(q *http.Request) string {
	const ok = "HTTP/1.1 200 OK\r\nConnection: close\r\n"
	switch {
	case q.Method == "HEAD":
		return ok + "Content-Length: 10\r\n\r\n"
	case q.Header.Get("If-None-Match") == "*":
		return "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n"
	case q.URL.Path == "/rejected" && (len(q.TransferEncoding) > 0 || q.ProtoMinor == 0 && q.Header.Get("Connection") == "keep-alive"):
		return "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"
	case q.URL.Path == "/undelimited":
		return ok + "\r\n" + identity
	case q.URL.Path == "/uncertain" && q.Method == "OPTIONS":
		return ok + "\r\npartial"
	case q.URL.Path == "/chunked":
		return ok + "Transfer-Encoding: chunked\r\n\r\na\r\n" + identity + "\r\n0\r\n\r\n"
	default:
		return ok + "Content-Length: 10\r\n\r\n" + identity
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

// RFC 9112 section 9.8. Bare TLS EOF alone cannot delimit a response.
func TestTLSClosureWithoutBodyBoundary(t *testing.T) {
	s := httptest.NewTLSServer(closeCoded(withoutTLSAlert(t)))
	defer s.Close()
	target := fixture(t, s, "/undelimited")
	target.Suites["http1"][0].NonPersistent = true
	opt := trustServer(t, s, &target.Endpoints[0], "http/1.1")
	r := evaluate(t, target, opt)
	for _, tc := range []struct{ rule, scenario string }{
		{"R9112-6.3-11.01", "get"},
		{"R9110-6.1-01.02", "get"},
		{higherMinorRule, "higher-minor"},
		{"R9112-9.3-03.01", "nonpersistent"},
		{"R9112-9.6-02.01", "request-after-close"},
		{"R9112-9.6-02.02", "request-after-close"},
		{"R9112-9.3-02.04", "request-after-http10"},
	} {
		expectScenarioGap(t, r, tc.rule, tc.scenario, "unobservable")
	}
	for _, g := range r.Gaps {
		if g.State == "blocked" {
			t.Errorf("%s blocked: %s", g.Rule, g.Reason)
		}
	}
}

// RFC 9112 sections 9.6 and 9.8. The verifier stops observing before
// the TLS peer starts its shutdown. A late alert cannot prove closure.
func TestTLSCloseAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var gets atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		serveIdentity(w, q)
		if gets.Add(1) == 2 { // The first GET established readiness.
			// Wait for the client's observation deadline to close the socket.
			// A flush alone does not mean the client has read any bytes.
			w.(http.Flusher).Flush()
			<-q.Context().Done()
			cancel()
		}
	}))
	defer s.Close()
	target := fixture(t, s, "/file")
	opt := trustServer(t, s, &target.Endpoints[0], "http/1.1")
	opt.Timeout = 250 * time.Millisecond
	jobs, err := target.Select(nil)
	if err != nil {
		t.Fatal(err)
	}
	r := Run(ctx, target, jobs, opt)
	expectScenarioGap(t, r, "R9112-9.8-02.01", "get", "blocked")
	expectScenarioGap(t, r, "R9112-9.6-02.01", "get", "blocked")
}

// RFC 9112 sections 6.1 and 9.8. A 400 and a TCP FIN are observable
// even when the response body has no independent delimiter.
func TestTLSRejectionWithoutLength(t *testing.T) {
	s := httptest.NewTLSServer(closeCoded(withoutTLSAlert(t)))
	defer s.Close()
	target := fixture(t, s, "/rejected")
	opt := trustServer(t, s, &target.Endpoints[0], "http/1.1")
	r := evaluate(t, target, opt)
	expectRule(t, r, "R9112-6.1-10.02", "coding-and-length", "pass")
	expectRule(t, r, "R9112-6.1-09.01", "http10-coding", "pass")
	expectRule(t, r, "R9112-6.1-09.02", "http10-coding", "pass")
	if !r.Complete {
		t.Error("observed rejection and closure should complete")
	}
}

// RFC 9110 section 4.2.2. Keep the TLS scheme when removing the authority.
func TestEmptyHostHTTPS(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI == "https:///file" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		serveIdentity(w, r)
	}))
	defer s.Close()
	target := fixture(t, s, "/file")
	options := trustServer(t, s, &target.Endpoints[0], "http/1.1")
	r := evaluate(t, target, options)
	expectRule(t, r, "R9110-4.2.1-01.01", "absolute-empty-host", "pass")
}
