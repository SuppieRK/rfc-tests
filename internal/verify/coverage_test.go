package verify

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SuppieRK/rfc-tests/contracts"
)

// Exercise the same Run and Report as the CLI using only public HTTP exchanges.
func expectRule(t *testing.T, report Report, rule, scenario, outcome string) {
	t.Helper()
	for _, f := range report.Findings {
		if f.Rule == rule && f.Scenario == scenario {
			if f.Outcome != outcome {
				t.Fatalf("%s %s got %s (%s), want %s", rule, scenario, f.Outcome, f.Observed, outcome)
			}
			return
		}
	}
	t.Fatalf("no %s finding for %s", rule, scenario)
}

func TestResponseHeadGrammar(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" {
			raw(t, w, "HTTP/1.1 200 OK\r\nX-Note: a\r\n b\r\nConnection: close\r\n\r\n")
			return
		}
		writeFixture(t, w, identity)
	}))
	defer server.Close()
	report := evaluate(t, fixture(t, server, "/"), Options{})
	expectRule(t, report, "R9112-5.2-01.01", "head", "fail")
}

func publicOrigin(t *testing.T, fn http.HandlerFunc) Report {
	t.Helper()
	server := httptest.NewServer(closeCoded(fn))
	defer server.Close()
	return evaluate(t, fixture(t, server, "/file"), Options{})
}

// RFC 9112 section 6.1. The Go server keeps a connection open after a request
// with both framing fields and hides Content-Length from the handler. Close
// after every chunked or HTTP/1.0 request, so ordinary fixtures conform.
func closeCoded(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, q *http.Request) {
		// net/http accepts some malformed authorities and empty absolute URI hosts.
		authority, err := url.Parse("//" + q.Host)
		if err != nil || authority.User != nil || authority.Path != "" || (q.URL.IsAbs() && q.URL.Host == "") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if q.ProtoMajor == 1 && (q.ProtoMinor == 0 || len(q.TransferEncoding) > 0) {
			w.Header().Set("Connection", "close")
		}
		next(w, q)
	}
}

func serveIdentity(w http.ResponseWriter, r *http.Request) {
	// The verifier may close the connection as soon as it has enough evidence.
	_, _ = io.WriteString(w, identity)
}

func echoBody(w http.ResponseWriter, q *http.Request) {
	// Deliberately echo the bytes received even for truncated uploads.
	_, _ = io.Copy(w, q.Body)
}

func TestMissingHost(t *testing.T) {
	r := publicOrigin(t, serveIdentity)
	expectRule(t, r, "R9112-3.2-04.01", "missing-host", "pass")
}

func TestBadRequestFields(t *testing.T) {
	r := publicOrigin(t, serveIdentity)
	for _, tc := range []struct{ id, name string }{
		{"R9112-3.2-04.02", "duplicate-host"},
		{"R9112-3.2-04.03", "invalid-host"},
		{"R9112-5.1-02.01", "space-before-colon"},
		{"R9112-3.2-04.02", "absolute-duplicate-host"},
		{"R9112-3.2-04.03", "absolute-invalid-host"},
		{"R9112-3.2-04.01", "absolute-no-host"},
	} {
		expectRule(t, r, tc.id, tc.name, "pass")
	}
}

func TestInvalidLength(t *testing.T) {
	r := publicOrigin(t, serveIdentity)
	expectRule(t, r, "R9112-6.3-07.03", "invalid-length", "pass")
	expectRule(t, r, "R9112-6.3-07.04", "invalid-length", "pass")
}

// RFC 9112 sections 6.3 and 7.1. A complete chunked response ends
// with an empty line after any trailer fields.
func TestChunkedTrailers(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\na\r\n0123456789\r\n0\r\n"
	for _, tc := range []struct{ trailers, want string }{
		{"\r\n", "pass"},
		{"X-Note: done\r\n\r\n", "pass"},
		{"X-Note: done\r\n", "fail"},
		{"X-Note: a\x00b\r\n\r\n", "fail"},
		{"Bad Name: done\r\n\r\n", "fail"},
	} {
		r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
			if q.Method == "OPTIONS" {
				raw(t, w, response+tc.trailers)
				return
			}
			serveIdentity(w, q)
		})
		expectRule(t, r, "R9112-7.1-01.01", "options", "pass")
		expectRule(t, r, "R9112-7.1-02.01", "options", tc.want)
		expectRule(t, r, "R9112-6.3-04.01", "options", tc.want)
	}
}

func TestChunkedOutput(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "GET" && q.Host != "" {
			raw(t, w, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\na\r\n0123456789\r\n0\r\n\r\n")
			return
		}
		serveIdentity(w, q)
	})
	expectRule(t, r, "R9112-7.1-01.01", "get", "pass")
	expectRule(t, r, "R9112-7.1-02.01", "get", "pass")
	expectRule(t, r, "R9112-6.3-04.01", "get", "pass")
}

func TestAbsoluteForm(t *testing.T) {
	r := publicOrigin(t, serveIdentity)
	expectRule(t, r, "R9112-3.2.2-03.01", "absolute-form", "pass")
}

func TestRequestLineAlternatives(t *testing.T) {
	r := publicOrigin(t, serveIdentity)
	expectRule(t, r, "R9112-2.2-05.01", "initial-empty-line", "warning")
	expectRule(t, r, "R9112-3-05.01", "request-line-8000", "pass")
}

func TestHTTP10ResponseRestrictions(t *testing.T) {
	r := publicOrigin(t, serveIdentity)
	expectRule(t, r, "R9112-6.1-07.01", "http10", "pass")
	expectRule(t, r, "R9110-15.2-01.01", "http10", "pass")
	for _, f := range r.Findings {
		if f.Scenario == "http10" && f.Rule == "R9112-9.6-02.01" {
			t.Fatal("did not send Connection close")
		}
	}
}

func TestNotModified(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("If-None-Match") == "*" {
			raw(t, w, "HTTP/1.1 304 Not Modified\r\nConnection: close\r\nContent-Length: 9\r\n\r\n")
			return
		}
		w.Header().Set("ETag", `"v1"`)
		serveIdentity(w, q)
	})
	expectRule(t, r, "R9112-6.3-01.04", "not-modified", "pass")
	expectRule(t, r, "R9110-8.6-04.02", "not-modified", "fail")
	expectRule(t, r, "R9110-15.4.5-06.01", "not-modified", "fail")
}

func TestNoContent(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "OPTIONS" {
			raw(t, w, "HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return
		}
		serveIdentity(w, q)
	})
	expectRule(t, r, "R9112-6.3-01.03", "options", "pass")
	expectRule(t, r, "R9110-8.6-09.01", "options", "fail")
}

func TestPipeline(t *testing.T) {
	r := publicOrigin(t, serveIdentity)
	expectRule(t, r, "R9112-9.3.2-02.01", "pipeline", "pass")
	expectRule(t, r, "R9112-9.3-04.01", "pipeline", "pass")
}

func TestEcho(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("If-None-Match") == "*" {
			w.WriteHeader(304)
			return
		}
		if q.URL.Path == "/echo" {
			echoBody(w, q)
			return
		}
		serveIdentity(w, q)
	}))
	defer server.Close()
	data := []byte(`{"revision":"origin-1","container":"origin","targetRevision":"test",
 "endpoints":[{"id":"clear","protocol":"HTTP/1.1","transport":"tcp","destination":"` + server.Listener.Addr().String() + `","authority":"app.example.test"}],
 "suites":{"http1":[{"endpoint":"clear","path":"/file","identityHex":"30313233343536373839","echoPath":"/echo"}]}}`)
	target, err := contracts.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	r := evaluate(t, target, Options{})

	expectRule(t, r, "R9110-10.1.1-04.01", "continue", "pass")
	expectRule(t, r, "R9110-10.1.1-04.02", "continue", "pass")
	expectRule(t, r, "R9110-10.1.1-06.01", "continue", "pass")
	expectRule(t, r, "R9112-6.3-10.01", "zero-request", "pass")
	expectRule(t, r, "R9112-9.3-04.02", "fixed-request", "pass")
	expectRule(t, r, "R9112-B.5-01.01", "mime-coding", "pass")
	expectRule(t, r, "R9112-7.1.1-02.01", "chunked-request", "pass")
	expectRule(t, r, "R9112-7.1-03.01", "chunked-plain", "pass")
	expectRule(t, r, "R9112-7-01.01", "chunked-mixed-case", "pass")
	expectRule(t, r, "R9112-6.3-08.01", "fixed-request", "pass")
}

func TestLengthRequiredIsNotProofOfBadDecoding(t *testing.T) {
	server := httptest.NewServer(closeCoded(func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("If-None-Match") == "*" {
			w.WriteHeader(304)
			return
		}
		if q.URL.Path == "/echo" {
			if q.ContentLength < 0 {
				w.WriteHeader(411)
				return
			}
			echoCompleteBody(t, w, q)
			return
		}
		serveIdentity(w, q)
	}))
	defer server.Close()
	target := fixture(t, server, "/")
	target.Suites["http1"][0].EchoPath = "/echo"
	r := evaluate(t, target, Options{})
	if r.ExitCode() != 2 || r.Violations["RFC"] != 0 {
		t.Fatal(r.ExitCode(), r.Violations)
	}
}

func TestHeaderEndingDoesNotInvalidateStatus(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "HEAD" {
			raw(t, w, "HTTP/1.1 200 OK\r\nX-Note: normal\nConnection: close\r\n\r\n")
			return
		}
		serveIdentity(w, q)
	})
	expectRule(t, r, "R9112-2.1-01.01", "head", "fail")
	expectRule(t, r, "R9112-4-01.01", "head", "pass")
}

func TestStatusRange(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "HEAD" {
			raw(t, w, "HTTP/1.1 600 Custom\r\nConnection: close\r\n\r\n")
			return
		}
		serveIdentity(w, q)
	})
	expectRule(t, r, "R9110-15-01.01", "head", "fail")
}

func TestWildcardWithoutETag(t *testing.T) {
	r := publicOrigin(t, serveIdentity)
	expectRule(t, r, "R9110-13.1.2-02.02", "not-modified", "fail")
}

func TestAllowRequiresKnownGET(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "OPTIONS" {
			w.Header().Set("Allow", "POST")
			w.WriteHeader(405)
			return
		}
		serveIdentity(w, q)
	})
	expectRule(t, r, "R9110-10.2.1-01.01", "options", "fail")
}

func TestExtensionSyntax(t *testing.T) {
	for _, tc := range []struct{ extension, outcome string }{
		{";", "fail"}, {";foo=\"plain;quoted\"", "pass"}, {";foo=\"unclosed", "fail"},
	} {
		r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
			if q.Method == "OPTIONS" {
				raw(t, w, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1"+tc.extension+"\r\nx\r\n0\r\n\r\n")
				return
			}
			serveIdentity(w, q)
		})
		expectRule(t, r, "R9112-7.1.1-01.01", "options", tc.outcome)
	}
}

func TestPipelineMissingFinal(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "GET" && !q.Close {
			raw(t, w, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789HTTP/1.1 103 Early Hints\r\n\r\n")
			return
		}
		serveIdentity(w, q)
	})
	for _, g := range r.Gaps {
		if g.Rule == "R9112-9.3.2-02.01" && g.State == "blocked" {
			return
		}
	}
	t.Fatal("missing second final response must remain inconclusive")
}

func TestEchoControls(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/echo" {
			if q.ContentLength != 4 {
				w.WriteHeader(400)
				return
			}
			echoBody(w, q)
			return
		}
		if q.Header.Get("If-None-Match") != "" {
			w.WriteHeader(304)
			return
		}
		serveIdentity(w, q)
	}))
	defer server.Close()
	x := fixture(t, server, "/")
	x.Suites["http1"][0].EchoPath = "/echo"
	r := evaluate(t, x, Options{})
	expectEchoGaps(t, r)
	for _, f := range r.Findings {
		if f.Scenario == "unfinished-chunks" {
			t.Fatal("missing terminator requires a working chunked control")
		}
		if f.Scenario == "chunked-request" || f.Scenario == "chunked-mixed-case" {
			t.Fatal("extension and case results require a working control")
		}
	}
}

func expectEchoGaps(t *testing.T, r Report) {
	t.Helper()
	// The unavailable chunked control and absent ETag leave these branches untested.
	for id, mode := range map[string]string{
		"R9112-8-01.01": "echo", "R9112-6.1-08.01": "echo", "R9112-7.2-01.01": "echo",
		"R9110-13.1.1-01.03": "http", "R9110-13.1.2-01.03": "http",
	} {
		state := "not-exercised"
		if mode == "echo" {
			state = "blocked"
		}
		count := 0
		for _, g := range r.Gaps {
			if g.Rule == id && g.State == state && r.Scopes[g.Scope].Mode == mode {
				count++
			}
		}
		if count != 1 {
			t.Errorf("%s has %d %s gaps in %s", id, count, state, mode)
		}
	}

}

func TestFieldNormalization(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/field" {
			writeFixture(t, w, q.Header.Get("X-Example"))
			return
		}
		serveIdentity(w, q)
	}))
	defer server.Close()
	data := []byte(`{"revision":"origin-1","container":"origin","targetRevision":"test",
 "endpoints":[{"id":"clear","protocol":"HTTP/1.1","transport":"tcp","destination":"` + server.Listener.Addr().String() + `","authority":"app.example.test"}],
 "suites":{"http1":[{"endpoint":"clear","path":"/file","identityHex":"30313233343536373839","fieldPath":"/field"}]}}`)
	target, err := contracts.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	r := evaluate(t, target, Options{})
	expectRule(t, r, "R9112-2.2-07.01", "leading-field", "pass")
	expectRule(t, r, "R9112-5.2-02.01", "folded-field", "pass")
	expectRule(t, r, "R9112-2.2-04.01", "bare-cr-field", "pass")
	expectRule(t, r, "R9110-5.5-01.01", "nul-field", "pass")
	expectRule(t, r, "R9110-5.5-01.01", "lf-field", "pass")
	expectRule(t, r, "R9112-5.1-01.02", "field-ows", "pass")
}

// An isolated fixture can reject a malformed length but return a wrong
// status. The closure and the status code have separate RFC duties.
func TestMalformedFieldOutcomes(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(serveIdentity))
	defer closeFixture(t, server.Listener)
	go func() {
		for {
			c, err := server.Listener.Accept()
			if err != nil {
				return
			}
			go serveMalformedField(t, c)
		}
	}()
	report := evaluate(t, fixture(t, server, "/"), Options{Timeout: 300 * time.Millisecond})
	expectRule(t, report, "R9112-2.2-08.01", "missing-colon", "warning")
	expectRule(t, report, "R9112-2.2-08.02", "missing-colon", "warning")
	expectRule(t, report, "R9112-6.3-07.01", "invalid-length", "pass")
	expectRule(t, report, "R9112-6.3-07.03", "invalid-length", "fail")
}

func waitForClientClose(t *testing.T, c net.Conn) {
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Error(err)
		return
	}
	// Hold the connection open until the client disconnects or our deadline expires.
	_, _ = io.Copy(io.Discard, c)
}

func serveMalformedField(t *testing.T, c net.Conn) {
	defer closeFixture(t, c)
	b := bufio.NewReader(c)
	var request strings.Builder
	for {
		line, err := b.ReadString('\n')
		if err != nil {
			return
		}
		request.WriteString(line)
		if line == "\r\n" {
			break
		}
	}

	if strings.Contains(request.String(), "\r\nX-Example\r\n") {
		writeFixture(t, c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
		waitForClientClose(t, c)
		return
	}
	if strings.Contains(request.String(), "Content-Length: invalid") {
		writeFixture(t, c, "HTTP/1.1 422 Unknown\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}
	writeFixture(t, c, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 10\r\n\r\n0123456789")
}

func TestChangedControl(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("If-None-Match") != "" {
			raw(t, w, "HTTP/1.1 304 Not Modified\r\nETag: \"changed\"\r\nContent-Length: 3\r\nConnection: close\r\n\r\n")
			return
		}
		w.Header().Set("ETag", `"stable"`)
		serveIdentity(w, q)
	})
	for _, f := range r.Findings {
		if f.Rule == "R9110-8.6-04.02" {
			t.Fatal("different representation used for length")
		}
	}
	for _, g := range r.Gaps {
		if g.Rule == "R9110-8.6-04.02" && g.State == "blocked" {
			return
		}
	}
	t.Fatal("need an explicit gap")
}

func TestFieldWithoutColon(t *testing.T) {
	r := publicOrigin(t, serveIdentity)
	expectRule(t, r, "R9112-2.2-08.01", "missing-colon", "pass")
	expectRule(t, r, "R9112-2.2-08.02", "missing-colon", "pass")
}

func TestHalfClose(t *testing.T) {
	r := publicOrigin(t, serveIdentity)
	expectRule(t, r, "R9112-9.6-05.02", "half-close", "pass")
}

func TestBlockedPlan(t *testing.T) {
	s := httptest.NewServer(http.NotFoundHandler())
	defer s.Close()
	target := fixture(t, s, "/")
	target.Suites["http1"][0].EchoPath = "/echo"
	target.Suites["http1"][0].FieldPath = "/field"
	r := evaluate(t, target, Options{})
	for _, f := range r.Findings {
		if f.Scope != 0 || f.Scenario != "get" {
			t.Fatal("blocked scope scored", f)
		}
	}
	if r.ExitCode() != 2 {
		t.Fatal("missing route did not block checks")
	}
	for i, id := range []string{headLength, "R9112-7.1-03.01", "R9112-5.2-02.01"} {
		found := false
		for _, g := range r.Gaps {
			if g.Scope == i && g.Rule == id && g.State == "blocked" {
				found = true
			}
		}
		if !found {
			t.Errorf("missing blocked rule %s", id)
		}
	}
}

func TestRange(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Range") == "bytes=0-0" {
			w.Header().Set("Content-Range", "bytes 0-0/10")
			w.WriteHeader(206)
			writeFixture(t, w, "9")
			return
		}
		serveIdentity(w, q)
	})
	expectRule(t, r, "R9110-15.3.7.1-01.01", "single-range", "pass")
	expectRule(t, r, "R9110-15.3.7.1-01.02", "single-range", "fail")
	expectRule(t, r, "R9110-15.3.7-03.01", "single-range", "pass")
}

func TestRangeMetadata(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Range") != "" {
			w.Header().Set("Content-Range", "bytes 0-0/10")
			w.WriteHeader(206)
			writeFixture(t, w, "0")
			return
		}
		w.Header().Set("Cache-Control", "private")
		serveIdentity(w, q)
	})
	expectRule(t, r, "R9110-15.3.7-01.02", "single-range", "fail")
	expectRule(t, r, "R9110-15.3.7-01.01", "single-range", "pass")
}

func TestRangeConditions(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Range") != "" && q.Header.Get("If-None-Match") != "" {
			w.WriteHeader(206)
			return
		}
		if q.Header.Get("If-None-Match") != "" {
			w.WriteHeader(304)
			return
		}
		serveIdentity(w, q)
	})
	expectRule(t, r, "R9110-14.2-04.01", "conditional-range", "fail")
}

func TestTEPreference(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("TE") != "" {
			raw(t, w, "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\nConnection: close\r\n\r\n0\r\n\r\n")
			return
		}
		serveIdentity(w, q)
	})
	expectRule(t, r, "R9112-7.4-02.02", "te-quality", "fail")
}

func TestInvalidTarget(t *testing.T) {
	r := publicOrigin(t, serveIdentity)
	expectRule(t, r, "R9112-3.2-02.01", "invalid-target", "pass")
	expectRule(t, r, "R9112-3.2-03.01", "invalid-target", "pass")
}

func TestRuleAttribution(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.Path {
		case "/echo":
			echoBody(w, q)
		case "/field":
			writeFixture(t, w, q.Header.Get("X-Example"))
		default:
			serveIdentity(w, q)
		}
	}))
	defer s.Close()
	target := fixture(t, s, "/")
	target.Suites["http1"][0].EchoPath = "/echo"
	target.Suites["http1"][0].FieldPath = "/field"
	r := evaluate(t, target, Options{})
	want := map[string]string{
		"R9112-3.2-04.01":   "https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2",
		"R9110-9.3.2-01.01": "https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.2",
		"R9112-5.1-02.01":   "https://www.rfc-editor.org/rfc/rfc9112.html#section-5.1",
	}
	for _, f := range r.Findings {
		if f.Source == "" || f.Scenario == "" || len(f.Evidence) == 0 {
			t.Fatalf("incomplete attribution for %s: %v", f.Rule, f)
		}
		if link, ok := want[f.Rule]; ok {
			if f.Source != link {
				t.Errorf("%s links to %s", f.Rule, f.Source)
			}
			delete(want, f.Rule)
		}
	}
	if len(want) != 0 {
		t.Fatal("missing findings", want)
	}
}

func TestDelimitation(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "OPTIONS" {
			raw(t, w, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1\r\nx\r\n0\r\n\r\n")
			return
		}
		serveIdentity(w, q)
	})
	expectRule(t, r, "R9112-7.4-01.02", "options", "pass")
	expectRule(t, r, "R9112-6.1-01.01", "options", "pass")
	expectRule(t, r, "R9112-7.4-01.01", "get", "pass")
	expectRule(t, r, "R9112-6.3-11.02", "get", "pass")
}

func TestRequestGrammar(t *testing.T) {
	r := publicOrigin(t, serveIdentity)
	expectRule(t, r, "R9112-3-01.01", "get", "pass")
	expectRule(t, r, "R9112-3.2-01.01", "get", "pass")
	expectRule(t, r, "R9112-3.2.1-01.01", "get", "pass")
	expectRule(t, r, "R9110-9.1-05.01", "get", "pass")
	expectRule(t, r, "R9110-9.1-06.01", "head", "pass")
}

func TestResetContent(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "OPTIONS" {
			raw(t, w, "HTTP/1.1 205 Reset Content\r\nConnection: close\r\nContent-Length: 1\r\n\r\nx")
			return
		}
		serveIdentity(w, q)
	})
	expectRule(t, r, "R9110-15.3.6-01.02", "options", "fail")
}

func TestETagGrammar(t *testing.T) {
	for tag, outcome := range map[string]string{`W/"a"`: "pass", `w/"a"`: "fail", `"a b"`: "fail", `no-quotes`: "fail", `""`: "pass"} {
		r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) { w.Header().Set("ETag", tag); serveIdentity(w, q) })
		expectRule(t, r, "R9110-8.8.3-01.01", "get", outcome)
	}
}

func TestETagComparison(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("ETag", `"v1"`)
		http.ServeContent(w, q, "f.txt", time.Time{}, strings.NewReader(identity))
	})
	expectRule(t, r, "R9110-13.1.1-01.03", "weak-if-match", "pass")
	expectRule(t, r, "R9110-13.1.2-01.03", "weak-if-none-match", "pass")
}

func TestUnsatisfiedRange(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Range") == "bytes=10-" {
			w.Header().Set("Content-Range", "bytes */9")
			w.WriteHeader(416)
			return
		}
		http.ServeContent(w, q, "f.txt", time.Time{}, strings.NewReader(identity))
	})
	expectRule(t, r, "R9110-14.4-03.02", "unsatisfied-range", "warning")
	expectRule(t, r, "R9110-14.2-07.01", "unsatisfied-range", "pass")
}

func TestServerOptions(t *testing.T) {
	r := publicOrigin(t, serveIdentity)
	expectRule(t, r, "R9112-3.2.4-01.01", "server-options", "pass")
}

func TestConnectionLifecycle(t *testing.T) {
	r := publicOrigin(t, serveIdentity)
	expectRule(t, r, "R9112-9-01.01", "pipeline", "pass")
	expectRule(t, r, "R9112-9.1-01.01", "pipeline", "pass")
	expectRule(t, r, "R9112-9.6-01.01", "get", "pass")
	for _, id := range []string{"R9112-9.6-02.01", "R9112-9.6-02.02", "R9112-9.6-04.01", "R9112-9.6-04.02"} {
		expectRule(t, r, id, "request-after-close", "pass")
	}
	expectRule(t, r, "R9112-9.3-02.04", "request-after-http10", "pass")
}

func echoOrigin(t *testing.T, fn http.HandlerFunc) Report {
	t.Helper()
	s := httptest.NewServer(closeCoded(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/echo" {
			fn(w, q)
			return
		}
		if q.Header.Get("If-None-Match") == "*" {
			w.WriteHeader(304)
			return
		}
		serveIdentity(w, q)
	}))
	defer s.Close()
	target := fixture(t, s, "/")
	target.Suites["http1"][0].EchoPath = "/echo"
	return evaluate(t, target, Options{})
}

func echoCompleteBody(t *testing.T, w http.ResponseWriter, q *http.Request) {
	data, err := io.ReadAll(q.Body)
	if err != nil {
		w.WriteHeader(400)
		return
	}
	if _, err := w.Write(data); err != nil {
		t.Error(err)
	}
}

func TestTruncatedEcho(t *testing.T) {
	for _, reject := range []bool{true, false} {
		r := echoOrigin(t, func(w http.ResponseWriter, q *http.Request) {
			data, err := io.ReadAll(q.Body)
			if err != nil && reject {
				w.WriteHeader(400)
				return
			}
			if _, err := w.Write(data); err != nil {
				t.Error(err)
			}
		})
		outcome := "pass"
		if !reject {
			outcome = "fail"
		}
		expectRule(t, r, "R9112-6.3-09.01", "short-upload", outcome)
		expectRule(t, r, "R9112-6.3-09.02", "short-upload", "pass")
		expectRule(t, r, "R9112-9.6-05.01", "short-upload", outcome)
		expectRule(t, r, "R9112-8-01.01", "unfinished-chunks", outcome)
	}
}

func TestTransferCodingErrors(t *testing.T) {
	r := echoOrigin(t, echoBody)
	expectRule(t, r, "R9112-6.1-08.01", "unknown-coding", "pass")
	expectRule(t, r, "R9112-7.1-04.01", "chunked-parameter", "pass")
}

func TestLengthAlternatives(t *testing.T) {
	r := echoOrigin(t, echoBody)
	for _, g := range r.Gaps {
		if g.Rule == "R9112-6.3-07.02" && g.State == "inapplicable" {
			return
		}
	}
	t.Fatal("a rejected identical length list is permitted")
}

func TestCompression(t *testing.T) {
	r := echoOrigin(t, echoBody)
	for _, name := range []string{"compress", "x-compress", "gzip", "x-gzip", "deflate"} {
		found := false
		for _, g := range r.Gaps {
			if g.Rule == "R9112-7.2-01.01" && g.State == "inapplicable" && strings.HasPrefix(g.Reason, name+" ") {
				found = true
			}
		}
		if !found {
			t.Errorf("missing unsupported coding %s", name)
		}
	}
}

func TestSelfLink(t *testing.T) {
	for _, wrong := range []bool{false, true} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			if q.URL.Path != "/self" {
				serveIdentity(w, q)
				return
			}
			host := q.Host
			if host == "" {
				host = "one.test"
			}
			if wrong && q.URL.IsAbs() {
				host = "two.test"
			}
			writeFixture(t, w, "http://"+host+q.URL.RequestURI())
		}))
		defer s.Close()
		target, err := contracts.Parse([]byte(`{"revision":"origin-1","container":"origin","targetRevision":"demo",
 "endpoints":[{"id":"h1","protocol":"HTTP/1.1","transport":"tcp","destination":"` + s.Listener.Addr().String() + `","authority":"one.test"}],
 "suites":{"http1":[{"endpoint":"h1","path":"/","identityHex":"30313233343536373839","uriPath":"/self","alternateAuthority":"two.test"}]}}`))
		if err != nil {
			t.Fatal(err)
		}
		r := evaluate(t, target, Options{})
		outcome := "pass"
		if wrong {
			outcome = "fail"
		}
		expectRule(t, r, "R9112-3.2.2-02.01", "absolute-authority", outcome)
		expectRule(t, r, "R9112-3.3-01.01", "absolute-authority", outcome)
		expectRule(t, r, "R9112-3.3-02.01", "origin-uri", "pass")
		expectRule(t, r, "R9112-3.3-03.01", "origin-uri", "pass")
		expectRule(t, r, "R9112-3.3-04.01", "origin-uri", "pass")
		expectRule(t, r, "R9112-3.3-05.01", "empty-authority", "pass")
		expectRule(t, r, "R9112-3.3-05.03", "origin-uri", "pass")
	}
}

func TestDeclaredLimits(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch {
		case q.Method == "get":
			w.WriteHeader(405)
		case len(q.Method) > 8:
			w.WriteHeader(501)
		case len(q.RequestURI) > 128:
			w.WriteHeader(414)
		default:
			serveIdentity(w, q)
		}
	}))
	defer s.Close()
	target, err := contracts.Parse([]byte(`{"revision":"origin-1","container":"origin","targetRevision":"demo",
 "endpoints":[{"id":"h1","protocol":"HTTP/1.1","transport":"tcp","destination":"` + s.Listener.Addr().String() + `","authority":"one.test"}],
 "suites":{"http1":[{"endpoint":"h1","path":"/","identityHex":"30313233343536373839","longestMethodBytes":8,"targetLimitBytes":128}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	r := evaluate(t, target, Options{})
	expectRule(t, r, "R9112-3-03.01", "long-method", "pass")
	expectRule(t, r, "R9112-3-04.01", "target-limit", "pass")
	expectRule(t, r, "R9112-3.1-01.01", "method-case", "pass")
}

func mediaFixture(t *testing.T, media, encoding, body string) Report {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", media)
		if encoding != "" {
			w.Header().Set("Content-Transfer-Encoding", encoding)
		}
		w.Header().Set("MIME-Version", "1.0")
		writeFixture(t, w, body)
	}))
	defer s.Close()
	target := fixture(t, s, "/")
	target.Suites["http1"][0].IdentityHex = fmt.Sprintf("%x", body)
	return evaluate(t, target, Options{})
}
func TestEnclosedMessage(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nX-Note: a\r\n b\r\nContent-Length: 1\r\n\r\nx"
	r := mediaFixture(t, "message/http", "binary", response)
	expectRule(t, r, "R9112-10.1-01.01", "get", "pass")
	expectRule(t, r, "R9112-10.1-01.02", "get", "pass")
	expectRule(t, r, "R9112-B.1-01.02", "get", "pass")
	r = mediaFixture(t, "message/http", "binary", response+response)
	expectRule(t, r, "R9112-10.1-01.01", "get", "fail")
	r = mediaFixture(t, "message/http", "base64", "QQ==")
	expectRule(t, r, "R9112-10.1-01.02", "get", "fail")
}

func TestEnclosedSequence(t *testing.T) {
	const response = "HTTP/1.1 204 No Content\r\n\r\n"
	const request = "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"
	for _, tc := range []struct{ body, want string }{
		{response + response, "pass"}, {request + request, "pass"}, {request + response, "fail"},
	} {
		r := mediaFixture(t, "application/http", "binary", tc.body)
		expectRule(t, r, "R9112-10.2-01.01", "get", tc.want)
	}
}

func TestMIMELineRules(t *testing.T) {
	r := mediaFixture(t, "text/plain", "7bit", "first\nsecond")
	expectRule(t, r, "R9112-B.1-01.02", "get", "fail")
	for _, line := range []string{"page", strings.Repeat("x", 999)} {
		body := "--part\r\nContent-Type: text/html\r\nContent-Location: https://example.test/\r\n\r\n" + line + "\r\n--part--\r\n"
		r = mediaFixture(t, `multipart/related; type="text/html"; boundary=part`, "7bit", body)
		outcome := "pass"
		if len(line) > 998 {
			outcome = "fail"
		}
		expectRule(t, r, "R9112-B.6-01.01", "get", outcome)
	}
}

func TestEchoOptions(t *testing.T) {
	r := echoOrigin(t, echoBody)
	expectRule(t, r, "R9112-6-01.01", "options-body", "pass")
}

func TestLegacyClosure(t *testing.T) {
	r := publicOrigin(t, serveIdentity)
	expectRule(t, r, "R9112-9.3-02.04", "http10", "pass")
}

func TestNonPersistent(t *testing.T) {
	for _, signal := range []bool{false, true} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			if !q.Close && q.Proto == "HTTP/1.1" {
				field := ""
				if signal {
					field = "Connection: close\r\n"
				}
				raw(t, w, "HTTP/1.1 200 OK\r\n"+field+"Content-Length: 10\r\n\r\n"+identity)
				return
			}
			serveIdentity(w, q)
		}))
		defer s.Close()
		target := fixture(t, s, "/")
		target.Suites["http1"][0].NonPersistent = true
		r := evaluate(t, target, Options{})
		outcome := "pass"
		if !signal {
			outcome = "fail"
		}
		expectRule(t, r, "R9112-9.3-01.01", "nonpersistent", "warning")
		expectRule(t, r, "R9112-9.3-03.01", "head", "pass")
		expectRule(t, r, "R9112-9.3-03.01", "nonpersistent", outcome)
	}
}

func TestReplyAfterSignaledClose(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if !q.Close && q.RequestURI == "/file" && q.Method == "GET" && q.Proto == "HTTP/1.1" {
			raw(t, w, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 10\r\n\r\n"+identity+"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 10\r\n\r\n")
			return
		}
		serveIdentity(w, q)
	})
	for _, f := range r.Findings {
		if f.Rule == "R9112-9.6-04.02" && f.Outcome == "fail" {
			t.Fatal("already queued safe requests can be processed concurrently")
		}
	}
}

func TestEnclosedField(t *testing.T) {
	for _, value := range []string{"a b", "a  b", "ab"} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			if q.URL.Path != "/message" {
				serveIdentity(w, q)
				return
			}
			b, err := io.ReadAll(q.Body)
			if err != nil {
				t.Error(err)
				return
			}
			if strings.Contains(string(b), "X-Example: normal") {
				writeFixture(t, w, "normal")
				return
			}
			writeFixture(t, w, value)
		}))
		defer s.Close()
		target := fixture(t, s, "/")
		target.Suites["http1"][0].MessagePath = "/message"
		r := evaluate(t, target, Options{})
		outcome := "pass"
		if value == "ab" {
			outcome = "fail"
		}
		expectRule(t, r, "R9112-10.1-01.03", "embedded-fold", outcome)
	}
}

func TestObservedTimeout(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "OPTIONS" {
			raw(t, w, "HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		serveIdentity(w, q)
	})
	expectRule(t, r, "R9112-9.5-02.01", "options", "pass")
}

func TestAlternateReadiness(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Host == "alt.test" {
			w.WriteHeader(404)
			return
		}
		if q.URL.Path == "/self" {
			writeFixture(t, w, "http://"+q.Host+q.URL.RequestURI())
			return
		}
		serveIdentity(w, q)
	}))
	defer s.Close()
	target := fixture(t, s, "/")
	target.Suites["http1"][0].URIPath = "/self"
	target.Suites["http1"][0].AlternateAuthority = "alt.test"
	r := evaluate(t, target, Options{})
	expectRule(t, r, "R9112-3.3-03.01", "origin-uri", "pass")
	if len(r.Scopes) != 3 || r.Scopes[2].Gate != "blocked" {
		t.Fatalf("expected separate blocked authority preflight, got %v", r.Scopes)
	}
	for _, f := range r.Findings {
		if f.Scope == 2 {
			t.Fatal("blocked scope scored")
		}
	}
}

func TestMethodCaseWithoutLimit(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "get" {
			w.WriteHeader(501)
			return
		}
		serveIdentity(w, q)
	})
	expectRule(t, r, "R9112-3.1-01.01", "method-case", "pass")
}

func TestBusyFixture(t *testing.T) {
	for _, closeConn := range []bool{false, true} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			if q.URL.Path == "/busy" {
				if closeConn {
					w.Header().Set("Connection", "close")
				}
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(503)
				return
			}
			serveIdentity(w, q)
		}))
		defer s.Close()
		target := fixture(t, s, "/")
		target.Suites["http1"][0].BusyPath = "/busy"
		r := evaluate(t, target, Options{})
		outcome := "pass"
		if closeConn {
			outcome = "warning"
		}
		expectRule(t, r, "R9112-9.5-04.01", "temporary-busy", outcome)
	}
}

func TestOptionalDispatch(t *testing.T) {
	for _, status := range []int{400, 404} {
		server := httptest.NewUnstartedServer(closeCoded(func(w http.ResponseWriter, q *http.Request) {
			switch {
			case q.Method == "get":
				w.WriteHeader(400)
			case q.RequestURI == "*":
				w.WriteHeader(status)
			case q.Header.Get("If-None-Match") == "*":
				w.WriteHeader(304)
			default:
				serveIdentity(w, q)
			}
		}))
		server.Config.DisableGeneralOptionsHandler = true
		server.Start()
		r := evaluate(t, fixture(t, server, "/file"), Options{})
		server.Close()
		expectRule(t, r, "R9112-3.1-01.01", "method-case", "pass")
		if r.ExitCode() != 0 {
			t.Fatalf("OPTIONS * returned %d, exit %d: %v", status, r.ExitCode(), r.Gaps)
		}
		found := false
		for _, g := range r.Gaps {
			if g.Rule == "R9112-3.2.4-01.01" && g.State == "unobservable" && strings.Contains(g.Reason, strconv.Itoa(status)) {
				found = true
			}
		}
		if !found {
			t.Fatal("server-wide handling is unknown")
		}
	}
}

func TestSilentUploadClose(t *testing.T) {
	r := echoOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		data, err := io.ReadAll(q.Body)
		if err != nil {
			raw(t, w, "")
			return
		}
		if _, err := w.Write(data); err != nil {
			t.Error(err)
		}
	})
	expectRule(t, r, "R9112-6.3-09.01", "short-upload", "pass")
	expectRule(t, r, "R9112-6.3-09.02", "short-upload", "pass")
	expectRule(t, r, "R9112-9.6-05.01", "short-upload", "pass")
	expectRule(t, r, "R9112-8-01.01", "unfinished-chunks", "pass")
	// The standard server refuses an empty member before the handler runs.
	expectRule(t, r, "R9110-5.6.1-01.01", "coding-trailing-comma", "fail")
	expectScenarioGap(t, r, "R9110-5.6.3-01.01", "chunk-extension-bws", "unobservable")
	if !r.Complete || r.Violations["RFC"] != 1 {
		t.Fatal(r.Gaps)
	}
}

func TestConnectionEnd(t *testing.T) {
	for _, tc := range []struct {
		name, reply, end string
		exit             int
	}{
		{"complete", "Content-Length: 0\r\n\r\n", "EOF", 0},
		{"close delimited", "\r\nbody", "EOF", 0},
		{"complete reset", "Content-Length: 0\r\n\r\n", "TCP reset", 0},
		{"timeout", "Content-Length: 0\r\n\r\n", "timeout", 2},
		{"partial reset", "Content-Length: 10\r\n\r\nab", "TCP reset", 2},
		{"partial EOF", "Content-Length: 10\r\n\r\nab", "EOF", 1},
		{"unfinished response", "Transfer-Encoding: chunked\r\n\r\n1\r\nx\r\n", "EOF", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(closeCoded(connectionEndHandler(t, tc.reply, tc.end)))
			defer server.Close()
			r := evaluate(t, fixture(t, server, "/file"), Options{Timeout: 300 * time.Millisecond})
			if r.ExitCode() != tc.exit {
				t.Fatalf("exit %d, want %d", r.ExitCode(), tc.exit)
			}
			for _, rule := range []string{"R9112-9.6-02.01", "R9112-9.6-04.01"} {
				expectConnectionEnd(t, r, rule, tc.end, tc.exit != 0)
			}
		})
	}
}

func connectionEndHandler(t *testing.T, reply, end string) http.HandlerFunc {
	return func(w http.ResponseWriter, q *http.Request) {
		if q.Method != "OPTIONS" {
			if q.Header.Get("If-None-Match") == "*" {
				w.WriteHeader(304)
				return
			}
			serveIdentity(w, q)
			return
		}
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer closeFixture(t, c)
		writeFixture(t, c, "HTTP/1.1 200 OK\r\nConnection: close\r\n"+reply)
		switch end {
		case "TCP reset":
			if err := c.(*net.TCPConn).SetLinger(0); err != nil {
				t.Error(err)
			}
		case "timeout":
			waitForClientClose(t, c)
		}
	}
}

func expectConnectionEnd(t *testing.T, r Report, rule, end string, blocked bool) {
	t.Helper()
	if blocked {
		for _, g := range r.Gaps {
			if g.Rule == rule && g.State == "blocked" && strings.Contains(g.Reason, "options") && strings.Contains(g.Reason, end) {
				return
			}
		}
	} else {
		for _, f := range r.Findings {
			if f.Rule == rule && f.Scenario == "options" && f.Outcome == "pass" && strings.Contains(f.Observed, end) {
				return
			}
		}
	}
	t.Fatalf("%s not reported for %s", end, rule)
}

func TestOriginClock(t *testing.T) {
	for _, tc := range []struct {
		clock, send bool
		rule, want  string
	}{
		{true, false, "R9110-6.6.1-01.01", "fail"},
		{true, true, "R9110-6.6.1-01.01", "pass"},
		{false, false, "R9110-6.6.1-02.01", "pass"},
		{false, true, "R9110-6.6.1-02.01", "fail"},
	} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			if !tc.send {
				w.Header()["Date"] = nil
			}
			serveIdentity(w, q)
		}))
		target, err := contracts.Parse([]byte(fmt.Sprintf(`{"revision":"origin-1","container":"origin","targetRevision":"test",
    "endpoints":[{"id":"clear","protocol":"HTTP/1.1","transport":"tcp","destination":"%s","authority":"app.test"}],
    "suites":{"http1":[{"endpoint":"clear","path":"/","hasClock":%t,"identityHex":"30313233343536373839"}]}}`, s.Listener.Addr(), tc.clock)))
		if err != nil {
			s.Close()
			t.Fatal(err)
		}
		r := evaluate(t, target, Options{})
		s.Close()
		expectRule(t, r, tc.rule, "get", tc.want)
	}
}

func TestIncompleteUploadReply(t *testing.T) {
	r := echoOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		data, err := io.ReadAll(q.Body)
		if err != nil {
			raw(t, w, "HTTP/1.1 400 Bad Request\r\nContent-Length: 8\r\n\r\nab")
			return
		}
		if _, err := w.Write(data); err != nil {
			t.Error(err)
		}
	})
	// The response head is complete, but the body cannot establish
	// how the origin handled the interrupted upload.
	for scenario, id := range map[string]string{"short-upload": "R9112-6.3-09.01", "unfinished-chunks": "R9112-8-01.01"} {
		expectRule(t, r, "R9110-8.6-01.01", scenario, "pass")
		expectScenarioGap(t, r, id, scenario, "blocked")
		for _, f := range r.Findings {
			if f.Scenario == scenario && (f.Rule == id || f.Rule == "R9112-9.6-05.01" || f.Rule == "R9112-6.3-09.02") {
				t.Errorf("incomplete reply produced a verdict for %s", f.Rule)
			}
		}
	}
	expectRule(t, r, "R9110-5.6.3-01.01", "chunk-extension-bws", "fail")
	expectRule(t, r, "R9110-5.6.1-01.01", "coding-trailing-comma", "fail")
	if r.Complete || r.ExitCode() != 1 || r.Violations["RFC"] != 2 {
		t.Fatal(r.ExitCode())
	}
}

func TestIndeterminateDispatch(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		switch {
		case q.Method == "get", len(q.RequestURI) > 7900:
			w.WriteHeader(404)
		case q.Header.Get("If-None-Match") == "*":
			w.WriteHeader(304)
		default:
			serveIdentity(w, q)
		}
	})
	for _, id := range []string{"R9112-3.1-01.01", "R9112-3-05.01"} {
		found := false
		for _, g := range r.Gaps {
			if g.Rule == id && g.State == "unobservable" && strings.Contains(g.Reason, "404") {
				found = true
			}
		}
		if !found {
			t.Error(id, "ambiguous 404 must be unobservable")
		}
	}
	if r.ExitCode() != 0 {
		t.Errorf("exit %d", r.ExitCode())
	}
}

// RFC 9112 sections 10.1 and 10.2. Incomplete enclosed messages do not
// establish the number of messages in a representation.
func TestEnclosedBoundaries(t *testing.T) {
	for _, tc := range []struct{ media, body, id string }{
		{"message/http", "HTTP/1.1 200 OK\r\n", "R9112-10.1-01.01"},
		{"application/http", "GET / HTTP/1.1\r\n", "R9112-10.2-01.01"},
	} {
		r := mediaFixture(t, tc.media, "binary", tc.body)
		expectCoverageGap(t, r, tc.id, "blocked")
	}
}

// RFC 9112 Appendix B.1 distinguishes duplicate declarations from a
// single MIME version that the validator cannot interpret.
func TestMIMEVersionEvidence(t *testing.T) {
	for _, versions := range [][]string{{"1.0", "1.0"}, {"2.0"}} {
		r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			for _, version := range versions {
				w.Header().Add("MIME-Version", version)
			}
			serveIdentity(w, q)
		})
		if len(versions) > 1 {
			expectRule(t, r, "R9112-B.1-01.02", "get", "fail")
		} else {
			expectCoverageGap(t, r, "R9112-B.1-01.02", "blocked")
		}
	}
}

// RFC 9110 section 7.6.1. Connection options are scoped to one hop.
func TestConnectionOptions(t *testing.T) {
	for _, tc := range []struct{ options, nomination, metadata string }{
		{"keep-alive, close", "pass", "pass"},
		{"etag, close", "fail", "fail"},
	} {
		r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
			w.Header().Set("Keep-Alive", "timeout=5")
			w.Header().Set("Connection", tc.options)
			serveIdentity(w, q)
		})
		expectRule(t, r, "R9110-7.6.1-01.01", "get", tc.nomination)
		expectRule(t, r, "R9110-7.6.1-02.01", "get", tc.metadata)
	}
}

// RFC 9112 section 7.1.2. The public route returns only a header value.
func TestTrailerSeparation(t *testing.T) {
	for _, merge := range []bool{false, true} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			if q.URL.Path != "/field" {
				serveIdentity(w, q)
				return
			}
			_, _ = io.Copy(io.Discard, q.Body)
			value := q.Header.Get("X-Example")
			if merge && value == "" {
				value = q.Trailer.Get("X-Example")
			}
			writeFixture(t, w, value)
		}))
		target := fixture(t, s, "/file")
		target.Suites["http1"][0].FieldPath = "/field"
		r := evaluate(t, target, Options{})
		s.Close()
		want := "pass"
		if merge {
			want = "fail"
		}
		expectRule(t, r, "R9112-7.1.2-01.01", "trailer-as-header", want)
	}
}

// RFC 9112 sections 4, 3.3 and 10.1. Optional routes need HTTP status evidence too.
func TestOptionalRouteInvalidStatus(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.Path {
		case "/message":
			body, err := io.ReadAll(q.Body)
			if err != nil {
				t.Error(err)
				return
			}
			if strings.Contains(string(body), "X-Example: normal") {
				writeFixture(t, w, "normal")
				return
			}
			raw(t, w, "NOTHTTP 200 Bad\r\nContent-Length: 3\r\n\r\na b")
		case "/self":
			if q.Host == "" {
				raw(t, w, "NOTHTTP 400 Bad\r\nContent-Length: 0\r\n\r\n")
				return
			}
			writeFixture(t, w, "http://"+q.Host+q.URL.RequestURI())
		default:
			serveIdentity(w, q)
		}
	}))
	defer s.Close()
	target := fixture(t, s, "/")
	target.Suites["http1"][0].URIPath = "/self"
	target.Suites["http1"][0].MessagePath = "/message"
	r := evaluate(t, target, Options{})
	for _, tc := range []struct{ name, id string }{{"embedded-fold", "R9112-10.1-01.03"}, {"empty-authority", emptyAuthorityRule}} {
		expectRule(t, r, statusLine, tc.name, "fail")
		expectScenarioGap(t, r, tc.id, tc.name, "blocked")
	}
}
