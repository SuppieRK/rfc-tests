package verify

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func responseForMethod(t *testing.T, method, reply string) Report {
	t.Helper()
	return publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == method {
			raw(t, w, reply)
			return
		}
		serveIdentity(w, q)
	})
}

// RFC 9110 sections 8.6 and 9.3.2 and RFC 9112 section 6.3.
// A HEAD length describes GET content. Actual content is forbidden.
func TestHeadLengthAndContentViolations(t *testing.T) {
	r := publicOrigin(t, headHandler(t, "Content-Length: 9\r\n\r\nx", false))
	expectRule(t, r, "R9110-8.6-03.02", "head", "fail")
	expectRule(t, r, "R9110-9.3.2-01.01", "head", "fail")
	expectRule(t, r, "R9112-6-01.02", "head", "fail")
	expectRule(t, r, "R9112-6.3-01.01", "head", "fail")
	expectRule(t, r, "R9112-9.6-03.01", "head", "warning")
}

// RFC 9112 section 9.2 exempts protocol switches from ordinary final response handling.
func TestProtocolSwitchAfterInterim(t *testing.T) {
	r := responseForMethod(t, "OPTIONS", "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: example\r\n\r\n")
	expectRule(t, r, "R9112-6.3-01.02", "options-interim-1", "pass")
	const id = "R9112-9.2-01.01"
	expectCoverageGap(t, r, id, "not-exercised")
	final := responseForMethod(t, "OPTIONS", "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
	expectRule(t, final, id, "options", "pass")
}

// RFC 9110 sections 5.6.7 and 8.6 and RFC 9112 sections 2, 4 and 5.
// Keep the status readable so field violations can be attributed independently.
func TestResponseHeadViolations(t *testing.T) {
	for _, tc := range []struct {
		name, reply string
		rules       []string
	}{
		{"date", "HTTP/1.1 200 OK\r\nDate: Sun,  06 Nov 1994 08:49:37 GMT", []string{"R9110-5.6.7-01.01", "R9110-5.6.7-01.02"}},
		{"length", "HTTP/1.1 200 OK\r\nContent-Length: negative", []string{"R9110-8.6-01.01"}},
		{"first field", "HTTP/1.1 200 OK\r\n X-Note: value", []string{"R9112-2.2-06.01", "R9112-5-01.01"}},
		{"bare CR", "HTTP/1.1 200 OK\r\nX-Note: a\rb", []string{"R9112-2.2-03.01", "R9112-5-01.01"}},
		{"version", "HTTP/1.11 200 OK", []string{"R9112-2.3-01.01"}},
		{"empty reason", "HTTP/1.1 200", []string{"R9112-4-01.01", "R9112-4-02.01"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := responseForMethod(t, "HEAD", tc.reply+"\r\nConnection: close\r\n\r\n")
			for _, id := range tc.rules {
				expectRule(t, r, id, "head", "fail")
			}
		})
	}
}

// RFC 9110 sections 8.6, 15.2 and 15.3.5 and RFC 9112 sections 6 and 7.4.
func TestResponseFramingViolations(t *testing.T) {
	for _, tc := range []struct {
		name, reply, scenario string
		rules                 []string
	}{
		{"interim length", "HTTP/1.1 103 Early Hints\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\n\r\n", "options-interim-1", []string{"R9110-8.6-08.01"}},
		{"interim coding", "HTTP/1.1 103 Early Hints\r\nTransfer-Encoding: chunked\r\n\r\nHTTP/1.1 200 OK\r\n\r\n", "options-interim-1", []string{"R9112-6.1-06.01"}},
		{"204 content", "HTTP/1.1 204 No Content\r\n\r\nx", "options", []string{"R9110-15.3.5-01.02", "R9112-6.3-01.03"}},
		{"204 coding", "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n", "options", []string{"R9112-6.1-06.02"}},
		{"coding and length", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\n", "options", []string{"R9112-6.2-01.01"}},
		{"repeated coding", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n", "options", []string{"R9112-6.1-02.01", "R9112-7.4-01.03"}},
		{"short chunk", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nab", "options", []string{"R9112-6.1-01.01", "R9112-7.1-01.01", "R9112-6.3-04.01"}},
		{"short body", "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab", "options", []string{"R9112-6.3-08.01"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := responseForMethod(t, "OPTIONS", tc.reply)
			for _, id := range tc.rules {
				expectRule(t, r, id, tc.scenario, "fail")
			}
		})
	}
}

// RFC 9110 section 15.2 and RFC 9112 sections 6.1 and 7.4.
func TestResponseCodingNegotiationViolations(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		switch {
		case q.Proto == "HTTP/1.0":
			raw(t, w, "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
		case q.Header.Get("TE") != "":
			raw(t, w, "HTTP/1.1 200 OK\r\nTransfer-Encoding: compress, chunked\r\n\r\n0\r\n\r\n")
		default:
			serveIdentity(w, q)
		}
	})
	expectRule(t, r, "R9110-15.2-01.01", "http10", "fail")
	expectRule(t, r, "R9112-6.1-07.01", "http10", "fail")
	expectRule(t, r, "R9112-7.4-02.01", "te-quality", "fail")
}

// RFC 9112 sections 3 and 3.3. The URI route returns an absolute link
// whose scheme, authority and path disagree with the direct binding.
func TestRequestLimitAndSelfLinkViolations(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch {
		case q.URL.Path == "/self":
			writeFixture(t, w, "https://other.example.test/elsewhere")
		case len(q.RequestURI) > 1024:
			w.WriteHeader(http.StatusRequestURITooLong)
		case len(q.RequestURI) > 128 || len(q.Method) > 8:
			w.WriteHeader(http.StatusBadRequest)
		default:
			serveIdentity(w, q)
		}
	}))
	defer s.Close()
	target := fixture(t, s, "/")
	f := &target.Suites["http1"][0]
	f.URIPath = "/self"
	f.LongestMethodBytes = 8
	f.TargetLimitBytes = 128
	r := evaluate(t, target, Options{})
	expectRule(t, r, "R9112-3-03.01", "long-method", "warning")
	expectRule(t, r, "R9112-3-04.01", "target-limit", "fail")
	expectRule(t, r, "R9112-3-05.01", "request-line-8000", "warning")
	expectRule(t, r, "R9112-3.3-02.01", "origin-uri", "fail")
	expectRule(t, r, "R9112-3.3-03.01", "origin-uri", "fail")
	expectRule(t, r, "R9112-3.3-04.01", "origin-uri", "fail")
}

// RFC 9110 section 5.1 and RFC 9112 sections 1.2, 2.2, 3.2 and 5.
// A permissive sample always serves the file and loses field values.
func TestLostFieldsAndMissingRejections(t *testing.T) {
	r := scriptedOrigin(t)
	for _, tc := range []struct{ id, scenario string }{
		{"R9110-5.1-01.01", "field-case"},
		{"R9112-1.2-02.01", "opaque-field"},
		{"R9112-2.2-04.01", "bare-cr-field"},
		{"R9110-5.5-01.01", "nul-field"},
		{"R9110-5.5-01.01", "lf-field"},
		{"R9112-2.2-07.01", "leading-field"},
		{"R9112-5.1-01.02", "field-ows"},
		{"R9112-5.2-02.01", "folded-field"},
		{"R9112-3.2-04.01", "missing-host"},
		{"R9112-3.2-04.02", "duplicate-host"},
		{"R9112-3.2-04.03", "invalid-host"},
		{"R9110-4.2.1-01.01", "absolute-empty-host"},
		{"R9110-15.2-01.01", "http10-expect"},
		{"R9112-6.3-07.01", "negative-length"},
		{"R9112-6.3-07.03", "plus-length"},
		{"R9112-6.3-07.03", "underscore-length"},
		{"R9112-5.1-02.01", "space-before-colon"},
		{"R9112-6.3-07.01", "invalid-length"},
	} {
		expectRule(t, r, tc.id, tc.scenario, "fail")
	}
	for _, scenario := range []string{"invalid-target", "target-fragment", "target-query-control"} {
		expectRule(t, r, "R9112-3.2-02.01", scenario, "warning")
		if scenario == "target-query-control" {
			expectScenarioGap(t, r, "R9112-3.2-03.01", scenario, "unobservable")
		} else {
			expectRule(t, r, "R9112-3.2-03.01", scenario, "warning")
		}
	}
}

// The standard HTTP server rejects several requests before its handler runs.
// Serve fixed replies on one local connection per exchange instead.
func scriptedOrigin(t *testing.T) Report {
	t.Helper()
	return codingOrigin(t, 0)
}

func codingOrigin(t *testing.T, refusal int) Report {
	t.Helper()
	return scriptedReplies(t, refusal, "")
}

func scriptedReplies(t *testing.T, refusal int, nulReply string) Report {
	t.Helper()
	return scriptedResponseOrigin(t, refusal, func(head string, _ *bufio.Reader) string {
		if strings.Contains(head, "X-Example: a\x00b") {
			return nulReply
		}
		return ""
	})
}

func scriptedResponseOrigin(t *testing.T, refusal int, override func(string, *bufio.Reader) string) Report {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(serveIdentity))
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := s.Listener.Accept()
			if err != nil {
				return
			}
			serveScript(t, c, refusal, override)
		}
	}()
	defer func() { closeFixture(t, s.Listener); <-done }()
	target := fixture(t, s, "/")
	target.Suites["http1"][0].FieldPath = "/field"
	target.Suites["http1"][0].EchoPath = "/echo"
	return evaluate(t, target, Options{})
}

func serveScript(t *testing.T, c net.Conn, refusal int, override func(string, *bufio.Reader) string) {
	defer closeFixture(t, c)
	if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Error(err)
		return
	}
	in := bufio.NewReader(c)
	request, err := tolerantHead(in)
	if err != nil {
		return
	}
	if reply := override(request, in); reply != "" {
		writeFixture(t, c, reply)
		return
	}
	body := identity
	switch {
	case strings.HasPrefix(request, "GET /field "):
		body = "lost"
		if strings.Contains(request, "\r\n X-Example:") {
			body = "ignored"
		} else if strings.Contains(request, "X-Example: normal") {
			body = "normal"
		}
	case strings.HasPrefix(request, "POST /echo HTTP/1.0") && strings.Contains(request, "Expect: 100-continue"):
		writeFixture(t, c, "HTTP/1.1 100 Continue\r\n\r\n")
	case strings.HasPrefix(request, "POST /echo "):
		if refuseCoding(request, refusal) {
			writeFixture(t, c, fmt.Sprintf("HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", refusal, http.StatusText(refusal)))
			return
		}
		if rejectChunkVariant(request, in) {
			writeFixture(t, c, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return
		}
		body = scriptedEcho(t, request, in)
	}
	writeFixture(t, c, fmt.Sprintf("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
}

func refuseCoding(request string, status int) bool {
	switch status {
	case 501:
		return strings.Contains(request, "Transfer-Encoding: example-unsupported,")
	case 400, 415:
		return strings.Contains(request, ", chunked\r\n")
	default:
		return false
	}
}

// Deliberately accept plain chunked uploads but reject case variations
// and valid extensions on the first chunk.
func rejectChunkVariant(request string, in *bufio.Reader) bool {
	if strings.Contains(request, "Transfer-Encoding: ChUnKeD") {
		return true
	}
	if !strings.Contains(request, "Transfer-Encoding: chunked\r\n") {
		return false
	}
	first, err := in.ReadString('\n')
	return err == nil && strings.Contains(first, ";")
}

func scriptedEcho(t *testing.T, request string, in *bufio.Reader) string {
	switch {
	case strings.Contains(request, "Content-Transfer-Encoding:"):
		return "abc"
	case strings.Contains(request, "Content-Length: 4"):
		return "test"
	case strings.Contains(request, "Transfer-Encoding: gzip,"):
		data, err := io.ReadAll(io.LimitReader(httputil.NewChunkedReader(in), 4096))
		if err != nil {
			t.Error(err)
		}
		return string(data)
	default:
		return "0123456789ab"
	}
}

// RFC 9112 sections 6.1, 6.3, 7.1, 7.2 and Appendix B.5.
// The sample returns bytes even without content and treats MIME coding as HTTP.
func TestEchoCodingViolations(t *testing.T) {
	r := scriptedOrigin(t)
	expectRule(t, r, "R9112-6.3-10.01", "zero-request", "fail")
	expectRule(t, r, "R9112-B.5-01.01", "mime-coding", "fail")
	expectRule(t, r, "R9112-6.1-08.01", "unknown-coding", "warning")
	expectRule(t, r, "R9112-7.1-04.01", "chunked-parameter", "warning")
	expectCoverageGap(t, r, "R9112-7.2-01.01", "unobservable")
	for _, f := range r.Findings {
		if f.Rule == "R9112-7.2-01.01" && f.Outcome == "fail" {
			t.Errorf("no evidence of support for %s", f.Scenario)
		}
	}
	expectRule(t, r, "R9112-7.2-01.02", "transfer-deflate", "warning")
	expectRule(t, r, "R9112-7.1-03.01", "chunked-plain", "pass")
	expectRule(t, r, "R9112-7-01.01", "chunked-mixed-case", "fail")
	expectRule(t, r, "R9112-7.1.1-02.01", "chunked-request", "fail")
}

// RFC 9112 section 7.1. Establish the fixed-length control first.
func TestRejectedValidChunkedEcho(t *testing.T) {
	r := echoOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if len(q.TransferEncoding) > 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		echoBody(w, q)
	})
	expectRule(t, r, "R9112-7.1-03.01", "chunked-plain", "fail")
}

// RFC 9112 sections 9.3 and 9.6. A declared nonpersistent listener
// closes without announcing it even when the request allows reuse.
func TestUnannouncedNonpersistentClose(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if !q.Close {
			raw(t, w, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n"+identity)
			return
		}
		serveIdentity(w, q)
	}))
	defer s.Close()
	target := fixture(t, s, "/")
	target.Suites["http1"][0].NonPersistent = true
	r := evaluate(t, target, Options{})
	expectRule(t, r, "R9112-9.6-01.01", "nonpersistent", "warning")
}

// RFC 9110 sections 5.3, 5.6.7 and 8.8.2.
func TestResponseFieldViolations(t *testing.T) {
	const format, spaces, repeated = "R9110-5.6.7-01.01", "R9110-5.6.7-01.02", "R9110-5.3-01.01"
	const date = "Thu, 01 Jan 2026 00:00:00 GMT"
	for _, tc := range []struct {
		name, field string
		values      []string
		failed      []string
	}{
		{"valid", "Last-Modified", []string{date}, nil},
		{"leap second", "Last-Modified", []string{"Sat, 31 Dec 2016 23:59:60 GMT"}, nil},
		{"mid-month", "Last-Modified", []string{"Thu, 01 Jan 2026 23:59:60 GMT"}, []string{format}},
		{"midday", "Last-Modified", []string{"Sat, 31 Dec 2016 12:59:60 GMT"}, []string{format}},
		{"wrong weekday", "Last-Modified", []string{"Sun, 31 Dec 2016 23:59:60 GMT"}, []string{format}},
		{"ISO 8601", "Last-Modified", []string{"2026-01-01T00:00:00Z"}, []string{format}},
		{"RFC 850", "Last-Modified", []string{"Thursday, 01-Jan-26 00:00:00 GMT"}, []string{format}},
		{"incomplete date", "Date", []string{"Thu, 01 Jan 2026 GMT"}, []string{format}},
		{"missing colons", "Date", []string{"Sun, 06 Nov 1994 083749 GMT"}, []string{format}},
		{"split minute", "Date", []string{"Thu,01 Jan 2026 00:0 0:00 GMT"}, []string{format, spaces}},
		{"misplaced separator", "Date", []string{"Thu,01 Jan 20 26 00:00:00 GMT"}, []string{format, spaces}},
		{"missing leading zero", "Date", []string{"Sun, 6 Nov 1994 08:49:37 GMT"}, []string{format}},
		{"space inside time", "Last-Modified", []string{"Thu, 01 Jan 2026 00:00: 00 GMT"}, []string{format, spaces}},
		{"extra space", "Last-Modified", []string{"Thu,  01 Jan 2026 00:00:00 GMT"}, []string{format, spaces}},
		{"repeated date", "Date", []string{date, date}, []string{repeated}},
		{"second date", "Date", []string{date, "yesterday"}, []string{format, repeated}},
		{"repeated tag", "ETag", []string{`"one"`, `"two"`}, []string{"R9110-8.8.3-01.01", repeated}},
		{"repeated type", "Content-Type", []string{"text/plain", "text/html"}, []string{repeated}},
		{"list field", "Vary", []string{"Accept", "Origin"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
				w.Header()[tc.field] = tc.values
				serveIdentity(w, q)
			})
			var failed []string
			for _, f := range r.Findings {
				if f.Scenario == "get" && f.Outcome == "fail" && !slices.Contains(failed, f.Rule) {
					failed = append(failed, f.Rule)
				}
			}
			slices.Sort(failed)
			slices.Sort(tc.failed)
			if !slices.Equal(failed, tc.failed) {
				t.Errorf("failed rules %v, expected %v", failed, tc.failed)
			}
		})
	}
}

// RFC 9112 sections 6.1 and 7.2. This origin distinguishes the named coding.
func TestRecognizedCodingUndecoded(t *testing.T) {
	r := codingOrigin(t, 501)
	expectRule(t, r, "R9112-6.1-08.01", "unknown-coding", "pass")
	expectRule(t, r, "R9112-7.2-01.01", "transfer-gzip", "fail")
}

// RFC 9110 section 5.3. Equal values still repeat a non-list field.
func TestRepeatedContentLength(t *testing.T) {
	r := responseForMethod(t, "HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nContent-Length: 10\r\nConnection: close\r\n\r\n")
	expectRule(t, r, "R9110-5.3-01.01", "head", "fail")
}

// RFC 9112 sections 6.1 and 7.2. The origin rejects unknown and
// compressed transfer codings with the same non-recommended status.
func TestRefusedCompression(t *testing.T) {
	for _, code := range []int{400, 415} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			r := codingOrigin(t, code)
			expectRule(t, r, "R9112-6.1-08.01", "unknown-coding", "warning")
			count := 0
			for _, g := range r.Gaps {
				if g.Rule == "R9112-7.2-01.01" && g.State == "inapplicable" {
					count++
				}
			}
			if count != 5 {
				t.Errorf("got %d inapplicable codings, want 5", count)
			}
		})
	}
}

// RFC 9110 section 5.5. The echo must actually demonstrate normalization.
func TestNULFieldEvidence(t *testing.T) {
	const id = "R9110-5.5-01.01"
	r := scriptedReplies(t, 0, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\na")
	expectScenarioGap(t, r, id, "nul-field", "blocked")
	r = scriptedReplies(t, 0, "HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\na b")
	expectRule(t, r, id, "nul-field", "pass")
}

// RFC 9110 section 5.5 and RFC 9112 section 2.2. An LF inside a field line can
// end the line, become a space or lead to a rejection. It must not remain.
func TestLFField(t *testing.T) {
	const reply = "HTTP/1.1 200 OK\r\nContent-Length: "
	for _, tc := range []struct{ reply, outcome string }{
		{reply + "1\r\n\r\na", "pass"},
		{reply + "12\r\n\r\na X-Other: b", "pass"},
		{reply + "12\r\n\r\na\nX-Other: b", "fail"},
		{badReply, "pass"},
	} {
		r := scriptedResponseOrigin(t, 0, func(head string, _ *bufio.Reader) string {
			if strings.Contains(head, "X-Example: a\nX-Other: b") {
				return tc.reply
			}
			return ""
		})
		expectRule(t, r, "R9110-5.5-01.01", "lf-field", tc.outcome)
	}
}

// RFC 9110 section 7.4. The client cannot observe a trusted gateway configuration.
func TestHTTPSOverCleartext(t *testing.T) {
	for _, tc := range []struct {
		code    int
		outcome string
	}{{200, "warning"}, {421, "pass"}} {
		r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
			if q.URL.Scheme == "https" {
				w.WriteHeader(tc.code)
				return
			}
			serveIdentity(w, q)
		})
		expectRule(t, r, "R9110-7.4-01.01", "https-over-cleartext", tc.outcome)
	}
}

// RFC 9110 section 5.6.3 and RFC 9112 section 7.1.1. Only whitespace changes.
func TestChunkExtensionWhitespace(t *testing.T) {
	r := echoOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		data, err := io.ReadAll(q.Body)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		writeFixture(t, w, string(data))
	})
	expectRule(t, r, "R9112-7.1.1-02.01", "chunked-request", "pass")
	expectRule(t, r, "R9110-5.6.3-01.01", "chunk-extension-bws", "fail")
}

// RFC 9112 section 4. A number in a non-HTTP reply cannot prove rejection.
func TestInvalidRejectionStatus(t *testing.T) {
	r := scriptedResponseOrigin(t, 0, func(head string, in *bufio.Reader) string {
		const invalid = "NOTHTTP 400 Bad\r\nContent-Length: 0\r\n\r\n"
		if strings.Contains(head, "Transfer-Encoding: example-unsupported,") {
			return "NOTHTTP 501 Bad\r\nContent-Length: 0\r\n\r\n"
		}
		if strings.Contains(head, "\r\n X-Example: ignored") || strings.Contains(head, "Content-Length: 4, 4") || strings.HasPrefix(head, "GET http://app.example.test/ ") {
			return invalid
		}
		if strings.HasPrefix(head, "POST /echo ") && strings.Contains(head, "Transfer-Encoding: chunked\r\n") {
			size, _ := in.Peek(3)
			if string(size) == "0x4" || strings.Contains(head, "Content-Length: 14\r\n") {
				return invalid
			}
		}
		return ""
	})
	for _, name := range []string{"leading-field", "coding-over-length", "prefixed-chunk-size", "unknown-coding", "equal-lengths", "absolute-form"} {
		expectRule(t, r, "R9112-4-01.01", name, "fail")
	}
}

// RFC 9110 section 7.4. No response means the reason for closing is unknown.
func TestSilentHTTPSOverCleartext(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Scheme == "https" {
			raw(t, w, "")
			return
		}
		serveIdentity(w, q)
	})
	expectScenarioGap(t, r, "R9110-7.4-01.01", "https-over-cleartext", "unobservable")
}

// RFC 9112 section 4. A number in a non-HTTP reply cannot establish HEAD support.
func TestNonHTTPHead(t *testing.T) {
	for _, code := range []string{"501", "200"} {
		r := scriptedResponseOrigin(t, 0, func(h string, _ *bufio.Reader) string {
			if strings.HasPrefix(h, "HEAD ") {
				return "NOTHTTP " + code + " Bad\r\n\r\n"
			}
			return ""
		})
		expectRule(t, r, "R9112-2.3-01.01", "head", "fail")
		expectScenarioGap(t, r, "R9110-9.1-06.01", "head", "blocked")
	}
}

// RFC 9112 section 4. A malformed status line cannot establish a 405.
func TestMalformedHeadStatus(t *testing.T) {
	for _, line := range []string{"NOTHTTP 405 Nope", "HTTP/1.1  405 Nope", "HTTP/1.1 40X Bad"} {

		r := responseForMethod(t, "HEAD", line+"\r\n\r\n")
		expectRule(t, r, statusLine, "head", "fail")
		expectScenarioGap(t, r, "R9110-9.1-06.01", "head", "blocked")
		n := 0
		for _, f := range r.Findings {
			if f.Scenario != "head" {
				continue
			}
			if f.Rule == "R9110-10.2.1-01.01" {
				t.Error("judged Allow on an unrecognized status")
			}
			if f.Rule == statusLine {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%q status verdicts: %d", line, n)
		}
	}
}

// RFC 9112 section 4. A missing final space leaves the status recognizable.
func TestHeadMissingStatusSpace(t *testing.T) {
	r := responseForMethod(t, "HEAD", "HTTP/1.1 200\r\nContent-Length: 10\r\n\r\n")
	expectRule(t, r, statusLine, "head", "fail")
	expectRule(t, r, "R9110-9.1-06.01", "head", "pass")
	n := 0
	for _, f := range r.Findings {
		if f.Scenario == "head" && f.Rule == statusLine {
			n++
		}
	}
	if n != 1 {
		t.Errorf("status verdicts: %d", n)
	}
}

// RFC 9112 sections 2.3 and 4. A higher minor version still uses the
// HTTP/1.x status line grammar (RFC 9110 section 6.2).
func TestHeadHigherMinorVersion(t *testing.T) {
	r := responseForMethod(t, "HEAD", "HTTP/1.2 200 OK\r\nContent-Length: 10\r\n\r\n")
	expectRule(t, r, "R9112-2.3-01.01", "head", "pass")
	expectRule(t, r, statusLine, "head", "pass")
	expectRule(t, r, "R9110-9.1-06.01", "head", "pass")
}

// RFC 9112 section 4. A timeout after a complete status line cannot
// erase the invalid digits already received.
func TestMalformedHeadTimeout(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Method != http.MethodHead {
			serveIdentity(w, q)
			return
		}
		c, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer closeFixture(t, c)
		writeFixture(t, c, "HTTP/1.1 40X Nope\r\n\r\n")
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.Copy(io.Discard, c)
	}))
	defer s.Close()
	r := evaluate(t, fixture(t, s, "/"), Options{Timeout: 250 * time.Millisecond})
	expectRule(t, r, statusLine, "head", "fail")
	expectScenarioGap(t, r, "R9110-9.1-06.01", "head", "blocked")
}

// RFC 9112 sections 2.1, 4 and 5.2. Header syntax is independent of
// conclusions about the method or the status code.
func TestMalformedHeadFieldSyntax(t *testing.T) {
	r := responseForMethod(t, "HEAD", "HTTP/1.1  405 Nope\r\nX: yes\r\n folded\n\r\n")
	expectRule(t, r, statusLine, "head", "fail")
	expectRule(t, r, "R9112-5.2-01.01", "head", "fail")
	expectRule(t, r, "R9112-2.1-01.01", "head", "fail")
}

func TestHeadFieldSyntaxAfterBadDigits(t *testing.T) {
	r := responseForMethod(t, "HEAD", "HTTP/1.1 40X Bad\r\nX: yes\r\n folded\r\n\r\n")
	expectRule(t, r, statusLine, "head", "fail")
	expectRule(t, r, "R9112-5.2-01.01", "head", "fail")
}

// RFC 9112 section 4. A complete line can disprove sender grammar
// even if the server never finishes the response header section.
func TestStatusBeforeTruncatedHeaders(t *testing.T) {
	for _, line := range []string{"HTTP/1.1  405 Nope", "HTTP/1.1 405", "HTTP/1.1 40X Bad"} {
		t.Run(line, func(t *testing.T) {
			r := responseForMethod(t, "HEAD", line+"\r\n")
			expectRule(t, r, statusLine, "head", "fail")
			expectScenarioGap(t, r, "R9110-9.1-06.01", "head", "blocked")
		})
	}
}

// RFC 9112 section 3.2. A successful response for another resource
// does not prove that the server silently repaired the target.
func TestInvalidTargetEvidence(t *testing.T) {
	r := scriptedResponseOrigin(t, 501, func(req string, _ *bufio.Reader) string {
		switch {
		case strings.HasPrefix(req, "GET /#x HTTP/1.1"):
			return "HTTP/1.1 301 Moved\r\nLocation: /%23x\r\nContent-Length: 0\r\n\r\n"
		case strings.HasPrefix(req, "GET /?q=\x01 HTTP/1.1"):
			return "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nother"
		}
		return ""
	})
	expectRule(t, r, "R9112-3.2-02.01", "target-fragment", "pass")
	expectRule(t, r, "R9112-3.2-03.01", "target-fragment", "pass")
	expectScenarioGap(t, r, "R9112-3.2-03.01", "target-query-control", "unobservable")
}

// RFC 9110 section 6.2. Change only the minor version of the control GET.
func TestHigherMinorVersion(t *testing.T) {
	const rule = "R9110-6.2-01.01"
	const scenario = "higher-minor"
	for _, status := range []int{200, 400, 505, 404} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			r := scriptedResponseOrigin(t, 501, func(req string, _ *bufio.Reader) string {
				if status != 200 && strings.HasPrefix(req, "GET / HTTP/1.2\r\n") {
					return fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Length: 0\r\n\r\n", status, http.StatusText(status))
				}
				return ""
			})
			switch status {
			case 200:
				expectRule(t, r, rule, scenario, "pass")
			case 404:
				expectScenarioGap(t, r, rule, scenario, "unobservable")
			default:
				expectRule(t, r, rule, scenario, "warning")
			}
		})
	}
}

// RFC 9110 section 6.2 needs a working control on the same target.
func TestHigherMinorMissingFile(t *testing.T) {
	r := publicOrigin(t, http.NotFound)
	expectCoverageGap(t, r, higherMinorRule, "blocked")
}

// RFC 9112 section 6.3. On a close-delimited response, a timeout
// cannot establish that the received prefix was the entire content.
func TestCloseDelimitedCaptureTimeout(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		var reply string
		switch {
		case q.URL.Path == "/reset":
			reply = "HTTP/1.1 205 Reset Content\r\n\r\n"
		case q.Proto == "HTTP/1.2" || strings.Contains(q.RequestURI, "#x"):
			reply = "HTTP/1.1 200 OK\r\n\r\n" + identity
		default:
			staticRepresentation(w, q)
			return
		}
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer closeFixture(t, c)
		writeFixture(t, c, reply)
		waitForClientClose(t, c)
	}))
	defer s.Close()
	target := fixture(t, s, "/file")
	target.Suites["http1"][0].SamplePaths = []string{"/reset"}
	r := evaluate(t, target, Options{Timeout: 250 * time.Millisecond})
	for _, tc := range []struct{ id, scenario string }{
		{"R9110-15.3.6-01.02", "sample"},
		{higherMinorRule, "higher-minor"},
		{"R9112-3.2-03.01", "target-fragment"},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			expectScenarioGap(t, r, tc.id, tc.scenario, "blocked")
		})
	}
}
