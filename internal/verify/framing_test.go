package verify

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// RFC 9112 sections 6.1, 6.3 and 7.1. The standard server rejects invalid
// framing. The fixture closes where the standard server would not.
func TestRequestFraming(t *testing.T) {
	r := echoOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		echoCompleteBody(t, w, q)
	})
	for _, tc := range []struct{ id, scenario string }{
		{"R9112-6.1-10.02", "coding-and-length"},
		{"R9112-6.1-09.02", "http10-coding"},
		{"R9112-6.3-03.01", "coding-over-length"},
		{"R9112-6.3-07.01", "differing-lengths"},
		{"R9112-6.3-07.03", "differing-length-list"},
		{"R9112-6.3-07.04", "differing-lengths"},
		{"R9112-7.1-01.01", "prefixed-chunk-size"},
		{"R9112-7.1-01.01", "signed-chunk-size"},
		{"R9112-7.1-03.02", "large-chunk-size"},
	} {
		expectRule(t, r, tc.id, tc.scenario, "pass")
	}
	// The standard server returns 501, as section 6.1 recommends.
	expectCoverageGap(t, r, "R9112-6.3-05.01", "unobservable")
	// Go rejects the padded extension independently of these framing decisions.
	expectRule(t, r, "R9110-5.6.3-01.01", "chunk-extension-bws", "fail")
	// It also refuses an empty member in the list of codings.
	expectRule(t, r, "R9110-5.6.1-01.01", "coding-trailing-comma", "fail")
	if !r.Complete || r.InventoryComplete || r.ExitCode() != 1 || r.Violations["RFC"] != 2 {
		t.Fatalf("complete %v, inventory complete %v, exit %d: %v", r.Complete, r.InventoryComplete, r.ExitCode(), r.Gaps)
	}
}

// A handler that keeps every connection open exposes the standard server.
func TestOpenConnectionAfterBothFramingFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(serveIdentity))
	defer server.Close()
	r := evaluate(t, fixture(t, server, "/file"), Options{})
	expectRule(t, r, "R9112-6.1-10.02", "coding-and-length", "fail")
}

// Ignore every framing error and answer each request on an open connection.
func TestToleratedFraming(t *testing.T) {
	for _, status := range []int{200, 400, 501} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			r := tolerantOrigin(t, status)
			for _, name := range []string{"host-alpha-port", "host-open-literal", "host-userinfo", "host-slash"} {
				expectRule(t, r, "R9112-3.2-04.03", name, "fail")
			}
			expectRule(t, r, "R9112-6.1-10.02", "coding-and-length", "fail")
			expectRule(t, r, "R9112-6.1-09.02", "http10-coding", "fail")
			for _, name := range []string{"invalid-length", "differing-lengths", "differing-length-list", "plus-length", "negative-length", "underscore-length"} {
				expectRule(t, r, "R9112-6.3-07.04", name, "fail")
			}
			switch status {
			case 200:
				expectRule(t, r, "R9112-6.3-05.01", "coding-without-chunked", "fail")
				expectRule(t, r, "R9112-6.3-05.01", "chunked-not-final", "fail")
				expectRule(t, r, "R9112-6.3-07.01", "differing-lengths", "fail")
				expectCoverageGap(t, r, "R9112-6.1-09.01", "unobservable")
			case 400:
				expectRule(t, r, "R9112-6.3-05.01", "chunked-not-final", "pass")
				expectRule(t, r, "R9112-6.3-05.02", "chunked-not-final", "fail")
				expectRule(t, r, "R9112-6.3-07.01", "differing-lengths", "fail")
				expectRule(t, r, "R9112-6.1-09.01", "http10-coding", "pass")
			case 501:
				expectCoverageGap(t, r, "R9112-6.3-05.01", "unobservable")
				expectCoverageGap(t, r, "R9112-6.3-05.02", "unobservable")
			}
		})
	}
}

// RFC 9112 section 9.6. Closure without a response says nothing about the
// status or the order of events, so no framing rule receives a verdict.
// The echo route of this origin does answer, so its scenarios are left out.
func TestUnansweredFraming(t *testing.T) {
	r := tolerantOrigin(t, 0)
	rules := []string{
		"R9112-6.1-09.01", "R9112-6.1-09.02", "R9112-6.1-10.02", "R9112-6.3-05.01",
		"R9112-6.3-05.02", "R9112-6.3-07.03",
	}
	for _, id := range rules {
		expectCoverageGap(t, r, id, "blocked")
	}
	for _, f := range r.Findings {
		if r.Scopes[f.Scope].Mode == "http" && slices.Contains(rules, f.Rule) {
			t.Errorf("verdict without a response: %v", f)
		}
	}
}

// Prefer Content-Length and truncate chunk sizes to 64 bits.
func TestMisreadContent(t *testing.T) {
	r := tolerantOrigin(t, 200)
	expectRule(t, r, "R9112-7.1-03.01", "chunked-plain", "pass")
	expectRule(t, r, "R9112-6.3-03.01", "coding-over-length", "fail")
	expectRule(t, r, "R9112-7.1-01.01", "prefixed-chunk-size", "warning")
	expectRule(t, r, "R9112-7.1-01.01", "signed-chunk-size", "warning")
	expectRule(t, r, "R9112-7.1-03.02", "large-chunk-size", "fail")
}

// Without a connection there is no response and no closure to judge.
func TestFollowWithoutConnection(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(serveIdentity))
	target := fixture(t, server, "/file")
	server.Close()
	jobs, err := target.Select(nil)
	if err != nil {
		t.Fatal(err)
	}
	f := Options{Timeout: time.Second}.follow(t.Context(), jobs[0], audit{}, "GET /file HTTP/1.1\r\n\r\n")
	if _, known := f.closed(); f.err == nil || f.answered() || known {
		t.Fatalf("error %v, answered %v, closure known %v", f.err, f.answered(), known)
	}
}

// RFC 9112 sections 9.3 and 9.6. Ignore every reason to close, and announce
// closure without carrying it out.
func TestRequestAfterClose(t *testing.T) {
	r := tolerantOrigin(t, keepOpen)
	for _, id := range []string{"R9112-9.6-02.01", "R9112-9.6-02.02", "R9112-9.6-04.01", "R9112-9.6-04.02"} {
		expectRule(t, r, id, "request-after-close", "fail")
	}
	expectRule(t, r, "R9112-9.3-02.04", "request-after-http10", "fail")
}

// RFC 9112 section 7.1. A size read as zero ends the content early. The
// remaining bytes would then start another request.
func TestChunkSizeReadAsZero(t *testing.T) {
	r := echoOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		data, err := io.ReadAll(q.Body)
		if err == nil {
			writeFixture(t, w, string(data))
		}
	})
	expectRule(t, r, "R9112-7.1-01.01", "prefixed-chunk-size", "warning")
	expectRule(t, r, "R9112-7.1-01.01", "signed-chunk-size", "warning")
	// No content does not show how a server read an incomplete large chunk.
	expectCoverageGap(t, r, "R9112-7.1-03.02", "unobservable")
}

// A complete response alone cannot show what the server does next.
func TestUnknownClosureIsBlocked(t *testing.T) {
	for _, tc := range []struct {
		name          string
		f             followed
		closed, known bool
	}{
		{"no response", followed{err: io.ErrUnexpectedEOF}, false, false},
		{"silent", followed{observation: complete(200, ""), next: observation{end: readTimeout}}, false, false},
		{"closed", followed{observation: complete(200, ""), next: observation{end: tcpReset}}, true, true},
		{"already closed", followed{observation: complete(400, orderlyEOF)}, true, true},
		{"idle timeout", followed{observation: complete(200, ""), next: observation{raw: []byte("x"), code: 408}}, false, false},
		{"answered", followed{observation: complete(200, ""), next: observation{raw: []byte("x"), code: 404}}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if closed, known := tc.f.closed(); closed != tc.closed || known != tc.known {
				t.Fatalf("closed %v, known %v", closed, known)
			}
		})
	}
}

func complete(code int, end transportEnd) observation {
	return observation{code: code, fields: http.Header{"Content-Length": {"0"}}, end: end}
}

// keepOpen makes the tolerant origin ignore Connection: close. It closes an
// idle connection only later, so ordinary checks do not wait for a timeout.
const keepOpen = -1

func tolerantOrigin(t *testing.T, status int) Report {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(serveIdentity))
	defer closeFixture(t, s.Listener)
	go func() {
		for {
			c, err := s.Listener.Accept()
			if err != nil {
				return
			}
			go serveTolerant(c, status)
		}
	}()
	target := fixture(t, s, "/")
	if status != keepOpen {
		target.Suites["http1"][0].EchoPath = "/echo"
	}
	return evaluate(t, target, Options{Timeout: 500 * time.Millisecond})
}

// The client can disconnect as soon as it has enough evidence.
func serveTolerant(c net.Conn, status int) {
	defer func() { _ = c.Close() }()
	if c.SetDeadline(time.Now().Add(5*time.Second)) != nil {
		return
	}
	in := bufio.NewReader(c)
	for {
		head, err := tolerantHead(in)
		if err != nil {
			return
		}
		body := tolerantBody(head, in)
		code := tolerantStatus(head, status)
		// Status 0 closes without an answer.
		if code == 0 {
			return
		}
		if !strings.HasPrefix(head, "POST /echo ") {
			body = identity
		}
		if _, err = fmt.Fprintf(c, "HTTP/1.1 %d Example\r\n%sContent-Length: %d\r\n\r\n%s", code, tolerantClose(head, status), len(body), body); err != nil {
			return
		}
		if status == keepOpen {
			_ = c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		} else if strings.Contains(head, "Connection: close") {
			return
		}
	}
}

func tolerantHead(in *bufio.Reader) (string, error) {
	var b strings.Builder
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return "", err
		}
		// RFC 9112 section 2.2. Ignore an empty line before a request.
		if line == "\r\n" && b.Len() == 0 {
			continue
		}
		b.WriteString(line)
		if line == "\r\n" {
			return b.String(), nil
		}
	}
}

func tolerantClose(head string, status int) string {
	if status == keepOpen && strings.Contains(head, "Connection: close") {
		return "Connection: close\r\n"
	}
	return ""
}

// Apply the configured status only to file requests with a framing field.
func tolerantStatus(head string, status int) int {
	if status != keepOpen && !strings.HasPrefix(head, "POST /echo ") && (strings.Contains(head, "Transfer-Encoding:") || strings.Contains(head, "Content-Length:")) {
		return status
	}
	return 200
}

func tolerantBody(head string, in *bufio.Reader) string {
	if _, value, ok := strings.Cut(head, "Content-Length: "); ok {
		value, _, _ = strings.Cut(value, "\r\n")
		value, _, _ = strings.Cut(value, ",")
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil || n < 0 {
			return ""
		}
		// The declared length can be far larger than the content.
		var b strings.Builder
		_, _ = io.CopyN(&b, in, n)
		return b.String()
	}
	if !strings.Contains(strings.ToLower(head), "chunked\r\n") {
		return ""
	}
	var b strings.Builder
	for {
		n := tolerantSize(in)
		if n > 0 {
			_, _ = io.CopyN(&b, in, n)
		}
		if _, err := in.Discard(2); n == 0 || err != nil {
			return b.String()
		}
	}
}

// Keep only the low 64 bits, and accept a sign or a radix prefix.
func tolerantSize(in *bufio.Reader) int64 {
	line, _ := in.ReadString('\n')
	size, _, _ := strings.Cut(strings.TrimSpace(line), ";")
	size = strings.TrimPrefix(strings.TrimPrefix(size, "+"), "0x")
	if len(size) > 16 {
		size = size[len(size)-16:]
	}
	n, err := strconv.ParseInt(size, 16, 64)
	if err != nil {
		return 0
	}
	return n
}

// RFC 9112 sections 6.3 and 9.8. The status arrives before the undelimited body.
func TestTLSCodingStatus(t *testing.T) {
	r := bareFramingOrigin(t, "Transfer-Encoding: gzip", "HTTP/1.1 200 OK")
	expectRule(t, r, "R9112-6.3-05.01", "coding-without-chunked", "fail")
}

func bareFramingOrigin(t *testing.T, match, status string) Report {
	t.Helper()
	cert := httptest.NewTLSServer(http.HandlerFunc(serveIdentity))
	defer cert.Close()
	s := httptest.NewUnstartedServer(nil)
	defer closeFixture(t, s.Listener)
	go func() {
		for {
			c, err := s.Listener.Accept()
			if err != nil {
				return
			}
			go func() {
				tcp := c.(*net.TCPConn)
				defer func() { _ = tcp.Close() }()
				stream := tls.Server(tcp, cert.TLS)
				_ = stream.SetDeadline(time.Now().Add(3 * time.Second))
				head, err := tolerantHead(bufio.NewReader(stream))
				if err != nil {
					return
				}
				reply := "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n" + identity
				if strings.Contains(head, match) {
					reply = status + "\r\nConnection: close\r\n\r\n"
				}
				_, _ = io.WriteString(stream, reply)
				_ = tcp.CloseWrite()
				_, _ = io.Copy(io.Discard, tcp)
			}()
		}
	}()
	target := fixture(t, s, "/file")
	opt := trustServer(t, cert, &target.Endpoints[0], "http/1.1")
	return evaluate(t, target, opt)
}

func TestTLSNonHTTPRejection(t *testing.T) {
	r := bareFramingOrigin(t, "Transfer-Encoding: chunked", "NOTHTTP 400 Bad Request")
	expectRule(t, r, "R9112-4-01.01", "coding-and-length", "fail")
	for _, f := range r.Findings {
		if f.Scenario == "coding-and-length" && f.Rule == "R9112-6.1-10.02" && f.Outcome == "pass" {
			t.Error("non-HTTP line accepted as rejection")
		}
	}
}

func TestTLSBareOrdinaryGET(t *testing.T) {
	r := bareFramingOrigin(t, "GET /file HTTP/1.0", "HTTP/1.1 400 Bad Request")
	expectScenarioGap(t, r, "R9112-9.3-02.04", "request-after-http10", "unobservable")
}

// RFC 9112 sections 3.2 and 4. A number in a non-HTTP reply is not a rejection.
func TestHostRequiresHTTPStatus(t *testing.T) {
	r := bareFramingOrigin(t, "Host: host:port", "NOTHTTP 400 Bad Request")
	expectRule(t, r, "R9112-4-01.01", "host-alpha-port", "fail")
	expectScenarioGap(t, r, "R9112-3.2-04.03", "host-alpha-port", "blocked")
}

// RFC 9112 section 9.6. Both messages arrive in one TLS record before
// the server can read a second request.
func TestUnsolicitedReplyAfterClose(t *testing.T) {
	for _, extra := range []string{"HTTP/1.1 200 OK", "NOTHTTP 200 OK", "HTTP/1.1 100 Continue"} {
		s := httptest.NewTLSServer(closeCoded(func(w http.ResponseWriter, q *http.Request) {
			if q.Method == "GET" && q.Close {
				raw(t, w, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n"+identity+extra+"\r\nContent-Length: 0\r\n\r\n")
				return
			}
			staticRepresentation(w, q)
		}))
		target := fixture(t, s, "/")
		opt := trustServer(t, s, &target.Endpoints[0], "http/1.1")
		r := evaluate(t, target, opt)
		s.Close()
		expectScenarioGap(t, r, "R9112-9.6-02.02", "request-after-close", "unobservable")
		for _, id := range []string{"R9112-9.6-02.01", "R9112-9.6-04.01"} {
			if extra == "HTTP/1.1 200 OK" {
				expectRule(t, r, id, "request-after-close", "fail")
			} else {
				expectScenarioGap(t, r, id, "request-after-close", "unobservable")
			}
		}
		if strings.HasPrefix(extra, "NOTHTTP") {
			expectRule(t, r, "R9112-4-01.01", "request-after-close-followup", "fail")
		}
	}
}

// RFC 9112 sections 4 and 9.6. A malformed interim line cannot turn
// received bytes into evidence that the peer closed without replying.
func TestMalformedFollowupInterim(t *testing.T) {
	r := followupOrigin(t, "NOTHTTP 100 Continue\r\n\r\nHTTP/1.1 200 OK")
	expectRule(t, r, "R9112-4-01.01", "request-after-close-followup", "fail")
	for _, id := range []string{"R9112-9.6-02.01", "R9112-9.6-02.02"} {
		expectScenarioGap(t, r, id, "request-after-close", "blocked")
	}
}

func followupOrigin(t *testing.T, status string) Report {
	t.Helper()
	return reuseOrigin(t, status, false)
}

func reuseOrigin(t *testing.T, status string, mixedOnly bool) Report {
	t.Helper()
	return publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if mixedOnly && q.Header.Get("Connection") != "Close" {
			serveIdentity(w, q)
			return
		}
		if q.Method != "GET" || !q.Close || q.ProtoMinor != 1 || q.RequestURI != "/file" || len(q.Header) > 2 {
			serveIdentity(w, q)
			return
		}
		c, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer closeFixture(t, c)
		_ = c.SetDeadline(time.Now().Add(250 * time.Millisecond))
		writeFixture(t, c, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n"+identity)
		if _, err := tolerantHead(rw.Reader); err == nil {
			writeFixture(t, c, status+"\r\nContent-Length: 0\r\n\r\n")
		}
	})
}

// RFC 9110 section 15 and RFC 9112 section 4 are independent.
func TestInvalidFollowupStatus(t *testing.T) {
	r := followupOrigin(t, "HTTP/1.1 600 Invalid")
	expectRule(t, r, "R9110-15-01.01", "request-after-close-followup", "fail")
	r = followupOrigin(t, "HTTP/1.1 xyz Invalid")
	expectRule(t, r, "R9112-4-01.01", "request-after-close-followup", "fail")
}

// RFC 9112 section 4. The sender must include the final SP, even
// when the recipient can identify the status without a reason phrase.
func TestRejectionWithoutReasonSpace(t *testing.T) {
	r := bareFramingOrigin(t, "Host: host:port", "HTTP/1.1 400")
	expectRule(t, r, "R9112-4-01.01", "host-alpha-port", "fail")
	expectRule(t, r, "R9112-3.2-04.03", "host-alpha-port", "pass")
}

// RFC 9112 section 4. A number after an unknown version cannot
// establish rejection even when it happens to be 400.
func TestAmbiguousRejectionStatus(t *testing.T) {
	for _, tc := range []struct{ request, scenario, rule string }{
		{"get /", "method-case", "R9112-3.1-01.01"},
		{"% HTTP/1.1", "invalid-target", "R9112-3.2-02.01"},
		{"OPTIONS *", "server-options", asteriskFormRule},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			r := bareFramingOrigin(t, tc.request, "NOTHTTP 400 Bad")
			expectRule(t, r, "R9112-4-01.01", tc.scenario, "fail")
			expectScenarioGap(t, r, tc.rule, tc.scenario, "blocked")
		})
	}
}

// RFC 9112 section 9.6. A second final response can span TLS records.
func TestSplitUnsolicitedReply(t *testing.T) {
	for _, end := range []string{"Content-Length: 0\r\n\r\n", "\r\nbody"} {
		t.Run(end, func(t *testing.T) { checkSplitReply(t, end) })
	}
}
func checkSplitReply(t *testing.T, end string) {
	t.Helper()
	s := httptest.NewTLSServer(closeCoded(func(w http.ResponseWriter, q *http.Request) {
		if q.Method != "GET" || !q.Close {
			staticRepresentation(w, q)
			return
		}
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer closeFixture(t, c)
		writeFixture(t, c, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n"+identity+"HTTP/1.1 200")
		writeFixture(t, c, " OK\r\n"+end)
	}))
	defer s.Close()
	target := fixture(t, s, "/")
	opt := trustServer(t, s, &target.Endpoints[0], "http/1.1")
	r := evaluate(t, target, opt)
	expectRule(t, r, "R9112-9.6-02.01", "request-after-close", "fail")
	expectRule(t, r, "R9112-9.6-04.01", "request-after-close", "fail")
	expectScenarioGap(t, r, "R9112-9.6-02.02", "request-after-close", "unobservable")
}

// RFC 9112 section 6.3. EOF does not supply a successor to a 1xx response.
func TestUnfinishedInterimResponse(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "OPTIONS" && q.RequestURI == "/file" {
			raw(t, w, "HTTP/1.1 100 Continue\r\n\r\n")
			return
		}
		serveIdentity(w, q)
	})
	for _, id := range []string{"R9112-6.3-01.02", "R9110-15.2-01.02"} {
		expectScenarioGap(t, r, id, "options-control-interim-1", "unobservable")
	}
}
