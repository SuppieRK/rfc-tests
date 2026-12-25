package verify

import (
	"bufio"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// RFC 9112 section 6.1. Each spelling still sends both framing fields.
var bothFramingScenarios = []string{
	"coding-space-and-length", "coding-tab-and-length", "coding-case-and-length",
	"coding-leading-comma-and-length", "coding-trailing-comma-and-length", "coding-fold-and-length",
	"coding-parameter-and-length", "coding-repeated-and-length", "coding-unknown-and-length",
	"coding-identity-and-length", "coding-empty-and-length", "coding-lines-and-length",
	"coding-vtab-and-length", "coding-formfeed-and-length", "coding-nul-and-length",
}

func TestCodingSpellingsWithLength(t *testing.T) {
	closing := publicOrigin(t, serveIdentity)
	open := tolerantOrigin(t, 200)
	silent := tolerantOrigin(t, 0)
	for _, name := range bothFramingScenarios {
		expectRule(t, closing, "R9112-6.1-10.02", name, "pass")
		expectRule(t, open, "R9112-6.1-10.02", name, "fail")
		expectScenarioGap(t, silent, "R9112-6.1-10.02", name, "unobservable")
	}
}

// RFC 9112 section 6.1. The order of the fields, an invalid length and the
// data after the content do not change the duty to close.
func TestBothFramingVariants(t *testing.T) {
	closing := publicOrigin(t, serveIdentity)
	open := tolerantOrigin(t, 200)
	for _, tc := range []struct{ id, name string }{
		{"R9112-6.1-10.02", "length-after-coding"},
		{"R9112-6.1-10.02", "coding-and-signed-length"},
		{"R9112-6.1-10.02", "coding-and-invalid-length"},
		{"R9112-6.1-10.02", "coding-and-short-length"},
		{"R9112-6.1-10.02", "coding-and-length-pipelined"},
		{"R9112-6.1-09.02", "http10-coding-and-length"},
	} {
		expectRule(t, closing, tc.id, tc.name, "pass")
		expectRule(t, open, tc.id, tc.name, "fail")
	}
}

// RFC 9112 section 6.3, item 4. An unusual final coding must not be read as
// chunked or ignored.
func TestUnusualFinalCoding(t *testing.T) {
	names := []string{"coding-unknown", "coding-identity", "coding-empty", "coding-lines"}
	accepting, refusing := tolerantOrigin(t, 200), tolerantOrigin(t, 400)
	unsupported, silent := tolerantOrigin(t, 501), tolerantOrigin(t, 0)
	closing := publicOrigin(t, serveIdentity)
	for _, name := range names {
		expectRule(t, accepting, "R9112-6.3-05.01", name, "fail")
		expectRule(t, refusing, "R9112-6.3-05.01", name, "pass")
		expectRule(t, refusing, "R9112-6.3-05.02", name, "fail")
		expectScenarioGap(t, unsupported, "R9112-6.3-05.01", name, "unobservable")
		expectScenarioGap(t, silent, "R9112-6.3-05.01", name, "unobservable")
		expectScenarioGap(t, silent, "R9112-6.3-05.02", name, "unobservable")
		expectScenarioGap(t, closing, "R9112-6.3-05.01", name, "unobservable")
	}
}

// RFC 9112 section 6.3, item 5. Only decimal digits make a Content-Length.
func TestUnusualLengths(t *testing.T) {
	closing := publicOrigin(t, serveIdentity)
	accepting, silent := tolerantOrigin(t, 200), tolerantOrigin(t, 0)
	for _, name := range []string{"hex-length", "octal-length", "spaced-length", "formfeed-length", "minus-zero-length", "empty-length"} {
		for _, id := range []string{"R9112-6.3-07.01", "R9112-6.3-07.03", "R9112-6.3-07.04"} {
			expectRule(t, closing, id, name, "pass")
			expectRule(t, accepting, id, name, "fail")
			expectScenarioGap(t, silent, id, name, "unobservable")
		}
	}
}

// RFC 9112 sections 2.2, 3.2 and 5.1.
func TestAmbiguousHeaderSection(t *testing.T) {
	closing, accepting := publicOrigin(t, serveIdentity), tolerantOrigin(t, 200)
	for _, tc := range []struct{ id, name, accepted string }{
		{"R9112-5.1-02.01", "coding-space-before-colon", "fail"},
		{"R9112-3.2-04.03", "host-list", "fail"},
		{"R9112-2.2-08.01", "request-line-in-fields", "warning"},
	} {
		expectRule(t, closing, tc.id, tc.name, "pass")
		expectRule(t, accepting, tc.id, tc.name, tc.accepted)
	}
}

// asContent makes the origin treat a header section as content of the previous
// request. It sends no answer.
const asContent = "content"

// Answer each header section on one connection and never read any content.
// The reply function sees the header section and its position.
func unreadOrigin(t *testing.T, reply func(head string, n int) string) Report {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(serveIdentity))
	defer closeFixture(t, s.Listener)
	go func() {
		for {
			c, err := s.Listener.Accept()
			if err != nil {
				return
			}
			go serveUnread(c, reply)
		}
	}()
	return evaluate(t, fixture(t, s, "/file"), Options{Timeout: 400 * time.Millisecond})
}

func serveUnread(c net.Conn, reply func(head string, n int) string) {
	defer func() { _ = c.Close() }()
	if c.SetDeadline(time.Now().Add(2*time.Second)) != nil {
		return
	}
	in := bufio.NewReader(c)
	for n := 0; ; n++ {
		head, err := tolerantHead(in)
		if err != nil {
			return
		}
		text := reply(head, n)
		if text == asContent {
			continue
		}
		if _, err = io.WriteString(c, text); err != nil || text == "" || strings.Contains(head+text, "Connection: close") {
			return
		}
	}
}

func identityReply(head string, status int) string {
	text := fmt.Sprintf("HTTP/1.1 %d Example\r\nContent-Length: %d\r\n\r\n", status, len(identity))
	if strings.HasPrefix(head, "HEAD ") {
		return text
	}
	return text + identity
}

func hostStatus(head string) int {
	if strings.Contains(head, "\r\nHost:") {
		return 200
	}
	return 400
}

var contentScenarios = []string{
	"get-content", "head-content", "options-content", "post-content", "expect-content",
	"upgrade-content", "chunked-content", "late-content", "rejected-content", "pipelined-content",
}

// RFC 9112 section 9.3. Content left on the connection is misread as the
// next request, whether that request is then refused or answered.
func TestUnreadContent(t *testing.T) {
	refused := unreadOrigin(t, func(head string, _ int) string { return identityReply(head, hostStatus(head)) })
	answered := unreadOrigin(t, func(head string, _ int) string { return identityReply(head, 200) })
	for _, name := range contentScenarios {
		expectRule(t, refused, "R9112-9.3-04.02", name, "fail")
		expectRule(t, answered, "R9112-9.3-04.02", name, "fail")
	}
}

// RFC 9112 section 9.3. Reading the content and closing are both allowed.
func TestReadContent(t *testing.T) {
	reading := publicOrigin(t, serveIdentity)
	closing := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Connection", "close")
		serveIdentity(w, q)
	})
	for _, name := range contentScenarios {
		expectRule(t, reading, "R9112-9.3-04.02", name, "pass")
		if name != "pipelined-content" {
			expectRule(t, closing, "R9112-9.3-04.02", name, "pass")
		}
	}
	// The request with content was never answered.
	expectScenarioGap(t, closing, "R9112-9.3-04.02", "pipelined-content", "unobservable")
}

// RFC 9112 section 9.3. Only the known file or a refusal of a valid GET
// shows which octets the server read as the next request.
func TestUnclearContent(t *testing.T) {
	for name, fn := range map[string]func(string, int) string{
		"silent": func(string, int) string { return "" },
		"busy": func(head string, n int) string {
			if n > 0 {
				return "HTTP/1.1 503 Busy\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
			}
			return identityReply(head, 200)
		},
		"switching": func(string, int) string { return "HTTP/1.1 101 Switching Protocols\r\n\r\n" },
		"truncated": func(string, int) string { return "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\ntest" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel() // Each case waits on its own server.
			r := unreadOrigin(t, func(head string, n int) string {
				// Only the request content under test has 23 octets.
				if strings.Contains(head, "Content-Length: 23\r\n") || n > 0 {
					return fn(head, n)
				}
				return identityReply(head, 200)
			})
			for _, scenario := range []string{"get-content", "post-content"} {
				expectScenarioGap(t, r, "R9112-9.3-04.02", scenario, "unobservable")
			}
		})
	}
}

// RFC 9112 sections 5.1 and 6.3. The lengths are decimal, and whitespace
// around the value is not part of it.
func TestValidLengthSpellings(t *testing.T) {
	cases := []struct{ name, id, line string }{
		{"length-not-octal", "R9112-6.3-08.01", "Content-Length: 010"},
		{"length-double-zero", "R9112-6.3-08.01", "Content-Length: 00"},
		{"length-tight", "R9112-5.1-01.02", "Content-Length:4"},
		{"length-padded", "R9112-5.1-01.02", "Content-Length: \t4 \t"},
	}
	echo := echoOrigin(t, func(w http.ResponseWriter, q *http.Request) { echoCompleteBody(t, w, q) })
	for _, tc := range cases {
		short := scriptedResponseOrigin(t, 0, func(head string, _ *bufio.Reader) string {
			if strings.Contains(head, tc.line+"\r\n") {
				return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nte"
			}
			return ""
		})
		expectRule(t, echo, tc.id, tc.name, "pass")
		expectRule(t, short, tc.id, tc.name, "fail")
	}
}

// RFC 9110 section 8.6 allows rejecting a repeated length. RFC 9112 section
// 6.3 leaves a server that accepts it only one length to use.
func TestRepeatedLengths(t *testing.T) {
	names := []string{"equal-lengths", "equal-lengths-three", "equal-length-lines"}
	for _, tc := range []struct{ reply, outcome string }{
		{decodedReply, "pass"}, {emptyReply, "fail"}, {badReply, "inapplicable"}, {busyReply, "blocked"},
	} {
		r := scriptedResponseOrigin(t, 0, func(head string, _ *bufio.Reader) string {
			if strings.Contains(head, "Content-Length: 4, 4") || strings.Count(head, "Content-Length: 4\r\n") > 1 {
				return tc.reply
			}
			return ""
		})
		for _, name := range names {
			expectOutcome(t, r, "R9112-6.3-07.02", name, tc.outcome)
		}
	}
}

const (
	decodedReply = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntest"
	emptyReply   = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	rawReply     = "HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n4\r\ntest\r\n0\r\n\r\n"
	badReply     = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
	unknownReply = "HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\n\r\n"
	busyReply    = "HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n"
)

// Give one reply to every echo request whose header section matches.
func codedReplies(t *testing.T, match func(head string) bool, text string) Report {
	t.Helper()
	return scriptedResponseOrigin(t, 0, func(head string, _ *bufio.Reader) string {
		if strings.HasPrefix(head, "POST /echo ") && match(head) {
			return text
		}
		return ""
	})
}

// RFC 9112 section 6.3, item 3. Content-Length never frames the content next
// to Transfer-Encoding. Section 6.1 allows a rejection instead.
func TestSpelledCodingPrecedence(t *testing.T) {
	both := func(head string) bool {
		return strings.Contains(head, "Transfer-Encoding:") && strings.Contains(head, "Content-Length: 14\r\n")
	}
	for _, tc := range []struct{ reply, outcome string }{
		{decodedReply, "pass"}, {rawReply, "fail"}, {badReply, "inapplicable"}, {unknownReply, "inapplicable"}, {emptyReply, "unobservable"}, {busyReply, "unobservable"},
	} {
		r := codedReplies(t, both, tc.reply)
		for _, name := range bothFramingScenarios {
			name = strings.Replace(name, "-and-", "-over-", 1)
			expectOutcome(t, r, "R9112-6.3-03.01", name, tc.outcome)
		}
	}
}

// RFC 9110 section 5.1. A different field name has a different meaning.
func TestUnderscoredCoding(t *testing.T) {
	for _, tc := range []struct{ reply, outcome string }{
		{rawReply, "pass"}, {decodedReply, "fail"}, {badReply, "unobservable"},
	} {
		r := codedReplies(t, func(head string) bool { return strings.Contains(head, "Transfer_Encoding:") }, tc.reply)
		expectOutcome(t, r, "R9112-6.3-08.01", "coding-underscore", tc.outcome)
	}
}

// RFC 9112 sections 5.1, 5.2 and 6.3, RFC 9110 sections 5.5 and 5.6.1.
func TestSpelledCodingAlone(t *testing.T) {
	valid := map[string]string{decodedReply: "pass", emptyReply: "fail", badReply: "fail", unknownReply: "fail", busyReply: "unobservable"}
	either := map[string]string{decodedReply: "pass", emptyReply: "fail", badReply: "pass", unknownReply: "unobservable", busyReply: "unobservable"}
	invalid := map[string]string{decodedReply: "warning", emptyReply: "fail", badReply: "pass", unknownReply: "unobservable", busyReply: "unobservable"}
	for _, text := range []string{decodedReply, emptyReply, badReply, unknownReply, busyReply} {
		r := codedReplies(t, func(head string) bool {
			return strings.Contains(head, "ransfer-Encoding:") && !strings.Contains(head, "Content-Length:") && !strings.Contains(head, "Transfer-Encoding: chunked\r\n")
		}, text)
		for _, tc := range []struct {
			name, id string
			want     map[string]string
		}{
			{"coding-space", "R9112-5.1-01.02", valid},
			{"coding-tab", "R9112-5.1-01.02", valid},
			{"coding-leading-comma", "R9110-5.6.1-01.01", valid},
			{"coding-trailing-comma", "R9110-5.6.1-01.01", valid},
			{"coding-fold", "R9112-5.2-02.01", either},
			{"coding-nul", "R9110-5.5-01.01", either},
			{"coding-vtab", "R9112-6.3-05.01", invalid},
			{"coding-formfeed", "R9112-6.3-05.01", invalid},
		} {
			expectOutcome(t, r, tc.id, tc.name, tc.want[text])
		}
	}
}

func contentReply(text string) string {
	return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(text), text)
}

// Give each chunked echo request the reply configured for its exact content.
func chunkReplies(t *testing.T, replies map[string]string) Report {
	t.Helper()
	return scriptedResponseOrigin(t, 0, func(head string, in *bufio.Reader) string {
		if !strings.HasPrefix(head, "POST /echo ") || !strings.Contains(head, "\r\nTransfer-Encoding: chunked\r\n") {
			return ""
		}
		for body, text := range replies {
			if startsWith(in, body) {
				return text
			}
		}
		return ""
	})
}

// Compare one octet at a time, so a different body never leaves this waiting.
func startsWith(in *bufio.Reader, body string) bool {
	for n := 1; n <= len(body); n++ {
		if data, err := in.Peek(n); err != nil || data[n-1] != body[n-1] {
			return false
		}
	}
	return true
}

// RFC 9112 sections 2.2, 7.1 and 7.1.1. Tolerance earns a warning. Reading
// other octets than the declared ones, or a line ended by CR, is a violation.
func TestMalformedChunks(t *testing.T) {
	const size, extension, bareCR = "R9112-7.1-01.01", "R9112-7.1.1-01.01", "R9112-2.2-04.01"
	const end = "\r\n0\r\n\r\n"
	cases := []struct{ name, id, body, accepted, outcome, other, otherOutcome string }{
		{"underscore-chunk-size", size, "0_4\r\ntest" + end, "test", "warning", "", "warning"},
		{"negative-chunk-size", size, "-4\r\ntest" + end, "test", "warning", "", "warning"},
		{"space-before-chunk-size", size, " 4\r\ntest" + end, "test", "warning", "", "warning"},
		{"space-after-chunk-size", size, "4 \r\ntest" + end, "test", "warning", "", "warning"},
		{"empty-chunk-extension", extension, "4;\r\ntest" + end, "test", "warning", "", "warning"},
		{"unnamed-chunk-extension", extension, "4;=x\r\ntest" + end, "test", "warning", "", "warning"},
		{"control-chunk-extension", extension, "4;a\x00b\r\ntest" + end, "test", "warning", "", "warning"},
		{"chunk-data-lf", size, "4\r\ntest\n0\r\n\r\n", "test", "warning", "test\n0", "fail"},
		{"chunk-data-unterminated", size, "4\r\ntest0\r\n\r\n", "test", "warning", "test0", "fail"},
		{"chunk-data-other-end", size, "4\r\ntestxx0\r\n\r\n", "test", "warning", "testxx", "fail"},
		{"chunk-data-overrun", size, "4\r\ntestxx" + end, "test", "warning", "testxx", "fail"},
		{"chunk-size-lf", size, "4\ntest" + end, "test", "warning", "", "warning"},
		{"chunk-size-cr", bareCR, "4\rtest" + end, "test", "fail", "", "unobservable"},
		{"chunk-extension-lf", extension, "4;a\nb\r\nZ\r\n3\r\n0\r\n" + end, "Z\r\n3", "warning", "b\r\nZ0\r\n", "warning"},
		{"chunk-extension-cr", bareCR, "4;a\rb\r\nZ\r\n3\r\n0\r\n" + end, "b\r\nZ0\r\n", "fail", "Z\r\n3", "unobservable"},
	}
	accepted, others, refused := map[string]string{}, map[string]string{}, map[string]string{}
	for _, tc := range cases {
		accepted[tc.body], others[tc.body], refused[tc.body] = contentReply(tc.accepted), contentReply(tc.other), badReply
	}
	first, second, third := chunkReplies(t, accepted), chunkReplies(t, others), chunkReplies(t, refused)
	for _, tc := range cases {
		expectRule(t, first, tc.id, tc.name, tc.outcome)
		expectOutcome(t, second, tc.id, tc.name, tc.otherOutcome)
		expectRule(t, third, tc.id, tc.name, "pass")
	}
}

// RFC 9112 section 7.1. A size is hexadecimal whatever its first digit is.
func TestChunkSizeLeadingZeros(t *testing.T) {
	const body = "010\r\n0123456789abcdef\r\n0\r\n\r\n"
	for _, tc := range []struct{ reply, outcome string }{
		{contentReply("0123456789abcdef"), "pass"}, {contentReply("01234567"), "fail"}, {badReply, "fail"},
	} {
		r := chunkReplies(t, map[string]string{body: tc.reply})
		expectRule(t, r, "R9112-7.1-01.01", "chunk-size-leading-zeros", tc.outcome)
	}
}

// RFC 9112 section 7.1.2. The Host field has no rule that lets a trailer
// replace it.
func TestHostTrailer(t *testing.T) {
	const id, scenario = "R9112-7.1.2-01.01", "host-trailer"
	header := selfOrigin(t, func(q *http.Request) string { return q.Host })
	expectRule(t, header, id, scenario, "pass")
	trailer := selfOrigin(t, func(q *http.Request) string {
		if len(q.TransferEncoding) == 0 {
			return q.Host
		}
		if _, err := io.Copy(io.Discard, q.Body); err != nil {
			t.Error(err)
		}
		return q.Trailer.Get("Host")
	})
	expectRule(t, trailer, id, scenario, "fail")
	other := selfOrigin(t, func(q *http.Request) string {
		if len(q.TransferEncoding) == 0 {
			return q.Host
		}
		return "other.test"
	})
	expectScenarioGap(t, other, id, scenario, "unobservable")
}

// Return a self link with the authority that the function selects.
func selfOrigin(t *testing.T, authority func(*http.Request) string) Report {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path != "/self" {
			serveIdentity(w, q)
			return
		}
		writeFixture(t, w, "http://"+authority(q)+q.URL.RequestURI())
	}))
	defer s.Close()
	target := fixture(t, s, "/")
	target.Suites["http1"][0].URIPath = "/self"
	return evaluate(t, target, Options{})
}

func expectOutcome(t *testing.T, r Report, id, scenario, outcome string) {
	t.Helper()
	switch outcome {
	case "pass", "warning", "fail":
		expectRule(t, r, id, scenario, outcome)
	default:
		expectScenarioGap(t, r, id, scenario, outcome)
	}
}

// Decode the extension cases for real. Only the end of the size line varies.
// A reader that is strict elsewhere must get through the content either way.
func TestExtensionLineEnd(t *testing.T) {
	for _, tc := range []struct{ ends, lf, cr string }{
		{"\n", "warning", "unobservable"},
		{"\r", "warning", "fail"},
		{"", "warning", "unobservable"},
	} {
		r := scriptedResponseOrigin(t, 0, func(head string, in *bufio.Reader) string {
			if !strings.HasPrefix(head, "POST /echo ") || !startsWith(in, "4;a") {
				return ""
			}
			text, err := splitChunks(in, tc.ends)
			if err != nil {
				return badReply
			}
			return contentReply(text)
		})
		expectOutcome(t, r, "R9112-7.1.1-01.01", "chunk-extension-lf", tc.lf)
		expectOutcome(t, r, "R9112-2.2-04.01", "chunk-extension-cr", tc.cr)
	}
}

// End a size line at CRLF, or at any of the given octets.
func splitChunks(in *bufio.Reader, ends string) (string, error) {
	var content strings.Builder
	for {
		line, err := sizeLine(in, ends)
		if err != nil {
			return "", err
		}
		digits, _, _ := strings.Cut(strings.TrimSpace(line), ";")
		size, err := strconv.ParseUint(digits, 16, 8)
		if err != nil {
			return "", err
		}
		data := make([]byte, size+2)
		if _, err = io.ReadFull(in, data); err != nil || string(data[size:]) != "\r\n" {
			return "", fmt.Errorf("chunk data ends with %q: %w", data[size:], io.ErrUnexpectedEOF)
		}
		if size == 0 {
			return content.String(), nil
		}
		content.Write(data[:size])
	}
}

// RFC 9110 sections 15.5.9, 15.5.21 and 15.6.4, RFC 6585 section 4. These
// statuses describe timing or load and not the syntax of the request.
func TestTemporaryRefusals(t *testing.T) {
	for _, status := range []int{408, 429, 503} {
		r := unreadOrigin(t, func(head string, _ int) string {
			if strings.Contains(head, "Content-Length:") || strings.Contains(head, "Transfer-Encoding") || strings.Contains(head, "other.example") {
				return identityReply(head, status)
			}
			return identityReply(head, 200)
		})
		for _, tc := range []struct{ id, scenario string }{
			{"R9112-6.3-07.01", "hex-length"}, {"R9112-6.3-07.03", "hex-length"},
			{"R9112-6.3-07.03", "invalid-length"},
			{"R9112-6.3-05.01", "coding-unknown"}, {"R9112-5.1-02.01", "coding-space-before-colon"},
			{"R9112-3.2-04.03", "host-list"},
		} {
			expectScenarioGap(t, r, tc.id, tc.scenario, "unobservable")
		}
	}
}

// RFC 9112 section 9.3. The answer to the embedded request must not pass for
// the answer to the later GET, and an idle timeout is no additional answer.
func TestContentAnswerCount(t *testing.T) {
	embedded := unreadOrigin(t, func(head string, n int) string {
		text := identityReply(head, 200)
		if n > 0 && !strings.Contains(head, "\r\nHost:") {
			return strings.Replace(text, "\r\n\r\n", "\r\nConnection: close\r\n\r\n", 1)
		}
		return text
	})
	idle := unreadOrigin(t, func(head string, _ int) string {
		switch {
		case !strings.Contains(head, "\r\nHost:"):
			return asContent
		case strings.Contains(head, "Connection: close"):
			return identityReply(head, 200) + "HTTP/1.1 408 Idle\r\nContent-Length: 0\r\n\r\n"
		}
		return identityReply(head, 200)
	})
	for _, name := range []string{"get-content", "head-content", "late-content"} {
		expectScenarioGap(t, embedded, "R9112-9.3-04.02", name, "unobservable")
		expectRule(t, idle, "R9112-9.3-04.02", name, "pass")
	}
}

// RFC 9112 sections 6.3 and 7.1.2. A server that takes the request after the
// content for more content answers only the GET behind it.
func TestContentEnd(t *testing.T) {
	const zero, trailer = "zero-length-next", "length-trailer"
	const lengthRule, trailerRule = "R9112-6.3-08.01", "R9112-7.1.2-01.01"
	server := httptest.NewServer(http.HandlerFunc(serveIdentity))
	defer server.Close()
	reading := evaluate(t, fixture(t, server, "/file"), Options{})
	expectRule(t, reading, lengthRule, zero, "pass")
	expectRule(t, reading, trailerRule, trailer, "pass")
	answering := unreadOrigin(t, func(head string, _ int) string { return identityReply(head, 200) })
	expectRule(t, answering, lengthRule, zero, "pass")
	swallowing := unreadOrigin(t, func(head string, _ int) string {
		if !strings.Contains(head, "\r\nHost:") {
			return asContent
		}
		return identityReply(head, 200)
	})
	expectRule(t, swallowing, lengthRule, zero, "fail")
	expectRule(t, swallowing, trailerRule, trailer, "fail")
	silent := unreadOrigin(t, unlessFramed(""))
	closing := unreadOrigin(t, func(head string, _ int) string {
		return strings.Replace(identityReply(head, 200), "\r\n\r\n", "\r\nConnection: close\r\n\r\n", 1)
	})
	for _, r := range []Report{silent, closing} {
		expectScenarioGap(t, r, lengthRule, zero, "unobservable")
		expectScenarioGap(t, r, trailerRule, trailer, "unobservable")
	}
}

func framed(head string) bool {
	return strings.Contains(head, "\r\nTransfer-Encoding:") || strings.Contains(head, "\r\nContent-Length:")
}

// Serve the file, but give a fixed reply to requests that declare content.
func unlessFramed(text string) func(string, int) string {
	return func(head string, _ int) string {
		if framed(head) {
			return text
		}
		return identityReply(head, 200)
	}
}

// RFC 9112 sections 6.3, 7.1 and 9.3. Nothing after unfinished content is a
// request. A second error response alone does not show that one was processed.
func TestUnendedContent(t *testing.T) {
	const id = "R9112-9.3-04.02"
	first := func(status int, option string) func(string, int) string {
		return func(head string, n int) string {
			if n == 0 && !framed(head) {
				return identityReply(head, 200)
			}
			return strings.Replace(identityReply(head, status), "\r\n\r\n", "\r\n"+option+"\r\n", 1)
		}
	}
	unread := unreadOrigin(t, func(head string, _ int) string { return identityReply(head, 200) })
	resuming := unreadOrigin(t, func(head string, n int) string {
		if n == 0 && framed(head) {
			return identityReply(head, 400)
		}
		return identityReply(head, 200)
	})
	closing := unreadOrigin(t, first(400, "Connection: close\r\n"))
	repeating := unreadOrigin(t, first(400, ""))
	silent := unreadOrigin(t, unlessFramed(""))
	for _, name := range []string{
		"invalid-chunk-next", "empty-chunk-next", "chunk-overrun-next", "chunk-size-64-next",
		"chunk-size-32-next", "length-64-next", "length-32-next",
	} {
		expectRule(t, unread, id, name, "fail")
		expectRule(t, resuming, id, name, "fail")
		expectRule(t, closing, id, name, "pass")
		expectScenarioGap(t, repeating, id, name, "unobservable")
		expectScenarioGap(t, silent, id, name, "unobservable")
	}
}

// RFC 9112 sections 6.3 and 7.1. This origin reads content, but keeps only the
// low bits of a size and takes anything else for zero.
func TestWrappedSizes(t *testing.T) {
	for _, bits := range []int{32, 64} {
		r := wrappedOrigin(t, bits)
		for _, name := range []string{"chunk-size-" + strconv.Itoa(bits) + "-next", "length-" + strconv.Itoa(bits) + "-next"} {
			expectRule(t, r, "R9112-9.3-04.02", name, "fail")
		}
		for _, name := range []string{"invalid-chunk-next", "empty-chunk-next"} {
			expectRule(t, r, "R9112-9.3-04.02", name, "fail")
		}
	}
}

// Read declared content with sizes of the given width.
func wrappedOrigin(t *testing.T, bits int) Report {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(serveIdentity))
	defer closeFixture(t, s.Listener)
	go func() {
		for {
			c, err := s.Listener.Accept()
			if err != nil {
				return
			}
			go serveWrapped(c, bits)
		}
	}()
	return evaluate(t, fixture(t, s, "/file"), Options{Timeout: 400 * time.Millisecond})
}

func serveWrapped(c net.Conn, bits int) {
	defer func() { _ = c.Close() }()
	if c.SetDeadline(time.Now().Add(2*time.Second)) != nil {
		return
	}
	in := bufio.NewReader(c)
	for {
		head, err := tolerantHead(in)
		if err != nil {
			return
		}
		if _, value, ok := strings.Cut(head, "\r\nContent-Length: "); ok {
			value, _, _ = strings.Cut(value, "\r\n")
			_, _ = io.CopyN(io.Discard, in, wrappedSize(value, 10, bits))
		} else if strings.Contains(head, "\r\nTransfer-Encoding: chunked\r\n") {
			discardWrapped(in, bits)
		}
		if _, err = io.WriteString(c, identityReply(head, 200)); err != nil || strings.Contains(head, "Connection: close") {
			return
		}
	}
}

func discardWrapped(in *bufio.Reader, bits int) {
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}
		size := wrappedSize(strings.TrimSpace(line), 16, bits)
		if size == 0 {
			break
		}
		if _, err = io.CopyN(io.Discard, in, size+2); err != nil {
			return
		}
	}
	// The trailer section ends with an empty line.
	for line := ""; line != "\r\n"; {
		var err error
		if line, err = in.ReadString('\n'); err != nil {
			return
		}
	}
}

func wrappedSize(text string, base, bits int) int64 {
	n, ok := new(big.Int).SetString(text, base)
	if !ok || n.Sign() < 0 {
		return 0
	}
	return n.Mod(n, new(big.Int).Lsh(big.NewInt(1), uint(bits))).Int64()
}

// RFC 9112 section 6.3. A HEAD response ends with its header section. The next
// response on the connection is not content that a digest could cover.
func TestHeadContentDigest(t *testing.T) {
	r := unreadOrigin(t, func(head string, _ int) string {
		if strings.HasPrefix(head, "HEAD ") && strings.Contains(head, "Content-Length: 23\r\n") {
			return "HTTP/1.1 200 OK\r\nContent-Digest: sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:\r\n\r\n"
		}
		if !strings.Contains(head, "\r\nHost:") {
			return asContent
		}
		return identityReply(head, 200)
	})
	expectRule(t, r, "R9112-9.3-04.02", "head-content", "pass")
	for _, f := range r.Findings {
		if f.Rule == "R9530-2-01.01" {
			t.Errorf("digest compared with a later response: %v", f)
		}
	}
}

func sizeLine(in *bufio.Reader, ends string) (string, error) {
	var line []byte
	for !strings.HasSuffix(string(line), "\r\n") {
		c, err := in.ReadByte()
		if err != nil {
			return "", err
		}
		line = append(line, c)
		// A CR directly before LF belongs to an ordinary line end.
		next, _ := in.Peek(1)
		if strings.IndexByte(ends, c) >= 0 && string(next) != "\n" {
			break
		}
	}
	return string(line), nil
}
