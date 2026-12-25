package verify

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/SuppieRK/rfc-tests/contracts"
)

const (
	contentReadRule = "R9112-9.3-04.02"
	unclearEnd      = "The later response does not show where the content ended"

	// Long enough for a server on the same network to answer a header
	// section before its content arrives. Correct results do not depend on it.
	contentDelay = 50 * time.Millisecond
)

// contentCase is one request with content, followed by an ordinary GET. The
// answers list the methods of all requests in the order they are sent.
type contentCase struct {
	name, evidence string
	parts          []string
	answers        []string
}

// RFC 9112 section 9.3. The content has the form of a HEAD request without a
// Host field. A server that left it unread therefore shows a refusal, or a
// response without content, in place of the known file.
func (r *Report) checkContentRead(ctx context.Context, o Options, i int, j contracts.Job, host string) {
	path := j.Fixture.Path
	content := "HEAD " + path + requestLineEnd + "\r\n"
	length := "Content-Length: " + strconv.Itoa(len(content)) + "\r\n"
	head := func(method, fields string) string {
		return method + " " + path + requestLineEnd + host + fields + "\r\n"
	}
	chunks := strconv.FormatInt(int64(len(content)), 16) + "\r\n" + content + "\r\n0\r\nX-Example: GET " + path + requestLineEnd + "\r\n"
	const get, post = http.MethodGet, http.MethodPost
	for _, tc := range []contentCase{
		{"get-content", "GET with content", []string{head(get, length) + content}, []string{get}},
		{"head-content", "HEAD with content", []string{head(http.MethodHead, length) + content}, []string{http.MethodHead}},
		{"options-content", "OPTIONS with content", []string{head(http.MethodOptions, length) + content}, []string{http.MethodOptions}},
		{"post-content", "POST with content", []string{head(post, length) + content}, []string{post}},
		{"expect-content", "POST with Expect: 100-continue and immediate content", []string{head(post, "Expect: 100-continue\r\n"+length) + content}, []string{post}},
		{"upgrade-content", "POST with content that also offers h2c", []string{head(post, "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAAAB\r\n"+length) + content}, []string{post}},
		{"chunked-content", "Chunked GET with a request line in its trailer", []string{head(get, "Transfer-Encoding: chunked\r\n") + chunks}, []string{get}},
		{"late-content", "GET whose content follows its header section later", []string{head(get, length), content}, []string{get}},
		{"rejected-content", "Late content after a space before a colon", []string{head(get, "X-Example : value\r\n"+length), content}, []string{get}},
		{"pipelined-content", "GET, then POST with late content", []string{head(get, "") + head(post, length), content}, []string{get, post}},
	} {
		a := audit{r, i, tc.name, tc.evidence + ", then GET " + path + " on the same connection"}
		tc.parts[len(tc.parts)-1] += requestLine(j, get, path, "")
		x := o.sendParts(ctx, j, tc.parts)
		a.checkedStatus(x.firstAnswer(tc.answers[0]))
		a.contentRead(j, x, tc.answers)
	}
}

// Send the parts of one exchange with a pause between them, then read until
// the connection ends.
func (o Options) sendParts(ctx context.Context, j contracts.Job, parts []string) observation {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	c, release, err := o.open(ctx, j)
	if err != nil {
		return observation{err: err}
	}
	defer release()
	for n, part := range parts {
		if n > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(contentDelay):
			}
		}
		// The server may have answered and closed. Its response decides.
		_, _ = io.WriteString(c, part)
	}
	x := readCapture(ctx, j, c)
	x.target = requestTarget(parts[0])
	return x
}

func (a audit) contentRead(j contracts.Job, x observation, before []string) {
	const want = "Read the entire request or close"
	first, rest := finalAnswers(x.raw, before...)
	if len(first) < len(before) {
		a.uncertain(contentReadRule, "No complete response to the request with content")
		return
	}
	if len(rest) == 0 {
		if x.transportEOF() || x.end == tcpReset {
			a.check(contentReadRule, want, "Connection closed after the response", true)
		} else {
			a.uncertain(contentReadRule, "Neither closure nor a later response was established")
		}
		return
	}
	read, seen := passedOver(j, rest)
	if seen == "" {
		a.uncertain(contentReadRule, unclearEnd)
		return
	}
	a.check(contentReadRule, want, seen, read)
}

// Report whether the server passed over the embedded HEAD request and answered
// only the GET after it. An empty description means that the answers do not tell.
func passedOver(j contracts.Job, rest []byte) (over bool, seen string) {
	later := parseWire(rest)
	answer, _ := finalAnswers(rest, http.MethodGet)
	switch {
	case later.err == nil && later.code == http.StatusBadRequest:
		return false, "400 in place of the known file"
	case additionalAnswer(rest):
		return false, "One response more than requests"
	case len(answer) == 1 && answer[0].returnsFile(j):
		return true, "Later GET returned the known file"
	default:
		return false, ""
	}
}

func (f finalAnswer) returnsFile(j contracts.Job) bool {
	known, _ := hex.DecodeString(j.Fixture.IdentityHex)
	return f.code == http.StatusOK && bytes.Equal(f.body, known)
}

// RFC 9112 section 6.3. Here the embedded HEAD request follows the end of the
// content. A server that passes over it took it for content.
func (r *Report) checkContentEnd(ctx context.Context, o Options, i int, j contracts.Job, host string) {
	path := j.Fixture.Path
	next := "HEAD " + path + requestLineEnd + "\r\n"
	head := "GET " + path + requestLineEnd + host
	trailer := "Content-Length: " + strconv.Itoa(len(next)) + "\r\n"
	for _, tc := range []struct{ name, id, evidence, want, request string }{
		{"zero-length-next", lengthFramingRule, "GET with Content-Length: 0", "Read no content", head + "Content-Length: 0\r\n\r\n"},
		{"length-trailer", trailerMergeRule, "Chunked GET with Content-Length in its trailer section", "Do not frame content by a trailer", head + "Transfer-Encoding: chunked\r\n\r\n0\r\n" + trailer + "\r\n"},
	} {
		a := audit{r, i, tc.name, tc.evidence + ", then a HEAD request without Host and an ordinary GET"}
		x := o.sendParts(ctx, j, []string{tc.request + next + requestLine(j, "GET", path, "")})
		a.checkedStatus(x.firstAnswer(http.MethodGet))
		first, rest := finalAnswers(x.raw, http.MethodGet)
		if len(first) == 0 || len(rest) == 0 {
			a.uncertain(tc.id, "No complete response, or none after it")
			continue
		}
		over, seen := passedOver(j, rest)
		if seen == "" {
			a.uncertain(tc.id, unclearEnd)
			continue
		}
		a.check(tc.id, tc.want, seen, !over)
	}
}

// RFC 9112 sections 6.3, 7.1 and 9.3. The client never ends this content. It
// sends no last chunk, or fewer octets than declared. Two ordinary GET requests
// follow, but no reading of the content ends before them. A server answers them
// if it resumes after an invalid chunk, or if a large size wraps around. One that
// takes a size for zero reads the first GET as a trailer section and answers the
// second.
func (r *Report) checkUnendedContent(ctx context.Context, o Options, i int, j contracts.Job, host string) {
	head := "GET " + j.Fixture.Path + requestLineEnd + host
	later := head + "\r\n" + requestLine(j, "GET", j.Fixture.Path, "")
	const coding = "Transfer-Encoding: chunked\r\n\r\n"
	const length = "Content-Length: "
	for _, tc := range []struct{ name, evidence, framing string }{
		{"invalid-chunk-next", "Chunk size without hexadecimal digits", coding + "ZZ\r\n"},
		{"empty-chunk-next", "Empty chunk size line", coding + "\r\n"},
		{"chunk-overrun-next", "Six octets in a chunk of size 4", coding + "4\r\ntestxx\r\n"},
		{"chunk-size-64-next", "Chunk size of 2^64", coding + "10000000000000000\r\n"},
		{"chunk-size-32-next", "Chunk size of 2^32", coding + "100000000\r\n"},
		{"length-64-next", "Content-Length of 2^64 + 5 with five octets", length + "18446744073709551621\r\n\r\nabc\r\n"},
		{"length-32-next", "Content-Length of 2^32 + 5 with five octets", length + "4294967301\r\n\r\nabc\r\n"},
	} {
		a := audit{r, i, tc.name, tc.evidence + ", then two ordinary GET requests before the content ends"}
		x := o.sendParts(ctx, j, []string{head + tc.framing + later})
		a.checkedStatus(x.firstAnswer(http.MethodGet))
		a.unendedContent(j, x)
	}
}

// A second response can also report the invalid content, so only the known file
// shows that the server went on to another request.
func (a audit) unendedContent(j contracts.Job, x observation) {
	const want = "Process no later request before the content ends"
	first, rest := finalAnswers(x.raw, http.MethodGet)
	if len(first) == 0 {
		a.uncertain(contentReadRule, noCompleteResponse)
		return
	}
	more, _ := finalAnswers(rest, http.MethodGet, http.MethodGet)
	switch {
	case slices.ContainsFunc(more, func(f finalAnswer) bool { return f.returnsFile(j) }):
		a.check(contentReadRule, want, "Known file returned for a later GET", false)
	case len(rest) == 0 && (x.transportEOF() || x.end == tcpReset):
		a.check(contentReadRule, want, "Connection closed after the response", true)
	default:
		a.uncertain(contentReadRule, "Neither closure nor a later file response was established")
	}
}

// Only the method shows where a response without content ends. Keep the later
// responses out of the checks on the first one.
func (x observation) firstAnswer(method string) observation {
	found, rest := finalAnswers(x.raw, method)
	if len(found) == 0 || len(rest) == 0 {
		return x
	}
	y := parseWire(x.raw[:len(x.raw)-len(rest)])
	y.target, y.hasClock, y.nonPersistent = x.target, x.hasClock, x.nonPersistent
	return y
}

// Only one GET is outstanding here. The first of two responses answers the
// HEAD request in the content, or a server gave it content by mistake. A 408
// can report an idle connection and answers no request.
func additionalAnswer(data []byte) bool {
	for _, method := range []string{http.MethodHead, http.MethodGet} {
		found, _ := finalAnswers(data, method, http.MethodGet)
		if len(found) == 2 && found[1].code != http.StatusRequestTimeout {
			return true
		}
	}
	return false
}

type finalAnswer struct {
	code int
	body []byte
}

// Read complete final responses to the given methods in order. Also return
// the octets after the last one.
func finalAnswers(data []byte, methods ...string) ([]finalAnswer, []byte) {
	source := bytes.NewReader(data)
	reader := bufio.NewReader(source)
	var found []finalAnswer
	for _, method := range methods {
		res, err := finalResponse(reader, method)
		if err != nil {
			break
		}
		body, err := io.ReadAll(res.Body)
		if err != nil {
			break
		}
		found = append(found, finalAnswer{res.StatusCode, body})
	}
	return found, data[len(data)-source.Len()-reader.Buffered():]
}
