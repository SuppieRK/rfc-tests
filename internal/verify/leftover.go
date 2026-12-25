package verify

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/SuppieRK/rfc-tests/contracts"
)

const (
	contentReadRule = "R9112-9.3-04.02"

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
	later := parseWire(rest)
	known, _ := hex.DecodeString(j.Fixture.IdentityHex)
	answer, _ := finalAnswers(rest, http.MethodGet)
	switch {
	case later.err == nil && later.code == http.StatusBadRequest:
		a.check(contentReadRule, want, "400 in place of the known file", false)
	case additionalAnswer(rest):
		a.check(contentReadRule, want, "One response more than requests", false)
	case len(answer) == 1 && answer[0].code == http.StatusOK && bytes.Equal(answer[0].body, known):
		a.check(contentReadRule, want, "Later GET returned the known file", true)
	default:
		a.uncertain(contentReadRule, "The later response does not show where the content ended")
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
