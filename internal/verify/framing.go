package verify

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/SuppieRK/rfc-tests/contracts"
)

const (
	codedLegacyRule      = "R9112-6.1-09.01"
	codedLegacyCloseRule = "R9112-6.1-09.02"
	bothFramingCloseRule = "R9112-6.1-10.02"
	codingPrecedenceRule = "R9112-6.3-03.01"
	unfinishedCodingRule = "R9112-6.3-05.01"
	unfinishedCloseRule  = "R9112-6.3-05.02"
	lengthStatusRule     = "R9112-6.3-07.03"
	lengthCloseRule      = "R9112-6.3-07.04"
	chunkSizeRule        = "R9112-7.1-01.01"
	chunkOverflowRule    = "R9112-7.1-03.02"
	chunkExtensionRule   = "R9112-7.1.1-01.01"
	bareCRRule           = "R9112-2.2-04.01"
	requestCloseRule     = "R9112-9.6-02.01"
	requestReuseRule     = "R9112-9.6-02.02"
	responseCloseRule    = "R9112-9.6-04.01"
	responseReuseRule    = "R9112-9.6-04.02"
	legacyCloseRule      = "R9112-9.3-02.04"

	noCompleteResponse = "No complete response"
)

// RFC 9112 section 9.6. A timeout cannot show that a connection stays open.
// An answer to a later request on that connection can.
type followed struct {
	observation                // The first complete response
	next           observation // Anything received after it
	framingRequest bool
	unsolicited    bool
}

// Send one request after which the server has to close. Once its response is
// complete, send an ordinary GET for the same public file on the same connection.
// A request can carry data that a wrong reader takes for another request, but it
// only names the same public file and stays on this connection.
func (o Options) follow(ctx context.Context, j contracts.Job, a audit, request string) followed {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	c, release, err := o.open(ctx, j)
	if err != nil {
		return followed{err: err}
	}
	defer release()
	// A peer can answer and close before it has read everything. Its response
	// or transport end decides the outcome, even after a failed write.
	_, _ = io.WriteString(c, request)
	first, rest := readFirst(ctx, c, captureLimit(j))
	first.hasClock = j.Fixture.HasClock
	first.target = requestTarget(request)
	first = a.checkedStatus(first)
	if first.end != "" || first.err != nil {
		return followed{observation: first}
	}
	// Keep each status line attributable to its own response.
	a.scenario += "-followup"
	// Extra bytes already received cannot answer a future request.
	if len(rest) > 0 {
		// Finish this response within the original deadline and byte budget.
		next, _ := readFirst(ctx, io.MultiReader(bytes.NewReader(rest), c), captureLimit(j)-int64(len(first.raw)))
		next.hasClock = j.Fixture.HasClock
		return followed{observation: first, next: a.checkedStatus(next), unsolicited: true}
	}
	// The peer may have closed already. Its transport end decides the outcome.
	_, _ = io.WriteString(c, requestLine(j, "GET", j.Fixture.Path, ""))
	data, err := io.ReadAll(io.LimitReader(c, captureLimit(j)))
	next := parseWire(data)
	next.target = j.Fixture.Path
	next.hasClock = j.Fixture.HasClock
	next = a.checkedStatus(next)
	next.end, _ = readEnd(ctx, err)
	return followed{observation: first, next: next}
}

// RFC 9112 section 4. A numeric token alone cannot establish an HTTP verdict.
func (a audit) checkedStatus(x observation) observation {
	a.interimResponses(x)
	for _, m := range x.interim {
		if !a.recognizeStatus(m) {
			x.err = errInvalidStatus
			return x
		}
	}
	if errors.Is(x.err, errInvalidStatus) || x.err == nil {
		if !a.recognizeStatus(x.message) {
			x.err = errInvalidStatus
		}
	}
	if x.err == nil {
		a.headers(x.message, x.hasClock)
		if x.fields.Get("Content-Digest") != "" || x.fields.Get(transferEncoding) != "" {
			a.contentDigest(x, x.responseTrailers())
		}
	}
	return x
}

// RFC 9112 section 4. A missing final SP violates the sender grammar
// but leaves an exact version, SP and three digits unambiguous.
func (a audit) recognizeStatus(m message) bool {
	if !m.validHTTPStatus() {
		a.check(statusLine, "HTTP status line", strconv.QuoteToASCII(m.line), false)
		if !m.missingFinalSpace() {
			return false
		}
	}
	if m.code < 100 || m.code > 599 {
		// RFC 9110 section 15. The response is still evidence of reuse.
		a.check("R9110-15-01.01", "Three digits in 100-599", strconv.Itoa(m.code), false)
	}
	return true
}

func (m message) missingFinalSpace() bool {
	return m.statusCRLF && http1Version(m.version) && m.line == m.version+" "+strconv.Itoa(m.code)
}

// RFC 9112 section 2.3 and RFC 9110 section 6.2. A higher minor
// version does not change the grammar of an HTTP/1.x response.
func http1Version(version string) bool {
	return len(version) == len(http11) && strings.HasPrefix(version, "HTTP/1.") && digits(version[7:])
}

func (m message) validHTTPStatus() bool {
	return m.statusCRLF && validStatus([]byte(m.line+"\r\n"), m.code)
}

// Read until the first final response is complete or the transport ends.
// An empty end means that the response completed on an open connection.
func readFirst(ctx context.Context, c io.Reader, limit int64) (observation, []byte) {
	var data []byte
	c = io.LimitReader(c, limit)
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		data = append(data, buf[:n]...)
		if size, ok := responseSize(data); ok {
			x := parseWire(slices.Clone(data[:size]))
			if err != nil && size == len(data) {
				x.end, _ = readEnd(ctx, err)
			}
			return x, data[size:]
		}
		if err == nil && int64(len(data)) < limit {
			continue
		}
		x := parseWire(data)
		x.end = captureStopped
		if err != nil {
			x.end, err = readEnd(ctx, err)
		}
		if x.err != nil && err != nil {
			x.err = err
		}
		return x, nil
	}
}

// Find the end of the first final response from its own framing. A response
// delimited by closure has no size until the transport ends.
func responseSize(data []byte) (int, bool) {
	source := bytes.NewReader(data)
	reader := bufio.NewReader(source)
	res, err := finalResponse(reader, http.MethodGet)
	if err != nil || (res.ContentLength < 0 && !slices.Contains(res.TransferEncoding, "chunked")) {
		return 0, false
	}
	if _, err = io.Copy(io.Discard, res.Body); err != nil {
		return 0, false
	}
	return len(data) - source.Len() - reader.Buffered(), true
}

// Report whether the connection closed and whether that could be established.
func (f followed) closed() (closed, known bool) {
	ended := []transportEnd{orderlyEOF, tcpReset, bareTLS}
	switch {
	case f.unsolicited || !f.answered():
		return false, false
	case f.end != "":
		return slices.Contains(ended, f.end), slices.Contains(ended, f.end)
	case len(f.next.raw) == 0:
		return slices.Contains(ended, f.next.end), slices.Contains(ended, f.next.end)
	// A 408 can report an idle connection independently of the later request.
	case f.next.err == nil && f.next.code >= 200 && f.next.code != http.StatusRequestTimeout:
		return false, true
	default:
		return false, false
	}
}

func (f followed) answered() bool {
	if f.err != nil || f.code < 200 {
		return false
	}
	// RFC 9112 sections 6.1, 6.3 and 9.8. A 400 and a transport end
	// establish rejection and closure, even when body completeness is
	// unknown. Do not extend this to a truncated length or chunk stream.
	if f.framingRequest && f.code == http.StatusBadRequest && f.end == bareTLS && f.fields.Values(contentLength) == nil && f.fields.Values(transferEncoding) == nil {
		return true
	}
	return f.end == "" || f.delimited(http.MethodGet)
}

// Closure and reuse rely on the same evidence from the follow-up GET.
func (a audit) followupEvidence(id string, f followed) (closed, known bool) {
	closed, known = f.closed()
	if f.unsolicited {
		a.r.gap(a.i, id, "unobservable", a.scenario+" - Extra bytes arrived before the follow-up GET")
	} else if !known {
		a.incompleteResponse(id, f.observation, "Neither closure nor a later response was established")
	}
	return closed, known
}

func (a audit) followedClosure(id string, f followed) {
	const want = "Connection closes after the response"
	// RFC 9112 section 9.6. A second complete final response contradicts
	// closure but cannot be attributed to a GET we have not sent.
	if f.unsolicited && f.answered() && f.next.err == nil && f.next.code >= 200 {
		// RFC 9112 section 6.3. Orderly EOF can delimit a second response.
		if _, complete := responseSize(f.next.raw); complete || f.next.ended(http.MethodGet) {
			a.check(id, want, "Additional final response before follow-up GET: "+strconv.Itoa(f.next.code), false)
			return
		}
	}
	closed, known := a.followupEvidence(id, f)
	if !known {
		return
	}
	seen := strconv.Itoa(f.code) + " and transport end"
	if !closed {
		seen = "A later response with status " + strconv.Itoa(f.next.code) + " on the same connection"
	}
	a.check(id, want, seen, closed)
}

// RFC 9112 sections 9.3 and 9.6. The later GET breaks the client's own duty
// not to reuse the connection. A server must not process it.
func (r *Report) checkClosedReuse(ctx context.Context, o Options, i int, j contracts.Job, host string) {
	a := audit{r, i, "request-after-close", "GET with Connection: close, then a later GET on the same connection"}
	x := o.follow(ctx, j, a, requestLine(j, "GET", j.Fixture.Path, ""))
	a.checkCloseResponse(x)
	r.closeVariants(ctx, o, i, j, x)
	old := audit{r, i, "request-after-http10", "HTTP/1.0 GET without keep-alive, then a later GET on the same connection"}
	old.followedClosure(legacyCloseRule, o.follow(ctx, j, old, "GET "+j.Fixture.Path+" HTTP/1.0\r\n"+host+"\r\n"))
}

func (a audit) checkCloseResponse(x followed) {
	a.followedClosure(requestCloseRule, x)
	a.followedReuse(requestReuseRule, x)
	if x.answered() && slices.Contains(list(x.fields, "Connection"), "close") {
		a.followedClosure(responseCloseRule, x)
		a.followedReuse(responseReuseRule, x)
	}
}

func (a audit) followedReuse(id string, f followed) {
	closed, known := a.followupEvidence(id, f)
	if !known {
		return
	}
	seen := "Transport end without a later response"
	if !closed {
		seen = "A later response with status " + strconv.Itoa(f.next.code)
	}
	a.check(id, "No later request processed on this connection", seen, closed)
}

func (o Options) followFraming(ctx context.Context, j contracts.Job, a audit, request string) followed {
	x := o.follow(ctx, j, a, request)
	x.framingRequest = true
	return x
}

// RFC 9112 sections 6.1 and 6.3. Each case uses a fresh connection. In the
// first case both framing fields describe the same five bytes, so neither
// reading leaves a remainder on the connection.
func (r *Report) checkFraming(ctx context.Context, o Options, i int, j contracts.Job, host string) {
	get := "GET " + j.Fixture.Path
	both := audit{r, i, "coding-and-length", "Transfer-Encoding: chunked and Content-Length: 5, both describing the same bytes"}
	x := o.followFraming(ctx, j, both, get+requestLineEnd+host+"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"+lastChunk)
	both.followedClosure(bothFramingCloseRule, x)
	r.checkBothFramings(ctx, o, i, j, host)

	// Request persistence, so an ordinary HTTP/1.0 closure cannot satisfy the rule.
	old := audit{r, i, "http10-coding", "HTTP/1.0 request with Transfer-Encoding: chunked and Connection: keep-alive"}
	x = o.followFraming(ctx, j, old, get+" HTTP/1.0\r\n"+host+"Connection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n"+lastChunk)
	old.followedClosure(codedLegacyCloseRule, x)
	switch {
	case !x.answered():
		old.incompleteResponse(codedLegacyRule, x.observation, noCompleteResponse)
	case x.code == http.StatusBadRequest:
		old.check(codedLegacyRule, "Treat the framing as faulty", "400", true)
	default:
		// Section 6.1 permits processing the message before closure.
		r.gap(i, codedLegacyRule, "unobservable", "Status "+strconv.Itoa(x.code)+" does not reveal how the framing was treated")
	}

	r.checkUnfinishedCoding(ctx, o, i, j, get+requestLineEnd+host)
	r.checkUnusualCodings(ctx, o, i, j, get+requestLineEnd+host)
	r.checkLengths(ctx, o, i, j, get+requestLineEnd+host)
	r.checkUnusualLengths(ctx, o, i, j, get+requestLineEnd+host)
	r.checkCodingName(ctx, o, i, j)
}

// RFC 9112 section 6.3, item 4. The request has no content, since its
// length cannot be determined.
func (r *Report) checkUnfinishedCoding(ctx context.Context, o Options, i int, j contracts.Job, head string) {
	for _, tc := range []struct{ name, coding string }{
		{"coding-without-chunked", "gzip"},
		{"chunked-not-final", "chunked, gzip"},
	} {
		a := audit{r, i, tc.name, "Request with Transfer-Encoding: " + tc.coding}
		x := o.followFraming(ctx, j, a, head+"Transfer-Encoding: "+tc.coding+"\r\n\r\n")
		a.unfinishedCoding(x)
	}
}

func (a audit) unfinishedCoding(x followed) {
	if a.limitedRequest(unfinishedCodingRule, x.code) {
		a.limitedRequest(unfinishedCloseRule, x.code)
		return
	}
	// A final status is observable independently of the body boundary.
	if x.err != nil || x.code < 200 {
		a.incompleteResponse(unfinishedCodingRule, x.observation, noCompleteResponse)
		a.incompleteResponse(unfinishedCloseRule, x.observation, noCompleteResponse)
		return
	}
	// Section 6.1 recommends 501 for an unknown coding and section 6.3
	// permits 411. Another server error can be unrelated to the framing.
	if x.code == http.StatusLengthRequired || x.code >= 500 {
		reason := "Status " + strconv.Itoa(x.code) + " does not establish how the final coding was treated"
		a.uncertain(unfinishedCodingRule, reason)
		a.uncertain(unfinishedCloseRule, reason)
		return
	}
	a.check(unfinishedCodingRule, "400", strconv.Itoa(x.code), x.code == http.StatusBadRequest)
	if x.code == http.StatusBadRequest {
		a.followedClosure(unfinishedCloseRule, x)
	}
}

// RFC 9112 section 6.3, item 5. Omit Connection: close so the receiver's
// closure decision is observable. With differing lengths, the smaller one
// leaves only an empty line, which section 2.2 asks servers to ignore.
func (r *Report) checkLengths(ctx context.Context, o Options, i int, j contracts.Job, head string) {
	const body = "test\r\n"
	for _, tc := range []struct{ name, evidence, request string }{
		{"plus-length", "Leading plus in Content-Length", "Content-Length: +5\r\n\r\nabc\r\n"},
		{"negative-length", "Negative Content-Length", "Content-Length: -5\r\n\r\nabc\r\n"},
		{"underscore-length", "Underscore in Content-Length", "Content-Length: 0_5\r\n\r\nabc\r\n"},
		{"invalid-length", "Nonnumeric request Content-Length without Transfer-Encoding", "Content-Length: invalid\r\n\r\n"},
		{"differing-lengths", "Content-Length fields 4 and 6", "Content-Length: 4\r\nContent-Length: 6\r\n\r\n" + body},
		{"differing-length-list", "One Content-Length field with the list 4, 6", "Content-Length: 4, 6\r\n\r\n" + body},
	} {
		a := audit{r, i, tc.name, tc.evidence}
		x := o.followFraming(ctx, j, a, head+tc.request)
		a.invalidLength(x)
	}
}

func (a audit) invalidLength(x followed) {
	if a.limitedRequest(lengthStatusRule, x.code) {
		a.limitedRequest(invalidLengthRule, x.code)
		a.followedClosure(lengthCloseRule, x)
		return
	}
	if x.err != nil {
		a.block(lengthStatusRule, x.err.Error())
		return
	}
	a.check(lengthStatusRule, "400", strconv.Itoa(x.code), x.code == http.StatusBadRequest)
	a.followedClosure(lengthCloseRule, x)
	const want = "Reject unrecoverable framing"
	closed, known := x.closed()
	switch {
	case x.code >= 200 && x.code < 300:
		a.check(invalidLengthRule, want, strconv.Itoa(x.code), false)
	case known && x.code >= 400 && x.code < 500:
		a.check(invalidLengthRule, want, strconv.Itoa(x.code)+", connection closed "+strconv.FormatBool(closed), closed)
	default:
		a.incompleteResponse(invalidLengthRule, x.observation, "Cannot establish rejection and closure")
	}
}

// RFC 9112 section 6.3, item 3. Content-Length counts the chunked framing,
// so the two readings return different content and consume the same bytes.
func (r *Report) checkCodingPrecedence(ctx context.Context, o Options, i int, j contracts.Job) {
	const text = "test"
	const coded = "4\r\n" + text + "\r\n0\r\n\r\n"
	const want = "Decode the chunked content"
	a := audit{r, i, "coding-over-length", "POST with Transfer-Encoding: chunked and Content-Length: " + strconv.Itoa(len(coded))}
	x := o.observe(ctx, j, a, requestLine(j, "POST", j.Fixture.Path, "Content-Length: "+strconv.Itoa(len(coded))+"\r\nTransfer-Encoding: chunked\r\n")+coded, false)
	switch {
	case x.echoes(text):
		a.check(codingPrecedenceRule, want, exactDecoding, true)
	case x.echoes(coded):
		a.check(codingPrecedenceRule, want, "Chunked framing returned as content", false)
	case x.err == nil && x.code == http.StatusBadRequest:
		r.gap(i, codingPrecedenceRule, "inapplicable", "Request rejected as permitted by RFC 9112 section 6.1")
	default:
		a.block(codingPrecedenceRule, "No exact echo or rejection")
	}
}

const (
	wantValidSize  = "Reject a size outside the grammar"
	wantValidExt   = "Reject an extension outside the grammar"
	wantChunkEnd   = "End the chunk data with CRLF after the declared octets"
	wantNoCarriage = "Do not end a line at a bare CR"

	chunkEnd = "\r\n" + lastChunk
	// Valid content for two readers. One that ends the size line at the LF or CR
	// finds chunks of four and three octets. One that keeps it inside the
	// extension finds the four octets after "b" CRLF, and the end one line on.
	splitExtension = "b\r\nZ\r\n3\r\n" + lastChunk + lastChunk
	splitContent   = "b\r\nZ0\r\n"
)

// Where misread is set, only that content proves a broken requirement and other
// accepted content proves nothing. Elsewhere, acceptance is tolerance of syntax
// outside the grammar.
var malformedChunks = []struct{ name, id, body, want, misread string }{
	{"prefixed-chunk-size", chunkSizeRule, "0x4\r\ntest" + chunkEnd, wantValidSize, ""},
	{"signed-chunk-size", chunkSizeRule, "+4\r\ntest" + chunkEnd, wantValidSize, ""},
	{"underscore-chunk-size", chunkSizeRule, "0_4\r\ntest" + chunkEnd, wantValidSize, ""},
	{"negative-chunk-size", chunkSizeRule, "-4\r\ntest" + chunkEnd, wantValidSize, ""},
	{"space-before-chunk-size", chunkSizeRule, " 4\r\ntest" + chunkEnd, wantValidSize, ""},
	{"space-after-chunk-size", chunkSizeRule, "4 \r\ntest" + chunkEnd, wantValidSize, ""},
	{"chunk-size-lf", chunkSizeRule, "4\ntest" + chunkEnd, "End the chunk size line with CRLF", ""},
	{"large-chunk-size", chunkOverflowRule, "10000000000000004\r\ntest" + chunkEnd, "Do not read this size as four octets", "test"},
	{"empty-chunk-extension", chunkExtensionRule, "4;\r\ntest" + chunkEnd, wantValidExt, ""},
	{"unnamed-chunk-extension", chunkExtensionRule, "4;=x\r\ntest" + chunkEnd, wantValidExt, ""},
	{"control-chunk-extension", chunkExtensionRule, "4;a\x00b\r\ntest" + chunkEnd, wantValidExt, ""},
	{"chunk-extension-lf", chunkExtensionRule, "4;a\n" + splitExtension, wantValidExt, ""},
	{"chunk-data-lf", chunkSizeRule, "4\r\ntest\n" + lastChunk, wantChunkEnd, ""},
	{"chunk-data-unterminated", chunkSizeRule, "4\r\ntest" + lastChunk, wantChunkEnd, ""},
	{"chunk-data-other-end", chunkSizeRule, "4\r\ntestxx" + lastChunk, wantChunkEnd, ""},
	{"chunk-data-overrun", chunkSizeRule, "4\r\ntestxx" + chunkEnd, wantChunkEnd, ""},
	{"chunk-size-cr", bareCRRule, "4\rtest" + chunkEnd, wantNoCarriage, "test"},
	{"chunk-extension-cr", bareCRRule, "4;a\r" + splitExtension, wantNoCarriage, splitContent},
}

// RFC 9112 section 7.1. Accepting a chunk outside the grammar is tolerance,
// which section 2.2 discourages. Truncating a large size, returning more than
// the declared octets and ending a line at a bare CR each break a requirement.
func (r *Report) checkChunkSizes(ctx context.Context, o Options, i int, j contracts.Job) {
	for _, tc := range malformedChunks {
		a := audit{r, i, tc.name, "POST with chunked content " + strconv.Quote(tc.body)}
		// End the upload where possible. A server may wait for a large chunk.
		x := o.observe(ctx, j, a, requestLine(j, "POST", j.Fixture.Path, "Transfer-Encoding: chunked\r\n")+tc.body, j.Binding.Transport == "tcp")
		seen := strconv.Itoa(x.code) + " with " + strconv.Itoa(len(x.body)) + " content octets"
		accepted := x.delimited("POST") && x.code < 300
		switch {
		case tc.misread != "" && x.echoes(tc.misread), tc.want == wantChunkEnd && x.overreads("test"):
			a.check(tc.id, tc.want, seen, false)
		case accepted && tc.misread == "":
			// A size read as zero leaves the remaining bytes on the connection.
			a.recommend(tc.id, tc.want, seen, false)
		case x.end == orderlyEOF && len(x.raw) == 0:
			a.check(tc.id, tc.want, "EOF without a response", true)
		case x.err == nil && (x.code >= 400 && x.code < 500 || x.code == http.StatusNotImplemented):
			a.check(tc.id, tc.want, strconv.Itoa(x.code), true)
		default:
			// Other content can also result from an accepted partial upload,
			// or from a CR replaced with SP inside an extension.
			a.uncertain(tc.id, "No acceptance or rejection")
		}
	}
}

// RFC 9112 section 7.1. The size limits the data even if the CRLF after it is
// missing.
func (x observation) overreads(data string) bool {
	content, err := x.content(4096)
	return err == nil && x.code == http.StatusOK && len(content) > len(data) && strings.HasPrefix(string(content), data)
}
