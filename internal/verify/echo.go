package verify

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/SuppieRK/rfc-tests/contracts"
)

const (
	exactEcho                = "Exact echo"
	exactDecoding            = "Exact decoded content"
	fixedRequest             = "fixed-request"
	plainChunked             = "chunked-plain"
	equalLengthRule          = "R9112-6.3-07.02"
	methodFramingRule        = "R9112-6-01.01"
	compressionParameterRule = "R9112-7.2-01.02"
	transferCodingRule       = "R9112-7.2-01.01"
	leadingFieldRule         = "R9112-2.2-07.01"
	continueStatusRule       = "R9110-10.1.1-04.01"
	continueFinalRule        = "R9110-10.1.1-06.01"
)

// RFC 9112 sections 6.3, 7 and 7.1.1. Hold the decoded message constant.
// Independently vary framing, coding case, and the extension.
func (r *Report) checkEcho(ctx context.Context, o Options, i int, j contracts.Job) {
	r.checkEchoHeaders(ctx, o, i, j)
	if j.Binding.Transport == "tcp" {
		r.checkTruncated(ctx, o, i, j, false)
	}
	r.checkEqualLengths(ctx, o, i, j)
	// RFC 9112 section 6. The ordinary POST already carried these
	// four bytes. Only score an OPTIONS route which also echoes content.
	opt := audit{r, i, "options-body", "Four bytes with the same declared length on POST and OPTIONS"}
	reply := o.observe(ctx, j, opt, requestLine(j, "OPTIONS", j.Fixture.Path, "Content-Type: text/plain\r\nContent-Length: 4\r\n")+"test", false)
	if reply.echoes("test") {
		opt.check(methodFramingRule, "Same length framing across methods", "Exact OPTIONS and POST echo", true)
	} else if reply.err != nil {
		opt.block(methodFramingRule, reply.err.Error())
	} else {
		r.gap(i, methodFramingRule, "inapplicable", "No second method with the same echo semantics")
	}
	r.checkContinue(ctx, o, i, j)
	r.legacyExpect(ctx, o, i, j)
	r.checkUncodedEcho(ctx, o, i, j)
	r.checkTransferEcho(ctx, o, i, j)
}

// RFC 9112 sections 6.3, 8 and 9.6. Stop a single small POST early
// on a dedicated TCP stream. Never append data after the write shutdown.
func (r *Report) checkTruncated(ctx context.Context, o Options, i int, j contracts.Job, chunked bool) {
	name, id, tail := "short-upload", "R9112-6.3-09.01", "Content-Length: 4\r\n\r\nte"
	if chunked {
		name, id, tail = "unfinished-chunks", "R9112-8-01.01", "Transfer-Encoding: chunked\r\n\r\n2\r\nte\r\n"
	}
	a := audit{r, i, name, "Echo upload stopped after two content bytes by TCP write shutdown"}
	req := "POST " + j.Fixture.Path + " HTTP/1.1\r\nHost: " + j.Binding.Authority + "\r\n" + tail
	x := o.observe(ctx, j, a, req, true)
	// RFC 9112 section 8 permits closure without an error response.
	silent := x.end == orderlyEOF && len(x.raw) == 0
	if !chunked {
		a.truncatedClosure(x, silent)
	}
	complete := x.delimited("POST")
	rejected := silent || (complete && (x.code == 400 || x.code == 408))
	accepted := complete && x.echoes("te")
	if !rejected && !accepted {
		a.block(id, "Neither an attributable input error nor an exact partial echo was observed")
		if !chunked {
			a.block("R9112-9.6-05.01", "No decisive response to half-close")
		}
		return
	}
	seen := strconv.Itoa(x.code)
	switch {
	case silent:
		seen = "EOF without a response"
	case accepted:
		seen = "200 with exact two-byte partial echo"
	}
	a.check(id, "Do not accept incomplete content as complete", seen, rejected)
	if !chunked {
		a.check("R9112-9.6-05.01", "A half-close cannot replace the declared content boundary", seen, rejected)
	}
}

// RFC 9112 sections 6.1 and 7.1. A coding parameter and a chunk
// extension are different. Check the former only after a plain control.
func (r *Report) checkCodingErrors(ctx context.Context, o Options, i int, j contracts.Job, chunks string) bool {
	rejectedUnknown := false
	for _, c := range []struct{ name, id, coding string }{
		{"unknown-coding", "R9112-6.1-08.01", "example-unsupported, chunked"},
		{"chunked-parameter", "R9112-7.1-04.01", "chunked;example=1"},
	} {
		a := audit{r, i, c.name, "Single POST with " + c.coding}
		x := o.observe(ctx, j, a, requestLine(j, "POST", j.Fixture.Path, "Transfer-Encoding: "+c.coding+"\r\n")+chunks, false)
		if x.err != nil {
			a.block(c.id, x.err.Error())
			continue
		}
		if c.name == "unknown-coding" {
			rejectedUnknown = codingRefused(x.code, true)
			a.recommend(c.id, "501 for unrecognized transfer coding", strconv.Itoa(x.code), x.code == 501)
		} else {
			a.codingParameter(c.id, x)
		}
	}
	return rejectedUnknown
}

// RFC 9112 section 6.1 recommends 501. Treat other refusals as
// unsupported only for the unknown control or after it was refused.
func codingRefused(code int, allowOtherRefusal bool) bool {
	return code == 501 || allowOtherRefusal && (code == 400 || code == 415)
}

// RFC 9112 section 7.2. These are transfer codings, independent of
// Content-Encoding. The control route has already echoed the same text.
func (r *Report) checkCompression(ctx context.Context, o Options, i int, j contracts.Job, rejectedUnknown bool) {
	const text = "0123456789ab"
	// A fixed Unix compress (.Z) encoding of the same twelve bytes.
	// Verified independently with BusyBox gzip -dc.
	compressed, _ := hex.DecodeString("1f9d903062c89841a3868d1b3872841103")
	var gz, zlibData bytes.Buffer
	for _, writer := range []io.WriteCloser{gzip.NewWriter(&gz), zlib.NewWriter(&zlibData)} {
		_, err := io.WriteString(writer, text)
		if closeErr := writer.Close(); err != nil || closeErr != nil {
			r.gap(i, transferCodingRule, "blocked", "Could not prepare compressed echo content")
			return
		}
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"gzip", gz.Bytes()}, {"x-gzip", gz.Bytes()}, {"deflate", zlibData.Bytes()},
		{"compress", compressed}, {"x-compress", compressed},
	} {
		coding := tc.name
		body := fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(tc.data), tc.data)
		a := audit{r, i, "transfer-" + coding, "Single " + coding + " transfer followed by chunked"}
		send := func(name string) observation {
			return o.observe(ctx, j, a, requestLine(j, "POST", j.Fixture.Path, "Transfer-Encoding: "+name+", chunked\r\n")+body, false)
		}
		x := send(coding)
		if x.err == nil && codingRefused(x.code, rejectedUnknown) {
			r.gap(i, transferCodingRule, "inapplicable", fmt.Sprintf("%s transfer coding refused (%d)", coding, x.code))
			continue
		}
		if !x.echoes(text) {
			switch {
			case !x.echoes(string(tc.data)):
				a.block(transferCodingRule, "Transfer decoding could not be established")
			case !rejectedUnknown:
				r.gap(i, transferCodingRule, "unobservable", coding+" support unclear because the unknown coding was not rejected")
			default:
				a.check(transferCodingRule, "Remove the transfer coding", "Coded bytes returned unchanged", false)
			}
			continue
		}
		a.check(transferCodingRule, "Remove the transfer coding", exactDecoding, true)
		y := send(coding + ";example=1")
		if y.err != nil {
			a.block(compressionParameterRule, y.err.Error())
			continue
		}
		a.codingParameter(compressionParameterRule, y)
	}
}

func (x observation) echoesIdentity(j contracts.Job) bool {
	b, _ := hex.DecodeString(j.Fixture.IdentityHex)
	return x.echoes(string(b))
}

// RFC 9112 sections 1.2, 2.2, 5.1 and 5.2. The declared resource
// returns only the value of X-Example, without reflecting other fields.
func (r *Report) checkFields(ctx context.Context, o Options, i int, j contracts.Job) {
	r.checkLeadingField(ctx, o, i, j)
	r.checkTrailerField(ctx, o, i, j)

	for _, c := range []struct {
		name, id, line, want string
		allow400             bool
	}{
		{"field-ows", fieldWhitespaceRule, "X-Example:\t alpha \t", "alpha", false},
		{"field-case", "R9110-5.1-01.01", "x-EXAMPLE: alpha", "alpha", false},
		{"opaque-field", "R9112-1.2-02.01", "X-Example: a\x80z", "a\x80z", false},
		{"folded-field", foldedFieldRule, "X-Example: a\r\n b", "a b", true},
		// RFC 9110 section 5.5.
		{"nul-field", nulFieldRule, "X-Example: a\x00b", "a b", true},
		{"lf-field", nulFieldRule, "X-Example: a\nX-Other: b", "a X-Other: b", true},
		{"bare-cr-field", bareCRRule, "X-Example: a\rb", "a b", true},
	} {
		a := audit{r, i, c.name, "GET " + j.Fixture.Path + " with one controlled field value"}
		x := o.observe(ctx, j, a, requestLine(j, "GET", j.Fixture.Path, c.line+"\r\n"), false)
		if x.err != nil {
			a.block(c.id, x.err.Error())
			continue
		}
		if c.allow400 && x.code == 400 {
			a.check(c.id, "Reject or normalize", "Rejected with 400", true)
			continue
		}
		if x.code != 200 {
			a.block(c.id, fmt.Sprintf("No public field value, status %d", x.code))
			continue
		}
		v, err := x.content(4096)
		if err != nil || !x.delimited("GET") {
			a.incompleteResponse(c.id, x, "No complete field echo")
			continue
		}
		match := string(v) == c.want || otherFieldValue(c.name, string(v))
		a.check(c.id, "Preserve the specified field value after parsing", fmt.Sprintf("Matching echo %t", match), match)
	}
}

// Accept the other values that the RFCs allow for a field line.
func otherFieldValue(name, v string) bool {
	switch name {
	case "folded-field":
		return len(v) >= 3 && v[0] == 'a' && v[len(v)-1] == 'b' && strings.Trim(v[1:len(v)-1], " ") == ""
	case "lf-field":
		// RFC 9112 section 2.2 lets a recipient end the line at the LF.
		return v == "a"
	}
	return false
}

// RFC 9110 section 10.1.1. Withhold the four content bytes until the
// origin sends 100. Neither an early final status nor a timeout establishes
// an origin violation. This exchange measures ordering, never latency.
func (r *Report) checkContinue(ctx context.Context, o Options, i int, j contracts.Job) {
	a := audit{r, i, "continue", "POST headers with Expect: 100-Continue, content held until 100"}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	c, release, err := o.open(ctx, j)
	if err != nil {
		a.block(continueStatusRule, err.Error())
		return
	}
	defer release()
	req := requestLine(j, "POST", j.Fixture.Path, "Expect: 100-Continue\r\nContent-Length: 4\r\n")
	if _, err = io.WriteString(c, req); err != nil {
		a.block(continueStatusRule, err.Error())
		return
	}
	a.continueResponse(c)
}

// RFC 9112 sections 7.1 and 7.2 recommend error treatment without
// prescribing a particular status. A transient failure is inconclusive.
func (a audit) codingParameter(id string, x observation) {
	switch {
	case x.code == 400 || x.code == 415 || x.code == 422 || x.code == 501:
		a.recommend(id, "Treat coding parameters as an error", strconv.Itoa(x.code), true)
	case x.echoes("0123456789ab"):
		a.recommend(id, "Treat coding parameters as an error", "Exact echo despite parameter", false)
	default:
		a.block(id, fmt.Sprintf("Cannot attribute status %d to the coding parameter", x.code))
	}
}

func (r *Report) checkUncodedEcho(ctx context.Context, o Options, i int, j contracts.Job) {
	// RFC 9112 section 6.3 item 7 and Appendix B.5. The latter uses
	// base64-shaped content so a MIME decoder would change the bytes.
	for _, c := range []struct{ name, id, fields, want string }{
		{"zero-request", "R9112-6.3-10.01", "", ""},
		{"mime-coding", "R9112-B.5-01.01", "Content-Length: 4\r\nContent-Transfer-Encoding: base64\r\n", "YWJj"},
	} {
		a := audit{r, i, c.name, "POST with " + strconv.Itoa(len(c.want)) + " content octets"}
		x := o.observe(ctx, j, a, requestLine(j, "POST", j.Fixture.Path, c.fields)+c.want, false)
		if x.err != nil || x.code != 200 {
			a.block(c.id, "Echo unavailable for this request")
			continue
		}
		body, err := x.content(4096)
		if err != nil {
			a.block(c.id, err.Error())
			continue
		}
		if c.name == "mime-coding" && string(body) != "abc" && string(body) != c.want {
			a.block(c.id, "Unexplained echo transformation")
			continue
		}
		a.check(c.id, "Return the unchanged HTTP content", fmt.Sprintf("%d octets echoed", len(body)), string(body) == c.want)
	}
}

func (r *Report) checkLeadingField(ctx context.Context, o Options, i int, j contracts.Job) {
	// RFC 9112 section 2.2. The valid field following the discarded line
	// must still be processed. The public route echoes the first value.
	lead := audit{r, i, "leading-field", "Whitespace before first field, followed by a valid value"}
	req := "GET " + j.Fixture.Path + " HTTP/1.1\r\n X-Example: ignored\r\nHost: " + j.Binding.Authority + "\r\nX-Example: normal\r\nConnection: close\r\n\r\n"
	x := o.observe(ctx, j, lead, req, false)
	switch {
	case x.err == nil && x.code >= 400 && x.code < 500:
		lead.check(leadingFieldRule, "Reject or ignore the entire line", strconv.Itoa(x.code), true)
	case x.echoes("normal") || x.echoes("ignored"):
		lead.check(leadingFieldRule, "Discard the leading line", "First valid value echoed: "+strconv.FormatBool(x.echoes("normal")), x.echoes("normal"))
	default:
		lead.block(leadingFieldRule, "Could not determine whether the first line was discarded")
	}
}

func (r *Report) checkTransferEcho(ctx context.Context, o Options, i int, j contracts.Job) {
	const text = "0123456789ab"
	const chunks = "a\r\n0123456789\r\n2\r\nab\r\n0\r\n\r\n"
	cases := []struct{ name, id, field, body string }{
		{fixedRequest, lengthFramingRule, "Content-Length: 12", text},
		{plainChunked, "R9112-7.1-03.01", "Transfer-Encoding: chunked", chunks},
		{"transfer-lower", caseNameRule, "transfer-encoding: chunked", chunks},
		{"transfer-upper", caseNameRule, "TRANSFER-ENCODING: chunked", chunks},
		{"chunked-mixed-case", "R9112-7-01.01", "Transfer-Encoding: ChUnKeD", chunks},
		{"chunked-request", "R9112-7.1.1-02.01", "Transfer-Encoding: chunked", "a;example=ok" + chunks[1:]},
	}
	control := true
	for _, c := range cases {
		a := audit{r, i, c.name, "POST " + j.Fixture.Path + " with " + c.field}
		if !control {
			a.block(c.id, "Required echo control did not succeed")
			continue
		}
		control = c.name != fixedRequest && c.name != plainChunked
		x := o.observe(ctx, j, a, requestLine(j, "POST", j.Fixture.Path, c.field+"\r\n")+c.body, false)
		if x.err != nil {
			a.block(c.id, x.err.Error())
			continue
		}
		if x.echoes(text) {
			switch c.name {
			case plainChunked:
				r.checkSupportedChunking(ctx, o, i, j, chunks)
			case "chunked-request":
				r.chunkWhitespace(ctx, o, i, j, chunks, text)
			}
			control = true
			a.check(contentReadRule, "Read the entire request or close", "Full request content echoed", true)
			a.check(c.id, "Decode and preserve the 12 content octets", exactEcho, true)
			continue
		}
		// RFC 9112 section 6.3 permits a service to require a known length.
		a.failedEcho(c.id, c.name, x)
	}
	if !control {
		r.blockTransferChecks(i, j)
	}
}

// RFC 9110 section 5.6.3 and RFC 9112 section 7.1.1. Vary only the
// optional bad whitespace after the unpadded extension succeeded.
func (r *Report) chunkWhitespace(ctx context.Context, o Options, i int, j contracts.Job, chunks, text string) {
	const id = "R9110-5.6.3-01.01"
	a := audit{r, i, "chunk-extension-bws", "Chunk size line a ; example = ok"}
	req := requestLine(j, "POST", j.Fixture.Path, "Transfer-Encoding: chunked\r\n") + "a ; example = ok" + chunks[1:]
	x := o.observe(ctx, j, a, req, false)
	switch {
	case x.silent():
		r.gap(i, id, "unobservable", a.scenario+" - Closed without a response to the padded extension")
	case x.err != nil:
		a.block(id, x.err.Error())
	case x.echoes(text):
		a.check(id, "Same decoded content", exactEcho, true)
	case a.limitedRequest(id, x.code):
		return
	case x.code >= 400 && x.code <= 500:
		a.check(id, "Parse the padded extension", strconv.Itoa(x.code), false)
	default:
		r.gap(i, id, "unobservable", a.scenario+" - No comparable echo")
	}
}

func (r *Report) blockTransferChecks(i int, j contracts.Job) {
	// The unfinished upload and transfer coding checks require a plain chunked echo.
	for _, id := range []string{"R9112-8-01.01", "R9112-6.1-08.01", "R9112-7.1-04.01", codingPrecedenceRule, chunkSizeRule, chunkOverflowRule, transferCodingRule, compressionParameterRule, emptyMemberRule, foldedFieldRule, nulFieldRule, unfinishedCodingRule, chunkExtensionRule, bareCRRule} {
		if selectedRule(j, id) {
			r.gap(i, id, "blocked", "Plain chunked echo control did not succeed")
		}
	}
}

func (a audit) failedEcho(id, name string, x observation) {
	if a.limitedRequest(id, x.code) {
		return
	}
	if x.code == 411 {
		a.block(id, "411 requires a known length and does not establish a decoding violation")
		return
	}
	if name != fixedRequest && (rejectedVariant(x.code) || x.code == 501) {
		a.check(id, "Accept this valid encoding on the echo route", strconv.Itoa(x.code), false)
		return
	}
	a.block(id, "No exact echo. Cannot attribute a different response to the framing rule")
}

func (a audit) continueResponse(c io.ReadWriter) {
	in := bufio.NewReader(io.LimitReader(c, 64<<10))
	sent := false
	for range 33 {
		res, err := http.ReadResponse(in, &http.Request{Method: "POST"})
		if err != nil {
			break
		}
		if res.StatusCode >= 200 {
			a.continueFinal(sent, res.StatusCode)
			return
		}
		if res.StatusCode == 101 {
			break
		}
		if res.StatusCode != 100 || sent {
			continue
		}
		a.check(continueStatusRule, "100 or early final status", "100 before content", true)
		a.check("R9110-10.1.1-04.02", "Do not wait for content", "100 received before write", true)
		a.check("R9110-10.1.1-01.02", "Recognize mixed-case 100-Continue", "100 received", true)
		if _, err = io.WriteString(c, "test"); err != nil {
			a.block(continueFinalRule, err.Error())
			return
		}
		sent = true
	}
	if sent {
		a.block(continueFinalRule, "No final status established after 100")
	} else {
		a.block(continueStatusRule, "No 100 or early final status established")
	}
}

func (a audit) continueFinal(sent bool, status int) {
	if sent {
		a.check(continueFinalRule, "Final status after 100", strconv.Itoa(status), true)
	} else {
		a.check(continueStatusRule, "100 or early final status", strconv.Itoa(status), true)
	}
}

func (r *Report) checkSupportedChunking(ctx context.Context, o Options, i int, j contracts.Job, chunks string) {
	if j.Binding.Transport == "tcp" {
		r.checkTruncated(ctx, o, i, j, true)
	}
	rejectedUnknown := r.checkCodingErrors(ctx, o, i, j, chunks)
	r.checkCodingPrecedence(ctx, o, i, j)
	r.checkChunkSizes(ctx, o, i, j)
	r.checkSpelledCodings(ctx, o, i, j)
	r.checkCompression(ctx, o, i, j, rejectedUnknown)
}

func (a audit) truncatedClosure(x observation, silent bool) {

	if silent {
		a.check("R9112-6.3-09.02", "Close the connection", "EOF without a response", true)
	} else {
		a.closure("R9112-6.3-09.02", x, "POST")
	}
}

// RFC 9110 section 15.2. A 1.0 client sends the body without waiting for 100.
func (r *Report) legacyExpect(ctx context.Context, o Options, i int, j contracts.Job) {
	const id = "R9110-15.2-01.01"
	a := audit{r, i, "http10-expect", "HTTP/1.0 POST with Expect: 100-continue"}
	req := "POST " + j.Fixture.Path + " HTTP/1.0\r\nHost: " + j.Binding.Authority + "\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\ntest"
	x := o.observe(ctx, j, a, req, false)
	if len(x.interim) == 0 && x.err != nil {
		a.block(id, x.err.Error())
		return
	}
	a.check(id, "No 1xx response to HTTP/1.0", fmt.Sprintf("%d interim responses, status %d", len(x.interim), x.code), len(x.interim) == 0 && x.code >= 200)
}

// RFC 9112 section 7.1.2. X-Example has no definition permitting a merge.
func (r *Report) checkTrailerField(ctx context.Context, o Options, i int, j contracts.Job) {
	const id = trailerMergeRule
	a := audit{r, i, "trailer-as-header", "X-Example sent only as a trailer on a zero-length chunked GET"}
	req := requestLine(j, "GET", j.Fixture.Path, "Transfer-Encoding: chunked\r\nTrailer: X-Example\r\n") + "0\r\nX-Example: trailer-only\r\n\r\n"
	x := o.observe(ctx, j, a, req, false)
	switch {
	case x.err != nil:
		a.block(id, x.err.Error())
	case x.echoes("trailer-only"):
		a.check(id, "Keep trailer separate", "Returned the trailer as a header", false)
	case x.echoes(""):
		a.check(id, "Keep trailer separate", "No X-Example header returned", true)
	default:
		r.gap(i, id, "unobservable", "No comparable field response to the chunked GET")
	}
}

// Compare a small POST with the successful echo control. RFC 9112 section 6.3
// reads the length as decimal, and section 5.1 excludes the whitespace around it.
func (r *Report) checkEchoHeaders(ctx context.Context, o Options, i int, j contracts.Job) {
	const length = "Content-Length: 4"
	for _, tc := range []struct{ name, id, line, body string }{
		{"post-range", "R9110-14.2-04.02", length + "\r\nRange: bytes=0-0", "test"},
		{"post-content-location", "R9110-8.7-09.01", length + "\r\nContent-Location: /other", "test"},
		{"post-content-range", "R9110-14.4-04.01", length + "\r\nContent-Range: bytes 0-1/10", "test"},
		{"length-leading-zeros", lengthFramingRule, "Content-Length: 0004", "test"},
		{"length-not-octal", lengthFramingRule, "Content-Length: 010", "0123456789"},
		{"length-double-zero", lengthFramingRule, "Content-Length: 00", ""},
		{"length-tight", fieldWhitespaceRule, "Content-Length:4", "test"},
		{"length-padded", fieldWhitespaceRule, "Content-Length: \t4 \t", "test"},
		{"length-lower", caseNameRule, "content-length: 4", "test"},
		{"length-upper", caseNameRule, "CONTENT-LENGTH: 4", "test"},
		{"expect-lower", caseNameRule, length + "\r\nexpect: 100-continue", "test"},
		{"expect-upper", caseNameRule, length + "\r\nEXPECT: 100-continue", "test"},
	} {
		a := audit{r, i, tc.name, "POST with " + strconv.Quote(tc.line)}
		x := o.observe(ctx, j, a, requestLine(j, "POST", j.Fixture.Path, tc.line+"\r\n")+tc.body, false)
		if a.limitedRequest(tc.id, x.code) {
			continue
		}
		if x.err != nil || x.code > 500 {
			a.uncertain(tc.id, "No comparable POST response")
			continue
		}
		a.check(tc.id, exactEcho, fmt.Sprintf("Status %d, matching content %t", x.code, x.echoes(tc.body)), x.echoes(tc.body))
	}
}

// RFC 9112 section 6.3 item 5 permits rejecting even an identical
// decimal list. Only an accepted list triggers the single-length rule.
func (r *Report) checkEqualLengths(ctx context.Context, o Options, i int, j contracts.Job) {
	const want = "One four-byte content length"
	const line = "Content-Length: 4\r\n"
	for _, tc := range []struct{ name, evidence, fields string }{
		{"equal-lengths", "One field containing two identical decimal values", "Content-Length: 4, 4\r\n"},
		{"equal-lengths-three", "One field containing three identical decimal values", "Content-Length: 4, 4, 4\r\n"},
		{"equal-length-lines", "Two field lines with the same decimal value", line + line},
	} {
		a := audit{r, i, tc.name, tc.evidence}
		x := o.observe(ctx, j, a, requestLine(j, "POST", j.Fixture.Path, tc.fields)+"test", false)
		switch {
		case x.echoes("test"):
			a.check(equalLengthRule, want, exactEcho, true)
		case x.err == nil && x.code == 400:
			r.gap(i, equalLengthRule, "inapplicable", tc.name+" - Identical lengths rejected as permitted by RFC 9110 section 8.6")
		case x.code == 200 && x.delimited("POST"):
			a.check(equalLengthRule, want, "200 with "+strconv.Itoa(len(x.body))+" content octets", false)
		default:
			a.block(equalLengthRule, "Single length not established")
		}
	}
}
