package verify

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/SuppieRK/rfc-tests/contracts"
)

const (
	fieldNameSpaceRule  = "R9112-5.1-02.01"
	fieldWhitespaceRule = "R9112-5.1-01.02"
	foldedFieldRule     = "R9112-5.2-02.01"
	nulFieldRule        = "R9110-5.5-01.01"
	trailerMergeRule    = "R9112-7.1.2-01.01"
	lengthFramingRule   = "R9112-6.3-08.01"

	sectionEnd  = "\r\n\r\n" // Ends the last field line and its section
	lastChunk   = "0" + sectionEnd
	silentClose = "Closed without a response"
)

// Transfer-Encoding field lines that parsers read differently. A server and
// a peer in front of it that disagree about one of them also disagree about
// where the request ends.
var codingSpellings = []struct {
	name, lines string
	rule        string // Decides decoding without a Content-Length, if anything does
	unfinished  bool   // Another coding than chunked comes last
}{
	{"coding-space", "Transfer-Encoding: chunked ", fieldWhitespaceRule, false},
	{"coding-tab", "Transfer-Encoding:\tchunked", fieldWhitespaceRule, false},
	{"coding-case", "Transfer-Encoding: CHUNKED", "", false},
	{"coding-leading-comma", "Transfer-Encoding: , chunked", emptyMemberRule, false},
	{"coding-trailing-comma", "Transfer-Encoding: chunked,", emptyMemberRule, false},
	{"coding-fold", "Transfer-Encoding:\r\n chunked", foldedFieldRule, false},
	{"coding-parameter", "Transfer-Encoding: chunked;example=1", "", false},
	{"coding-repeated", "Transfer-Encoding: chunked, chunked", "", false},
	{"coding-unknown", "Transfer-Encoding: x-chunked", "", true},
	{"coding-identity", "Transfer-Encoding: identity", "", true},
	{"coding-empty", "Transfer-Encoding:", "", true},
	{"coding-lines", "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity", "", true},
	{"coding-vtab", "Transfer-Encoding: \vchunked", unfinishedCodingRule, false},
	{"coding-formfeed", "Transfer-Encoding: \fchunked", unfinishedCodingRule, false},
	{"coding-nul", "Transfer-Encoding: chunked\x00", nulFieldRule, false},
}

// RFC 9112 section 6.1. The server closes after responding whichever field it
// trusts. With a length of five, both fields describe the same octets. The short
// length and the pipelined GET show whether the rest starts another request.
func (r *Report) checkBothFramings(ctx context.Context, o Options, i int, j contracts.Job, host string) {
	const length = "Content-Length: 5\r\n"
	const coding = "Transfer-Encoding: chunked\r\n"
	head := "GET " + j.Fixture.Path + requestLineEnd + host
	for _, tc := range codingSpellings {
		a := audit{r, i, tc.name + "-and-length", "Content-Length: 5 and " + strconv.Quote(tc.lines) + ", both describing the same bytes"}
		a.closesFraming(bothFramingCloseRule, o.followFraming(ctx, j, a, head+length+tc.lines+sectionEnd+lastChunk))
	}
	old := "GET " + j.Fixture.Path + " HTTP/1.0\r\n" + host + "Connection: keep-alive\r\n"
	for _, tc := range []struct{ name, id, evidence, request string }{
		{"length-after-coding", bothFramingCloseRule, "Transfer-Encoding: chunked before Content-Length: 5", head + coding + length + "\r\n" + lastChunk},
		{"coding-and-signed-length", bothFramingCloseRule, "Transfer-Encoding: chunked and Content-Length: +5", head + "Content-Length: +5\r\n" + coding + "\r\n" + lastChunk},
		{"coding-and-invalid-length", bothFramingCloseRule, "Transfer-Encoding: chunked and Content-Length: 5x", head + "Content-Length: 5x\r\n" + coding + "\r\n" + lastChunk},
		{"coding-and-short-length", bothFramingCloseRule, "Content-Length counts only the first chunk size line", head + "Content-Length: 3\r\n" + coding + "\r\n4\r\ntest\r\n" + lastChunk},
		{"coding-and-length-pipelined", bothFramingCloseRule, "An ordinary GET follows the content before the response", head + length + coding + "\r\n" + lastChunk + requestLine(j, "GET", j.Fixture.Path, "")},
		{"http10-coding-and-length", codedLegacyCloseRule, "HTTP/1.0 request with keep-alive and both framing fields", old + length + coding + "\r\n" + lastChunk},
	} {
		a := audit{r, i, tc.name, tc.evidence}
		a.closesFraming(tc.id, o.followFraming(ctx, j, a, tc.request))
	}
}

// RFC 9112 section 6.1. The duty to close starts with a response, and a silent
// close shows none.
func (a audit) closesFraming(id string, x followed) {
	if x.silent() {
		a.uncertain(id, silentClose)
		return
	}
	a.followedClosure(id, x)
}

// RFC 9112 section 6.3, item 4. The last chunk ends the request for a server
// that reads any of these as chunked, and it is too short to hold content.
func (r *Report) checkUnusualCodings(ctx context.Context, o Options, i int, j contracts.Job, head string) {
	for _, tc := range codingSpellings {
		if !tc.unfinished {
			continue
		}
		a := audit{r, i, tc.name, "Request with " + strconv.Quote(tc.lines)}
		x := o.followFraming(ctx, j, a, head+tc.lines+sectionEnd+lastChunk)
		if x.silent() {
			a.uncertain(unfinishedCodingRule, silentClose)
			a.uncertain(unfinishedCloseRule, silentClose)
			continue
		}
		a.unfinishedCoding(x)
	}
}

// RFC 9112 section 6.3, item 5. A reader that stops at the first unexpected
// character and one that skips it find different ends for the same request.
func (r *Report) checkUnusualLengths(ctx context.Context, o Options, i int, j contracts.Job, head string) {
	const body = "abc\r\n"
	for _, tc := range []struct{ name, value, body string }{
		{"hex-length", "0x5", body},
		{"octal-length", "0o5", body},
		{"spaced-length", "0 5", body},
		{"formfeed-length", "\f5", body},
		{"minus-zero-length", "-0", ""},
		{"empty-length", "", ""},
	} {
		a := audit{r, i, tc.name, "Request with Content-Length: " + strconv.Quote(tc.value)}
		x := o.followFraming(ctx, j, a, head+"Content-Length: "+tc.value+sectionEnd+tc.body)
		if x.silent() {
			for _, id := range []string{invalidLengthRule, lengthStatusRule, lengthCloseRule} {
				a.uncertain(id, silentClose)
			}
			continue
		}
		a.invalidLength(x)
	}
}

// RFC 9112 section 5.1. A server that drops the field, one that trims its name
// and one that uses Content-Length all read the same five octets here.
func (r *Report) checkCodingName(ctx context.Context, o Options, i int, j contracts.Job) {
	a := audit{r, i, "coding-space-before-colon", "Content-Length: 5 and a space between Transfer-Encoding and its colon"}
	x := o.observe(ctx, j, a, requestLine(j, "GET", j.Fixture.Path, "Content-Length: 5\r\nTransfer-Encoding : chunked\r\n")+lastChunk, false)
	switch {
	case x.silent():
		a.uncertain(fieldNameSpaceRule, silentClose)
	case x.err != nil:
		a.block(fieldNameSpaceRule, x.err.Error())
	case a.limitedRequest(fieldNameSpaceRule, x.code):
	default:
		a.check(fieldNameSpaceRule, "400", strconv.Itoa(x.code), x.code == 400)
	}
}

// RFC 9112 section 6.3. Every request carries the same chunked content. Only
// the spelling of its framing changes after the plain spelling succeeded.
func (r *Report) checkSpelledCodings(ctx context.Context, o Options, i int, j contracts.Job) {
	const text = "test"
	const coded = "4\r\n" + text + "\r\n" + lastChunk
	length := "Content-Length: " + strconv.Itoa(len(coded)) + "\r\n"
	send := func(a audit, fields string) observation {
		return o.observe(ctx, j, a, requestLine(j, "POST", j.Fixture.Path, fields+"\r\n")+coded, false)
	}
	for _, tc := range codingSpellings {
		both := audit{r, i, tc.name + "-over-length", "POST with a Content-Length and " + strconv.Quote(tc.lines)}
		both.spelledPrecedence(send(both, length+tc.lines), text, coded)
		if tc.rule == "" {
			continue
		}
		a := audit{r, i, tc.name, "POST with " + strconv.Quote(tc.lines)}
		a.spelledCoding(tc.rule, send(a, tc.lines), text)
	}
	// RFC 9112 section 7.1. Sixteen octets, or eight for an octal reader.
	zeros := audit{r, i, "chunk-size-leading-zeros", "POST with one chunk of size 010"}
	sixteen := "0123456789abcdef"
	zeros.spelledCoding(chunkSizeRule, o.observe(ctx, j, zeros, requestLine(j, "POST", j.Fixture.Path, "Transfer-Encoding: chunked\r\n")+"010\r\n"+sixteen+chunkEnd, false), sixteen)
	// RFC 9110 section 5.1. Another field name cannot select chunked framing.
	a := audit{r, i, "coding-underscore", "POST with a Content-Length and \"Transfer_Encoding: chunked\""}
	x := send(a, length+"Transfer_Encoding: chunked")
	const want = "Use Content-Length for the content"
	switch {
	case x.echoes(coded):
		a.check(lengthFramingRule, want, exactEcho, true)
	case x.echoes(text):
		a.check(lengthFramingRule, want, "Content decoded as chunked", false)
	default:
		a.uncertain(lengthFramingRule, "No content that shows the framing")
	}
}

// The plain spelling has its own check, where missing evidence blocks the rule.
// Here it only leaves one more spelling undecided. RFC 9112 section 6.1 also
// recommends 501 for a coding that the server does not understand.
func (a audit) spelledPrecedence(x observation, text, coded string) {
	const want = "Do not frame the content by Content-Length"
	switch {
	case x.echoes(text):
		a.check(codingPrecedenceRule, want, exactDecoding, true)
	case x.echoes(coded):
		a.check(codingPrecedenceRule, want, "Chunked framing returned as content", false)
	case a.limitedRequest(codingPrecedenceRule, x.code):
	case x.err == nil && (x.code >= 400 && x.code < 500 || x.code == http.StatusNotImplemented):
		a.r.gap(a.i, codingPrecedenceRule, "inapplicable", a.scenario+" - Request rejected as permitted by RFC 9112 section 6.1")
	default:
		a.uncertain(codingPrecedenceRule, "No exact echo or rejection")
	}
}

// Whitespace, empty list members and leading zeros are valid. A fold or a NUL
// can be rejected or repaired. Any other control character makes an unknown
// coding, but RFC 9110 section 2.4 lets a recipient recover the evident meaning.
func (a audit) spelledCoding(id string, x observation, text string) {
	valid := id == fieldWhitespaceRule || id == emptyMemberRule || id == chunkSizeRule
	want := "Reject with 400 or decode the chunked content"
	if valid {
		want = "Decode the chunked content"
	}
	switch {
	case x.echoes(text) && id == unfinishedCodingRule:
		a.recommend(id, "Reject with 400", exactDecoding, false)
	case x.echoes(text):
		a.check(id, want, exactDecoding, true)
	case x.err != nil:
		a.inconclusiveGET(id, x, x.err.Error())
	case a.limitedRequest(id, x.code):
	case x.code == http.StatusBadRequest:
		a.check(id, want, "400", !valid)
	case x.code == http.StatusOK && x.delimited("POST"):
		a.check(id, want, "200 with "+strconv.Itoa(len(x.body))+" other content octets", false)
	case valid && (rejectedVariant(x.code) || x.code == http.StatusNotImplemented):
		a.check(id, want, strconv.Itoa(x.code), false)
	default:
		a.uncertain(id, "Status "+strconv.Itoa(x.code)+" does not show how the coding was read")
	}
}

// RFC 9112 section 7.1.2. Host defines no merge of a trailer into the header
// section. The self link shows which authority the server used.
func (r *Report) checkHostTrailer(ctx context.Context, o Options, i int, j contracts.Job) {
	const want = "Keep the authority of the Host header field"
	const other = "trailer.invalid"
	_, path := uriTarget(j)
	a := audit{r, i, "host-trailer", "Chunked GET for the self link with \"Host: " + other + "\" in the trailer section"}
	x := o.observe(ctx, j, a, requestLine(j, http.MethodGet, path, "Transfer-Encoding: chunked\r\nTrailer: Host\r\n")+"0\r\nHost: "+other+sectionEnd, false)
	switch u, ok := x.selfLink(); {
	case ok && strings.EqualFold(u.Host, other):
		a.check(trailerMergeRule, want, "Self link uses the trailer", false)
	case ok && strings.EqualFold(u.Host, j.Binding.Authority):
		a.check(trailerMergeRule, want, "Self link uses the header field", true)
	case x.err != nil:
		a.inconclusiveGET(trailerMergeRule, x, x.err.Error())
	default:
		a.uncertain(trailerMergeRule, "No comparable self link")
	}
}
