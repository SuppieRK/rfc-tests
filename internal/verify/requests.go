package verify

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/SuppieRK/rfc-tests/contracts"
)

const (
	invalidHostRule         = "R9112-3.2-04.03"
	requestLineCapacityRule = "R9112-3-05.01"
	methodCaseRule          = "R9112-3.1-01.01"
	tlsClosureRule          = "R9112-9.8-02.01"
	ifNoneMatchRule         = "R9110-13.1.2-02.02"
	asteriskFormRule        = "R9112-3.2.4-01.01"
	persistenceRule         = "R9112-9.3-01.01"
	pipelineOrderRule       = "R9112-9.3.2-02.01"
	higherMinorRule         = "R9110-6.2-01.01"
	invalidTargetRule       = "R9112-3.2-02.01"
	requestLineEnd          = " HTTP/1.1\r\n"
	invalidLengthRule       = "R9112-6.3-07.01"
	targetLimitRule         = "R9112-3-04.01"
)

// RFC 9112 section 3.2. Each case is a single, isolated request for the
// public fixture. Never reuse an invalid request's connection.
func (r *Report) checkRequests(ctx context.Context, o Options, i int, j contracts.Job) {
	path := j.Fixture.Path
	scheme := "http"
	if j.Binding.Transport == "tls/tcp" {
		scheme = "https"
	}
	absolute := scheme + "://" + j.Binding.Authority + path
	get, err := o.baseline(ctx, j)
	control := audit{r, i, "get", "Isolated GET " + path}
	if get.err != nil {
		control.block("R9112-2.1-01.01", get.err.Error())
	} else {
		if j.Binding.Transport == "tls/tcp" {
			control.tlsResponse(get)
		}
		control.response(get, "GET", false)
	}
	if err != nil {
		reason := "fresh control GET: " + err.Error()
		r.blockHead(i, reason)
		control.block(absoluteFormRule, reason)
		control.block(higherMinorRule, reason)
		control.block(ifNoneMatchRule, reason)
	} else {
		// Positive request grammar control only. Tolerance for other separators
		// or methods cannot be inferred from acceptance of this line.
		control.check("R9112-3-01.01", "Parse a request line with single SP separators", "GET returned the expected representation", true)
		control.check("R9112-3.2-01.01", "Recognize the direct request target", "Known target returned expected content", true)
		control.check("R9112-3.2.1-01.01", "Resolve this origin-form path and optional query", path, true)
		control.check("R9110-9.1-05.01", "Demonstrate GET support", "GET 200 with matching content", true)
		control.media(get)
		r.checkHigherMinor(ctx, o, i, j)
		r.checkAbsoluteForm(ctx, o, i, j, absolute)
		r.checkHead(ctx, o, i, j, get)
		r.checkFile(ctx, o, i, j, get)
		r.fieldSizes(ctx, o, i, j, nil)
	}
	// RFC 9112 section 9.6. A complete GET followed by a TCP write shutdown.
	if j.Binding.Transport == "tcp" {
		a := audit{r, i, "half-close", "Client closed only its TCP write side after GET"}
		x := o.observe(ctx, j, a, requestLine(j, "GET", path, ""), true)
		if x.echoesIdentity(j) {
			a.check("R9112-9.6-05.02", "Complete response despite half-close", "Identity content received", true)
		} else {
			a.inconclusiveGET("R9112-9.6-05.02", x, "Could not establish whether the response was cancelled")
		}
	}
	r.checkTransferPreferences(ctx, o, i, j)
	r.pipeline(ctx, o, i, j)
	host := "Host: " + j.Binding.Authority + "\r\n"
	// RFC 9112 sections 6.1 and 9.3. Never open another protocol binding.
	legacy := o.capture(ctx, j, "GET "+path+" HTTP/1.0\r\n"+host+"Accept-Encoding: identity\r\n\r\n", false)
	old := audit{r, i, "http10", "HTTP/1.0 request without keep-alive"}
	if legacy.err != nil {
		old.block("R9112-6.1-07.01", legacy.err.Error())
	} else {
		old.response(legacy, "GET", true)
	}
	// RFC 9112 section 6.3, bodyless OPTIONS response when selected by the origin.
	r.checkOptions(ctx, o, i, j)
	r.checkLimits(ctx, o, i, j)
	r.checkTargets(ctx, o, i, j, absolute)
	r.checkHost(ctx, o, i, j, host, absolute)
	r.emptyURIHost(ctx, o, i, j, scheme)
	if j.Binding.Transport == "tcp" {
		r.httpsOverCleartext(ctx, o, i, j)
	}
	r.checkMalformedFields(ctx, o, i, j, host)
	r.checkFraming(ctx, o, i, j, host)
	r.checkContentRead(ctx, o, i, j, host)
	r.checkContentEnd(ctx, o, i, j, host)
	r.checkUnendedContent(ctx, o, i, j, host)
	r.checkClosedReuse(ctx, o, i, j, host)
}

// RFC 9110 sections 13.1.2 and 15.4.5, RFC 9112 section 6.3.
// An existing representation suffices. The wildcard needs
// no client-side interpretation of opaque entity tags.
func (f *fileChecks) checkConditional(ctx context.Context) {
	a := f.audit("not-modified", "Wildcard after matching identity GET")
	x := f.get(ctx, a, wireField{ifNoneMatch, "*"})
	if x.err != nil {
		a.block(ifNoneMatchRule, x.err.Error())
		return
	}
	if x.code != 200 && x.code != 304 {
		a.block(ifNoneMatchRule, "Could not establish an otherwise successful GET")
		return
	}
	a.check(ifNoneMatchRule, "304 for an existing representation", strconv.Itoa(x.code), x.code == 304)
	if x.code != 304 || !comparableRepresentation(f.control, x) {
		return
	}
	f.checkPrecedence(ctx)
	// RFC 9110 section 14.2. First establish the 304 without Range.
	b := f.audit("conditional-range", "Repeat the established conditional GET with a byte range")
	y := f.get(ctx, b, firstByte, wireField{ifNoneMatch, "*"})
	if y.err != nil || !comparableRepresentation(f.control, y) || !slices.Contains([]int{200, 206, 304, 416}, y.code) {
		b.block("R9110-14.2-04.01", "Could not compare conditional responses")
		return
	}
	b.check("R9110-14.2-04.01", "Preserve 304 despite Range", strconv.Itoa(y.code), y.code == 304)
}

// RFC 9112 sections 9.3 and 9.3.2. Only two valid safe requests are
// pipelined. The known GET body distinguishes its response from HEAD.
func (r *Report) pipeline(ctx context.Context, o Options, i int, j contracts.Job) {
	a := audit{r, i, "pipeline", "GET then HEAD on one connection"}
	first := "GET " + j.Fixture.Path + " HTTP/1.1\r\nHost: " + j.Binding.Authority + "\r\nAccept-Encoding: identity\r\n\r\n"
	// An explicitly nonpersistent listener gets a single ordinary GET.
	// Verify actual shutdown before applying the profile's close obligation.
	if j.Fixture.NonPersistent {
		r.nonPersistentResponse(i, j, o.observe(ctx, j, a, first, false))
		return
	}
	x := o.observe(ctx, j, a, first+requestLine(j, "HEAD", j.Fixture.Path, ""), false)
	if x.err != nil {
		a.block(persistenceRule, x.err.Error())
		return
	}
	closing := slices.Contains(list(x.fields, "Connection"), "close")
	if closing {
		a.recommend(persistenceRule, "Support persistent connections", "First response signaled close", false)
	}
	framed := x.fields.Get(contentLength) != "" || slices.Contains(list(x.fields, transferEncoding), "chunked")
	if !framed || x.code != 200 {
		if !closing {
			a.block(pipelineOrderRule, "No independently delimited ordinary first response")
		}
		return
	}
	reader := bufio.NewReader(bytes.NewReader(x.raw))
	get, err := finalResponse(reader, "GET")
	if err != nil {
		a.block(pipelineOrderRule, err.Error())
		return
	}
	want, _ := hex.DecodeString(j.Fixture.IdentityHex)
	body, err := io.ReadAll(io.LimitReader(get.Body, int64(len(want))+1))
	if err != nil || !bytes.Equal(body, want) {
		a.block(pipelineOrderRule, "Cannot identify the first response as the known GET")
		return
	}
	if closing {
		// Both requests were already queued and may have been processed
		// concurrently. Response order cannot establish processing time.
		return
	}
	_, err = finalResponse(reader, "HEAD")
	if err != nil {
		a.block(pipelineOrderRule, "Missing second response")
		return
	}
	// RFC 9112 sections 9 and 9.1. Both final messages were read from
	// one ordered transport, without a retry or a second dial.
	a.check("R9112-9.1-01.01", "One transport for both responses", "Two final responses on the same connection", true)
	if x.transportEOF() {
		// RFC 9112 section 9.8. The first body and the final HEAD
		// header section both ended independently of TLS shutdown.
		a.check("R9112-9-01.01", "Carry both responses to completion", "Two final statuses and "+string(x.end), true)
	} else {
		a.block("R9112-9-01.01", "No clean boundary after second response")
	}
	a.check("R9112-9.3-04.01", "First response independently delimited", "Read next status after known bytes", true)
	a.recommend(persistenceRule, "Support persistent connections", "Two responses on one connection", true)
	a.check("R9112-9.3-02.02", "Allow persistence by default", "Reused HTTP/1.1 connection", true)
	a.check(pipelineOrderRule, "Known GET precedes final HEAD response", "GET bytes followed by a second final status", true)
}

// RFC 9112 section 9.2. A 1xx response does not complete the request.
func finalResponse(reader *bufio.Reader, method string) (*http.Response, error) {
	for {
		res, err := http.ReadResponse(reader, &http.Request{Method: method})
		if err != nil {
			return nil, err
		}
		if res.StatusCode >= 200 {
			return res, nil
		}
	}
}

func (x observation) content(limit int) ([]byte, error) {
	if x.err != nil {
		return nil, x.err
	}
	if x.framedStream() {
		return x.body, nil
	}
	res, err := finalResponse(bufio.NewReader(bytes.NewReader(x.raw)), "GET")
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(res.Body, int64(limit)+1))
}

func (x observation) echoes(want string) bool {
	if x.err != nil || (x.version != http11 && !x.framedStream()) || x.code != 200 {
		return false
	}
	body, err := x.content(len(want))
	return err == nil && string(body) == want
}

func (r *Report) checkTransferPreferences(ctx context.Context, o Options, i int, j contracts.Job) {
	path := j.Fixture.Path
	// RFC 9112 section 7.4. TE is hop-specific. Nominate it in Connection.
	pref := audit{r, i, "te-quality", "GET offering deflate and excluding gzip with uppercase Q"}
	ranked := o.observe(ctx, j, pref, requestLine(j, "GET", path, "TE: deflate, gzip;Q=0\r\nConnection: TE\r\n"), false)
	if ranked.err != nil || ranked.code != 200 {
		pref.block("R9112-7.4-02.02", "No ordinary negotiated response")
	} else {
		codings := list(ranked.fields, transferEncoding)
		offered, excluded := true, false
		for _, coding := range codings {
			switch coding {
			case "chunked", "deflate":
			case "gzip", "x-gzip":
				excluded = true
			default:
				offered = false
			}
		}
		pref.check("R9112-7.4-02.01", "Only advertised codings or chunked", fmt.Sprint(codings), offered)
		pref.check("R9112-7.4-02.02", "No gzip when Q=0", fmt.Sprint(codings), !excluded)
	}
}

const absoluteFormRule = "R9112-3.2.2-03.01"

// RFC 9112 section 3.2.2. Compare only after a successful origin-form
// GET on the same connection binding, with the same Host and path.
func (r *Report) checkAbsoluteForm(ctx context.Context, o Options, i int, j contracts.Job, absolute string) {
	direct := audit{r, i, "absolute-form", "Origin-form GET matched the file. Only the target form changed."}
	abs := o.observe(ctx, j, direct, requestLine(j, "GET", absolute, ""), false)
	switch {
	case abs.err == nil && abs.code == 400:
		direct.check(absoluteFormRule, "Accept absolute form", "GET returned 400 Bad Request", false)
	case abs.echoesIdentity(j):
		direct.check(absoluteFormRule, "Accept absolute form", "GET returned the same identity content", true)
	default:
		direct.inconclusiveGET(absoluteFormRule, abs, "Could not separate target-form handling from resource or authority rejection")
	}
}

// A complete reply or a silent peer close is evidence, even when it
// cannot establish why the origin chose that response.
func (a audit) inconclusiveGET(id string, x observation, reason string) {
	if x.delimited("GET") || x.silent() {
		a.r.gap(a.i, id, "unobservable", a.scenario+" - "+reason)
		return
	}
	a.incompleteResponse(id, x, reason)
}

func (r *Report) checkTargets(ctx context.Context, o Options, i int, j contracts.Job, absolute string) {
	path := j.Fixture.Path
	// RFC 9112 sections 2.2 and 3. Recommendations produce warnings.
	lead := audit{r, i, "initial-empty-line", "One empty CRLF before the request line"}
	blank := o.observe(ctx, j, lead, "\r\n"+requestLine(j, "GET", path, ""), false)
	if blank.err != nil {
		lead.block("R9112-2.2-05.01", blank.err.Error())
	} else {
		lead.recommend("R9112-2.2-05.01", "Ignore one initial CRLF", strconv.Itoa(blank.code), blank.code == 200)
	}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	base := path + sep + "q="
	r.checkInvalidTargets(ctx, o, i, j, absolute, base)
	if pad := 8000 - len("GET  HTTP/1.1\r\n") - len(base); pad >= 0 {
		capacity := audit{r, i, "request-line-8000", "8000 octets including CRLF"}
		large := o.observe(ctx, j, capacity, requestLine(j, "GET", base+strings.Repeat("x", pad), ""), false)
		if large.err != nil {
			capacity.block(requestLineCapacityRule, large.err.Error())
		} else if large.code == 200 || large.code == 414 {
			capacity.recommend(requestLineCapacityRule, "Support 8000 request-line octets", strconv.Itoa(large.code), large.code == 200)
		} else {
			r.gap(i, requestLineCapacityRule, "unobservable", fmt.Sprintf("Status %d cannot distinguish query policy from line capacity", large.code))
		}
	}
}

// RFC 9110 section 7.4. Change only the target scheme on this cleartext connection.
func (r *Report) httpsOverCleartext(ctx context.Context, o Options, i int, j contracts.Job) {
	const id = "R9110-7.4-01.01"
	target := "https://" + j.Binding.Authority + j.Fixture.Path
	a := audit{r, i, "https-over-cleartext", "GET " + target + " over plain TCP"}
	x := o.observe(ctx, j, a, requestLine(j, "GET", target, ""), false)
	switch {
	case x.err != nil:
		a.inconclusiveGET(id, x, "No usable response to the HTTPS target: "+x.err.Error())
	case x.code >= 200 && x.code < 300 || x.code >= 400 && x.code < 500:
		a.recommend(id, "Reject unless the connection comes from a trusted gateway", strconv.Itoa(x.code), x.code >= 400)
	default:
		r.gap(i, id, "unobservable", a.scenario+" - Status "+strconv.Itoa(x.code)+" does not establish rejection")
	}
}

// RFC 9110 sections 4.2.1 and 4.2.2. A valid Host field cannot repair an empty URI host.
func (r *Report) emptyURIHost(ctx context.Context, o Options, i int, j contracts.Job, scheme string) {
	const id = "R9110-4.2.1-01.01"
	target := scheme + "://" + j.Fixture.Path
	a := audit{r, i, "absolute-empty-host", "GET " + target + " with a valid Host field"}
	x := o.observe(ctx, j, a, requestLine(j, "GET", target, ""), false)
	switch {
	case x.err != nil:
		a.block(id, x.err.Error())
	case x.code == 400 || x.code >= 200 && x.code < 300:
		a.check(id, "Reject the invalid URI", strconv.Itoa(x.code), x.code == 400)
	default:
		r.gap(i, id, "unobservable", "Status "+strconv.Itoa(x.code)+" does not establish URI rejection")
	}
}

func (r *Report) checkHost(ctx context.Context, o Options, i int, j contracts.Job, host, absolute string) {
	path := j.Fixture.Path
	cases := []struct{ name, id, target, fields string }{
		{"missing-host", "R9112-3.2-04.01", path, ""},
		{"absolute-no-host", "R9112-3.2-04.01", absolute, ""},
		{"absolute-duplicate-host", "R9112-3.2-04.02", absolute, host + host},
		{"absolute-invalid-host", invalidHostRule, absolute, "Host: bad host\r\n"},
		{"duplicate-host", "R9112-3.2-04.02", path, host + host},
		// RFC 9112 section 3.2 and RFC 9110 section 7.2. Host is uri-host and optional port.
		{"host-alpha-port", invalidHostRule, path, "Host: host:port\r\n"},
		{"host-open-literal", invalidHostRule, path, "Host: [::1\r\n"},
		{"host-userinfo", invalidHostRule, path, "Host: user@host\r\n"},
		{"host-slash", invalidHostRule, path, "Host: host/x\r\n"},
		{"invalid-host", invalidHostRule, path, "Host: bad host\r\n"},
		{"host-list", invalidHostRule, path, "Host: " + j.Binding.Authority + ", other.example\r\n"},
		{"space-before-colon", fieldNameSpaceRule, path, host + "X-Example : value\r\n"},
	}
	for _, c := range cases {
		a := audit{r, i, c.name, "GET on a fresh HTTP/1.1 connection, " + c.name}
		x := o.observe(ctx, j, a, "GET "+c.target+requestLineEnd+c.fields+"Connection: close\r\n\r\n", false)
		if x.err != nil {
			a.block(c.id, x.err.Error())
			continue
		}
		if a.limitedRequest(c.id, x.code) {
			continue
		}
		a.check(c.id, "400", strconv.Itoa(x.code), x.code == 400)
	}
}

// RFC 9112 section 2.2. No field-specific error rule covers these lines.
func (r *Report) checkMalformedFields(ctx context.Context, o Options, i int, j contracts.Job, host string) {
	head := "GET " + j.Fixture.Path + requestLineEnd
	for _, tc := range []struct{ name, evidence, line string }{
		{"missing-colon", "Isolated field line without a colon", "X-Example\r\n"},
		{"request-line-in-fields", "The request line repeated after the Host field", head},
	} {
		a := audit{r, i, tc.name, tc.evidence}
		a.malformedField(o.observe(ctx, j, a, head+host+tc.line+"\r\n", false))
	}
}

func (a audit) malformedField(x observation) {
	if x.err != nil {
		a.block("R9112-2.2-08.01", x.err.Error())
	} else {
		a.recommend("R9112-2.2-08.01", "Return 400", strconv.Itoa(x.code), x.code == 400)
	}
	// The closure recommendation has no RFC deadline. A complete reply
	// with no observed close by our deadline warrants only a warning.
	if x.end == readTimeout && x.delimited("GET") {
		a.recommend("R9112-2.2-08.02", "Close after the response", "No closure observed before the client timeout", false)
	} else {
		a.closure("R9112-2.2-08.02", x, "GET")
	}
}

// RFC 9110 sections 13.1.1 and 13.1.2. The same weak tag cannot satisfy
// If-Match, but it does match for If-None-Match on this stable resource.
func (f *fileChecks) checkTags(ctx context.Context) {
	tags := f.control.fields.Values("ETag")
	if len(tags) != 1 || !entityTag.MatchString(tags[0]) || len(tags[0]) > 4096 {
		return
	}
	f.emptyTagElement(ctx, tags[0])
	weak := "W/" + strings.TrimPrefix(tags[0], "W/")
	for _, tc := range []struct {
		name, id, field string
		status          int
	}{
		{"weak-if-match", "R9110-13.1.1-01.03", "If-Match", 412},
		{"weak-if-none-match", "R9110-13.1.2-01.03", "If-None-Match", 304},
	} {
		if tc.field == "If-Match" && !f.ifMatchControl(ctx) {
			f.report.gap(f.scope, tc.id, "unobservable", "The nonmatching If-Match control did not establish tag comparison")
			continue
		}
		a := f.audit(tc.name, tc.field+" with weak form of the current entity tag")
		x := f.get(ctx, a, wireField{strings.ToLower(tc.field), weak})
		if x.err != nil || !slices.Contains([]int{200, 304, 412}, x.code) || (x.code == 200 && !x.echoesIdentity(f.job)) || (x.fields.Get("ETag") != "" && x.fields.Get("ETag") != tags[0]) {
			a.block(tc.id, "No comparable conditional response")
			continue
		}
		a.check(tc.id, strconv.Itoa(tc.status), strconv.Itoa(x.code), x.code == tc.status)
	}
}

// RFC 9112 sections 3 and 3.1. Use declared fixture boundaries only.
// No size search. The request-target and whole request line differ.
func (r *Report) checkLimits(ctx context.Context, o Options, i int, j contracts.Job) {
	f := j.Fixture
	if n := f.LongestMethodBytes; n >= 4 && n <= 63 {
		a := audit{r, i, "long-method", fmt.Sprintf("Method of %d octets", n+1)}
		x := o.observe(ctx, j, a, requestLine(j, strings.Repeat("X", n+1), f.Path, ""), false)
		if x.err != nil || x.code < 400 {
			a.block("R9112-3-03.01", "Unsupported method not established")
		} else {
			a.recommend("R9112-3-03.01", "501 for an unsupported longer method", strconv.Itoa(x.code), x.code == 501)
		}
	}
	b := audit{r, i, "method-case", "Lowercase get compared with known GET"}
	y := o.observe(ctx, j, b, requestLine(j, "get", f.Path, ""), false)
	switch {
	// RFC 9112 section 3.1. Compare behavior with the known GET, without inferring which layer rejected get.
	case y.err == nil && (y.code == 400 || y.code == 405 || y.code == 501):
		b.check(methodCaseRule, "Distinguish lowercase get from the successful GET", strconv.Itoa(y.code), true)
	case y.err == nil && y.code >= 200 && y.code <= 599:
		r.gap(i, methodCaseRule, "unobservable", fmt.Sprintf("Status %d does not establish how the method was dispatched", y.code))
	default:
		b.block(methodCaseRule, "No attributable method dispatch response")
	}
	r.checkTargetLimit(ctx, o, i, j)
}

// RFC 9112 sections 9.7 and 9.8.
func (control audit) tlsResponse(get observation) {
	switch get.end {
	case orderlyEOF:
		control.check(tlsClosureRule, "Initiate TLS closure", "Received TLS close_notify", true)
	case bareTLS:
		control.r.gap(control.i, tlsClosureRule, "unobservable", "TCP EOF without a TLS alert cannot prove whether an alert was attempted")
	default:
		control.block(tlsClosureRule, "TLS shutdown was not observed")
	}
	control.check("R9112-9.7-01.01", "HTTP over TLS application data", "Received HTTP through the negotiated TLS stream", true)
}

func (r *Report) checkOptions(ctx context.Context, o Options, i int, j contracts.Job) {
	path := j.Fixture.Path
	options := o.capture(ctx, j, requestLine(j, "OPTIONS", path, ""), false)
	oa := audit{r, i, "options", "OPTIONS for the configured resource"}
	if options.err != nil {
		oa.block("R9112-2.1-01.01", options.err.Error())
	} else {
		oa.response(options, "OPTIONS", false)
	}
	// RFC 9112 section 3.2.4. This tests acceptance of the form only.
	// A 2xx cannot establish the completeness of a list of capabilities.
	star := audit{r, i, "server-options", "OPTIONS * on the configured binding"}
	all := o.observe(ctx, j, star, requestLine(j, "OPTIONS", "*", ""), false)
	switch {
	case all.err != nil:
		star.block(asteriskFormRule, all.err.Error())
	case all.code >= 200 && all.code < 300:
		star.check(asteriskFormRule, "Accept the asterisk form of OPTIONS", strconv.Itoa(all.code), true)
	case all.code == 405 || all.code == 501:
		r.gap(i, asteriskFormRule, "inapplicable", "Server-wide OPTIONS unavailable")
	case all.code >= 400 && all.code < 500:
		r.gap(i, asteriskFormRule, "unobservable", fmt.Sprintf("OPTIONS * returned %d, which does not establish server-wide handling", all.code))
	default:
		star.block(asteriskFormRule, "No evidence of server-wide OPTIONS support")
	}
}

func (r *Report) nonPersistentResponse(i int, j contracts.Job, reply observation) {
	b := audit{r, i, "nonpersistent", "GET without a close option on a nonpersistent fixture"}
	if !reply.transportEOF() || !reply.delimited("GET") || !reply.echoesIdentity(j) {
		b.incompleteResponse("R9112-9.3-03.01", reply, "Could not confirm nonpersistent control exchange")
		return
	}
	signals := slices.Contains(list(reply.fields, "Connection"), "close")
	b.recommend(persistenceRule, "Support persistence", "Nonpersistent profile and EOF", false)
	b.check("R9112-9.3-03.01", "Include close in a nonpersistent final response", fmt.Sprintf("Close signalled: %t", signals), signals)
	b.recommend("R9112-9.6-01.01", "Announce intentional closure", fmt.Sprintf("Close signalled: %t", signals), signals)
}

// RFC 9112 section 3.2. Compare the redirect with the encoded target
// without following it. Preserve any query on the control file.
func (r *Report) checkInvalidTargets(ctx context.Context, o Options, i int, j contracts.Job, absolute, queryBase string) {
	path := j.Fixture.Path
	route, _, _ := strings.Cut(path, "?")
	suffix := path[len(route):]
	origin := strings.TrimSuffix(absolute, path)
	for _, tc := range []struct{ name, evidence, target, corrected string }{
		{"invalid-target", "Unfinished percent escape in path", route + "%" + suffix, route + "%25" + suffix},
		{"target-fragment", "Raw fragment delimiter in request target", path + "#x", path + "%23x"},
		{"target-query-control", "Control octet 0x01 in query", queryBase + "\x01", queryBase + "%01"},
	} {
		a := audit{r, i, tc.name, tc.evidence}
		x := o.observe(ctx, j, a, requestLine(j, "GET", tc.target, ""), false)
		a.invalidTarget(j, x, origin, tc.corrected)
	}
}

func (a audit) invalidTarget(j contracts.Job, x observation, origin, corrected string) {
	const repair = "R9112-3.2-03.01"
	if x.err != nil {
		a.block(invalidTargetRule, x.err.Error())
		a.block(repair, x.err.Error())
		return
	}
	location := x.fields.Get("Location")
	status := strconv.Itoa(x.code)
	if x.code == 301 && location != "" && location != corrected && location != origin+corrected {
		a.inconclusiveGET(invalidTargetRule, x, "Cannot verify equivalence of the redirect target")
	} else {
		a.recommend(invalidTargetRule, "400 or 301 with corrected location", status, x.code == 400 || x.code == 301 && location != "")
	}
	switch {
	case x.code == 400 || x.code == 301:
		a.recommend(repair, "Avoid silent repair", status, true)
	case a.scenario == "target-query-control" || a.scenario == "target-fragment" && strings.Contains(j.Fixture.Path, "?"):
		// The file contract permits ignoring an unrelated query entirely.
		a.inconclusiveGET(repair, x, "Cannot distinguish an ignored query from a repaired one")
	case x.delimited("GET") && x.echoesIdentity(j):
		a.recommend(repair, "Avoid silent repair", "200 with the control file and no redirect", false)
	default:
		a.inconclusiveGET(repair, x, "Status "+status+" does not reveal which target was processed")
	}
}

func (r *Report) checkTargetLimit(ctx context.Context, o Options, i int, j contracts.Job) {
	f := j.Fixture
	if n := f.TargetLimitBytes; n > 0 && n <= 32768 {
		a := audit{r, i, "target-limit", fmt.Sprintf("Target lengths %d and %d", n, n+1)}
		base := f.Path + "?q="
		if strings.Contains(f.Path, "?") {
			base = f.Path + "&q="
		}
		if n < len(base) {
			a.block(targetLimitRule, "Fixture path cannot fit the control")
			return
		}
		at := base + strings.Repeat("a", n-len(base))
		control := o.observe(ctx, j, a, requestLine(j, "GET", at, ""), false)
		if !control.echoesIdentity(j) {
			a.block(targetLimitRule, "Boundary GET did not return the control content")
			return
		}
		x := o.observe(ctx, j, a, requestLine(j, "GET", at+"a", ""), false)
		if x.err != nil || x.code < 400 || x.code >= 500 {
			a.block(targetLimitRule, "URI refusal beyond the declared parser limit not established")
			return
		}
		a.check(targetLimitRule, "414 on target length refusal", strconv.Itoa(x.code), x.code == 414)
	}
}

// RFC 9110 section 6.2. Repeat a successful GET with a higher minor version.
func (r *Report) checkHigherMinor(ctx context.Context, o Options, i int, j contracts.Job) {
	const want = "Process HTTP/1.2 as the highest supported HTTP/1.x version"
	a := audit{r, i, "higher-minor", "Repeat the control GET with HTTP/1.2"}
	line := strings.Replace(requestLine(j, "GET", j.Fixture.Path, ""), requestLineEnd, " HTTP/1.2\r\n", 1)
	x := o.observe(ctx, j, a, line, false)
	switch {
	case x.delimited("GET") && x.echoesIdentity(j):
		a.recommend(higherMinorRule, want, "200 with the control file", true)
	case x.err == nil && (x.code == 400 || x.code == 505):
		a.recommend(higherMinorRule, want, strconv.Itoa(x.code), false)
	default:
		a.inconclusiveGET(higherMinorRule, x, "Could not confirm how the higher minor version was handled")
	}
}
