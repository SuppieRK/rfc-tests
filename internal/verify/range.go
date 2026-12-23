package verify

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/SuppieRK/rfc-tests/contracts"
)

const (
	singleRangeRule      = "R9110-15.3.7.1-01.01"
	unsatisfiedRangeRule = "R9110-14.2-07.01"
)

// RFC 9110 sections 14.2, 14.4 and 15.3.7.1. Range support is optional.
// The declared representation is nonempty, so byte 0 always exists.
var byteRange = regexp.MustCompile(`(?i)^bytes ([0-9]+)-([0-9]+)/([0-9]+|\*)$`)

func (f *fileChecks) checkRange(ctx context.Context) {
	// RFC 9110 section 14.2. Use a private unit with a valid range
	// specifier, distinct from a request for unsatisfiable bytes.
	unit := f.audit("unknown-range-unit", "GET with Range rfc-tests-unknown=0-0")
	other := f.get(ctx, unit, wireField{"range", "rfc-tests-unknown=0-0"})
	unit.ignoredGET("R9110-14.2-02.03", f.job, f.control, other, 206, 416)

	state := "unobservable"
	defer func() {
		if !f.rangeControl {
			f.rangeGaps(state)
		}
	}()
	a := f.audit("single-range", "GET with Range bytes=0-0 after matching identity GET")
	x := f.get(ctx, a, firstByte)
	if x.err != nil {
		a.block(singleRangeRule, x.err.Error())
		return
	}
	if x.code == 200 && x.echoesIdentity(f.job) {
		state = "inapplicable"
		f.report.gap(f.scope, singleRangeRule, "inapplicable", "Origin returned the full representation as permitted by RFC 9110 section 14.2")
		return
	}
	if x.code == 206 && !a.singlePart(x) {
		return
	}
	if x.code != 206 || !comparableRepresentation(f.control, x) {
		a.block(singleRangeRule, "No comparable single-range response")
		return
	}
	f.checkUnsatisfiedRange(ctx)
	f.checkIfRange(ctx)
	f.checkMultipart(ctx)
	a.fileResponse(x)
	a.requiredMetadata(f.control, x)
	field := x.fields.Get(contentRange)
	a.check(singleRangeRule, "Content-Range present", strconv.Quote(field), x.fields.Values(contentRange) != nil)
	want, _ := hex.DecodeString(f.job.Fixture.IdentityHex)
	a.partialLength(x, len(want))
	body, err := x.content(len(want))
	if err != nil {
		a.block("R9110-15.3.7.1-01.02", err.Error())
		return
	}
	if field == "" {
		return
	}
	a.rangeBounds(field, x, body, want)
	if validRange(x, want, 0, 0) {
		f.rangeControl = true
		f.moreRanges(ctx, want)
	}
}

// RFC 9110 sections 14.2 and 14.4. Exercise only after a 206.
// Returning the whole representation remains a permitted choice.
func (f *fileChecks) checkUnsatisfiedRange(ctx context.Context) {
	size := len(f.job.Fixture.IdentityHex) / 2
	field := fmt.Sprintf("bytes=%d-", size)
	a := f.audit("unsatisfied-range", "GET starting one byte beyond the last byte")
	x := f.get(ctx, a, wireField{"range", field})
	if x.echoesIdentity(f.job) {
		f.report.gap(f.scope, unsatisfiedRangeRule, "inapplicable", "Origin ignored Range")
		return
	}
	if x.err != nil || (x.code != 206 && x.code != 416) {
		a.block(unsatisfiedRangeRule, "No attributable range response")
		return
	}
	a.recommend(unsatisfiedRangeRule, "416 when applying an unsatisfiable range", strconv.Itoa(x.code), x.code == 416)
	if x.code != 416 {
		return
	}
	cr := x.fields.Get(contentRange)
	unit, total, ok := strings.Cut(cr, " */")
	n, err := strconv.ParseUint(total, 10, 64)
	a.recommend("R9110-14.4-03.02", fmt.Sprintf("bytes */%d", size), strconv.Quote(cr), ok && strings.EqualFold(unit, "bytes") && digits(total) && err == nil && n == uint64(size))
}

// RFC 9110 section 14.4.
func (a audit) rangeBounds(field string, x observation, body, want []byte) {
	parts := byteRange.FindStringSubmatch(field)
	a.check("R9110-14.4-02.01", "bytes first-last/length or bytes first-last/*", field, parts != nil && len(x.fields.Values(contentRange)) == 1)
	if parts == nil {
		return
	}
	start, e1 := strconv.ParseUint(parts[1], 10, 64)
	end, e2 := strconv.ParseUint(parts[2], 10, 64)
	if e1 != nil || e2 != nil {
		a.block("R9110-14.4-02.02", "Bounds exceed local integer range")
		return
	}
	a.check("R9110-14.4-02.02", "Last byte is at least the first", field, end >= start)
	if parts[3] != "*" {
		total, e := strconv.ParseUint(parts[3], 10, 64)
		if e == nil {
			a.check("R9110-14.4-02.03", "Complete length exceeds last byte", field, total > end)
		}
	}
	a.check("R9110-15.3.7.1-01.02", "Byte zero of the known representation", fmt.Sprintf("%s with %d content octets", field, len(body)), start == 0 && end == 0 && len(body) == 1 && body[0] == want[0])
}

// RFC 9110 section 13.1.5. After a successful 206, send a stale strong
// validator. A matching full representation proves that Range was ignored.
func (f *fileChecks) checkIfRange(ctx context.Context) {
	tags := f.control.fields.Values("ETag")
	if len(tags) != 1 || !entityTag.MatchString(tags[0]) {
		return
	}
	// Even the current opaque tag cannot match under strong comparison when weak.
	weak := f.audit("weak-if-range", "First byte with the weak form of the current ETag")
	reply := f.get(ctx, weak, firstByte, wireField{ifRange, "W/" + strings.TrimPrefix(tags[0], "W/")})
	weak.ignoredGET("R9110-13.1.5-03.01", f.job, f.control, reply, 206)
	stale := differentTag(tags[0])
	a := f.audit("if-range", "A previous byte range succeeded. If-Range differs from the current entity tag")
	x := f.get(ctx, a, firstByte, wireField{ifRange, stale})
	const id = "R9110-13.1.5-03.01"
	if x.err != nil || validatorsChanged(f.control, x) || (x.code != 206 && !x.echoesIdentity(f.job)) {
		a.block(id, "No comparable range response")
		return
	}
	a.check(id, "Ignore Range for a different entity tag", strconv.Itoa(x.code), x.code == 200)
}

// RFC 9110 section 15.3.7. Compare the observed octet count before an
// HTTP/1.1 body reader can trim the data to the declared Content-Length.
func (a audit) partialLength(x observation, limit int) {
	cl := x.fields.Get(contentLength)
	if !digits(cl) || x.fields.Values(transferEncoding) != nil {
		return
	}
	if x.framedStream() {
		if len(x.body) > limit {
			return
		}
	} else if x.end != orderlyEOF && !x.ended("GET") {
		return
	}
	n, err := strconv.ParseUint(cl, 10, 64)
	a.check("R9110-15.3.7-03.01", "Length of actual partial content", fmt.Sprintf("%s declared, %d read", cl, len(x.body)), err == nil && n == uint64(len(x.body)))
}

// RFC 9110 section 14.2. Only add Range after a successful HEAD control.
func (a audit) headRange(ctx context.Context, o Options, j contracts.Job, head http.Header) {
	const id = "R9110-14.2-02.02"
	a.scenario = "head-range"
	a.evidence = "HEAD returned 200. Added Range bytes=0-0"
	x := a.fileRequest(ctx, o, j, "HEAD", firstByte)
	if x.err != nil {
		a.block(id, x.err.Error())
		return
	}
	if x.framedStream() {
		a.metadata(x.message, x.hasClock)
	} else {
		a.response(x, "HEAD", false)
	}
	a.headContent(x.body, x.framedStream() || x.ended("HEAD"))
	span := x.fields.Get(contentRange)
	before, after := head.Get(contentLength), x.fields.Get(contentLength)
	seen := fmt.Sprintf("Status %d, Content-Range %q, Content-Length %q (control %q)", x.code, span, after, before)
	const want = "Ignore Range on HEAD"
	switch {
	case x.code == 206 || x.code == 416:
		a.check(id, want, seen, false)
	case x.code != 200 || !comparableFields(head, x.fields):
		a.r.gap(a.i, id, "unobservable", "No comparable response to HEAD with Range")
	case span != "" && span != head.Get(contentRange):
		a.check(id, want, seen, false)
	case before != "" && after != "" && before != after:
		a.r.gap(a.i, id, "unobservable", a.scenario+" - HEAD length changed without an attributable range response")
	default:
		a.check(id, want, seen, true)
	}
}
