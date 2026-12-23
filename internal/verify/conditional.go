package verify

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SuppieRK/rfc-tests/contracts"
)

const (
	dateFormatRule    = "R9110-5.6.7-02.01"
	ifUnmodifiedSince = "if-unmodified-since"
	ifNoneMatch       = "if-none-match"
	ifRange           = "if-range"
	lastModified      = "Last-Modified"
	ifModifiedSince   = "if-modified-since"
)

var firstByte = wireField{"range", "bytes=0-0"}

// RFC 9110 sections 13 and 14. All file checks share the same control
// GET, endpoint and report scope across a sequence of requests.
type fileChecks struct {
	report       *Report
	scope        int
	options      Options
	job          contracts.Job
	control      observation
	matchControl bool
	rangeControl bool
}

func (r *Report) checkFile(ctx context.Context, o Options, i int, j contracts.Job, get observation) {
	f := fileChecks{report: r, scope: i, options: o, job: j, control: get}
	f.checkTags(ctx)
	f.checkDates(ctx)
	f.checkIgnoredFields(ctx)
	f.checkConditional(ctx)
	f.checkRange(ctx)
	f.checkHeaderCases(ctx)
}

func (f *fileChecks) audit(scenario, evidence string) audit {
	return audit{f.report, f.scope, scenario, evidence}
}

// Supply the same conditional fields on the wire without a cache, redirect
// handler or automatic decompression changing the observed response.
func (f *fileChecks) get(ctx context.Context, a audit, extra ...wireField) observation {
	x := a.fileRequest(ctx, f.options, f.job, "GET", extra...)
	if x.err == nil && x.code == 206 && !strings.HasPrefix(strings.ToLower(x.fields.Get(contentType)), byteRanges) {
		a.rangeRelations(f.control, x, slices.ContainsFunc(extra, func(v wireField) bool { return v.name == ifRange }))
	}
	f.notModified(a, x, slices.ContainsFunc(extra, func(field wireField) bool { return strings.HasPrefix(field.name, "if-") }))
	return x
}

// RFC 9110 sections 8.6 and 15.4.5 apply independently of field spelling
// and header compression. A bare Range request is not conditional.
func (f *fileChecks) notModified(a audit, x observation, conditionalGET bool) {
	if x.err != nil || x.code != 304 {
		return
	}
	a.fileResponse(x)
	if conditionalGET {
		a.conditionalLength(f.job, f.control, x)
	}
	if comparableRepresentation(f.control, x) {
		a.requiredMetadata(f.control, x)
	}
}

func (a audit) fileRequest(ctx context.Context, o Options, j contracts.Job, method string, extra ...wireField) observation {
	if j.Category == "http1" {
		var b strings.Builder
		for _, f := range extra {
			b.WriteString(http.CanonicalHeaderKey(f.name) + ": " + f.value + "\r\n")
		}
		return o.observe(ctx, j, a, requestLine(j, method, j.Fixture.Path, b.String()), false)
	}
	x, err := o.httpExchange(ctx, j, method, extra...)
	a.responseFrames(x, err, j.Fixture.HasClock)
	res := observation{version: x.protocol, code: x.status, fields: x.fields, body: x.data, err: err, hasClock: j.Fixture.HasClock}
	if x.streamFIN && len(x.data) <= contentLimit(j, method, extra) {
		a.contentDigest(res, x.responseTrailers())
	}
	return res
}

// An HTTP/1.x status line alone cannot identify an HTTP/2 or HTTP/3 stream.
func (x observation) framedStream() bool {
	return x.raw == nil && (x.version == protocolHTTP2 || x.version == protocolHTTP3)
}

func (a audit) fileResponse(x observation) {
	if !x.framedStream() {
		a.response(x, "GET", false)
	}
}

// RFC 9110 sections 13.1.3, 13.1.4 and 13.2.2. Use the origin's own
// modification time. The verifier's local clock never enters the comparison.
func (f *fileChecks) checkDates(ctx context.Context) {
	modified, earlier, ok := modificationDates(f.control.fields)
	if !ok {
		return
	}
	var supportsModified, supportsUnmodified bool
	for _, tc := range []struct {
		field, id string
		date      string
		want      int
	}{
		{ifModifiedSince, "R9110-13.1.3-02.04", modified, 304},
		{ifUnmodifiedSince, "R9110-13.2.2-06.02", earlier, 412},
	} {
		field := wireField{tc.field, tc.date}
		a := f.audit(tc.field, "Last-Modified "+modified+", "+tc.field+" "+field.value)
		x := f.get(ctx, a, field)
		if x.err != nil || !slices.Contains([]int{200, 304, 412}, x.code) || (x.code == 200 && !x.echoesIdentity(f.job)) || validatorsChanged(f.control, x) {
			a.block(tc.id, "No comparable date precondition response")
			continue
		}
		if tc.want == 304 {
			supportsModified = x.code == 304
			a.recommend(tc.id, "304 for an unchanged representation", strconv.Itoa(x.code), x.code == tc.want)
		} else {
			a.check(tc.id, "412 for a representation modified after the supplied date", strconv.Itoa(x.code), x.code == tc.want)
			supportsUnmodified = x.code == 412
		}
	}
	f.extraDates(ctx, modified, earlier, supportsModified, supportsUnmodified)
	if supportsUnmodified && f.dateFormats(ctx, modified, earlier, dateControl{ifUnmodifiedSince, 412, 200}) {
		return
	}
	if supportsModified {
		f.dateFormats(ctx, modified, earlier, dateControl{ifModifiedSince, 200, 304})
	}
}

// Keep the original HTTP second for equality, including a leap second.
func modificationDates(fields http.Header) (current, earlier string, ok bool) {
	values := fields.Values(lastModified)
	if len(values) != 1 {
		return "", "", false
	}
	modified, valid := parseHTTPDate(values[0])
	if !valid {
		return "", "", false
	}
	previous := modified.Add(-time.Nanosecond).Truncate(time.Second)
	return values[0], previous.Format(http.TimeFormat), previous.Year() >= 0
}

func validatorsChanged(get, x observation) bool {
	for _, name := range []string{"ETag", lastModified} {
		if before, after := get.fields.Get(name), x.fields.Get(name); before != "" && after != "" && before != after {
			return true
		}
	}
	return false
}

// RFC 9110 section 8.6. Range alone does not make a GET conditional.
func (a audit) conditionalLength(j contracts.Job, get, x observation) {
	if !comparableRepresentation(get, x) {
		a.block("R9110-8.6-04.02", "GET and 304 representation metadata differ")
		return
	}
	if cl := x.fields.Get(contentLength); digits(cl) {
		expected := len(j.Fixture.IdentityHex) / 2
		n, err := strconv.ParseUint(cl, 10, 64)
		a.check("R9110-8.6-04.02", fmt.Sprintf("Corresponding GET length %d", expected), "Compared 304 Content-Length", err == nil && n == uint64(expected))
	}
}

func differentTag(current string) string {
	if strings.TrimPrefix(current, "W/") == "\"rfc-tests-previous\"" {
		return "\"rfc-tests-other\""
	}
	return "\"rfc-tests-previous\""
}

// RFC 9110 sections 13.2.1 and 13.2.2. Establish that the origin
// evaluates If-Match before assessing strong comparison.
func (f *fileChecks) ifMatchControl(ctx context.Context) bool {
	const id = "R9110-13.2.1-03.01"
	a := f.audit("if-match-control", "GET with a different strong tag from the current ETag")
	x := f.get(ctx, a, wireField{"if-match", differentTag(f.control.fields.Get("ETag"))})
	switch {
	case x.err != nil:
		a.block(id, x.err.Error())
	case validatorsChanged(f.control, x):
		f.report.gap(f.scope, id, "unobservable", "Representation changed during If-Match control")
	case x.code == 412 || x.echoesIdentity(f.job):
		a.check(id, "412 for nonmatching If-Match", strconv.Itoa(x.code), x.code == 412)
		f.matchControl = x.code == 412
		return f.matchControl
	default:
		f.report.gap(f.scope, id, "unobservable", "No comparable response to nonmatching If-Match")
	}
	return false
}

// RFC 9110 section 13.1.3. The same wildcard alone just returned 304.
// A date earlier than Last-Modified would select a full response on its own.
func (f *fileChecks) checkPrecedence(ctx context.Context) {
	const id = "R9110-13.1.3-01.01"
	_, earlier, ok := modificationDates(f.control.fields)
	if !ok {
		return
	}
	a := f.audit("if-none-match-precedence", "If-None-Match * returned 304. Added If-Modified-Since "+earlier)
	x := f.get(ctx, a, wireField{ifNoneMatch, "*"}, wireField{ifModifiedSince, earlier})
	switch {
	case x.err != nil:
		a.block(id, x.err.Error())
	case validatorsChanged(f.control, x) || (x.code != 304 && !x.echoesIdentity(f.job)):
		f.report.gap(f.scope, id, "unobservable", "No comparable conditional response")
	default:
		a.check(id, "Preserve 304 when If-Modified-Since is added", strconv.Itoa(x.code), x.code == 304)
	}
}

// RFC 9110 section 13.1.3. Change only the field that must be ignored.
func (f *fileChecks) checkIgnoredFields(ctx context.Context) {
	f.ignoredUnmodified(ctx)
	a := f.audit("invalid-if-modified-since", "GET with If-Modified-Since outside HTTP-date grammar")
	x := f.get(ctx, a, wireField{ifModifiedSince, "not-a-date"})
	a.ignoredGET("R9110-13.1.3-01.03", f.job, f.control, x, 304, 400, 412)

	// RFC 9110 section 13.1.5. Deliberately omit Range to check the
	// server's obligation, even though a normal client must send both.
	b := f.audit("if-range-alone", "GET with If-Range but no Range")
	y := f.get(ctx, b, wireField{ifRange, differentTag(f.control.fields.Get("ETag"))})
	b.ignoredGET("R9110-13.1.5-01.01", f.job, f.control, y, 206, 304, 400, 412, 416)
}

func (a audit) ignoredGET(id string, j contracts.Job, get, x observation, contrary ...int) {
	switch {
	case x.err != nil:
		a.block(id, x.err.Error())
	case validatorsChanged(get, x) || (!x.echoesIdentity(j) && !slices.Contains(contrary, x.code)):
		a.r.gap(a.i, id, "unobservable", fmt.Sprintf("%s returned %d without a comparable representation", a.scenario, x.code))
	default:
		a.check(id, "Same full response as the control GET", strconv.Itoa(x.code), x.code == 200)
	}
}

// RFC 9110 section 13.1.4. If-Match * succeeds for the existing file.
func (f *fileChecks) ignoredUnmodified(ctx context.Context) {
	a := f.audit("invalid-if-unmodified-since", "If-Unmodified-Since outside HTTP-date grammar")
	x := f.get(ctx, a, wireField{ifUnmodifiedSince, "not-a-date"})
	a.ignoredGET("R9110-13.1.4-01.02", f.job, f.control, x, 304, 400, 412)
	_, earlier, ok := modificationDates(f.control.fields)
	if !ok {
		return
	}
	const id = "R9110-13.1.4-01.01"
	wildcard := wireField{"if-match", "*"}
	control := f.audit("if-match-wildcard", "GET with If-Match * alone")
	base := f.get(ctx, control, wildcard)
	if base.err != nil {
		control.block(id, base.err.Error())
		return
	}
	if !base.echoesIdentity(f.job) || validatorsChanged(f.control, base) {
		f.report.gap(f.scope, id, "unobservable", "if-match-precedence - If-Match * alone did not establish the unchanged file")
		return
	}
	b := f.audit("if-match-precedence", "If-Match * and If-Unmodified-Since "+earlier)
	y := f.get(ctx, b, wildcard, wireField{ifUnmodifiedSince, earlier})
	b.ignoredGET(id, f.job, base, y, 304, 412)
}

// RFC 9110 section 5.6.1. Confirm the list matches before inserting one empty element.
func (f *fileChecks) emptyTagElement(ctx context.Context, tag string) {
	const id = "R9110-5.6.1-01.01"
	previous := differentTag(tag)
	control := f.audit("tag-list-control", "Different tag followed by current tag")
	base := f.get(ctx, control, wireField{ifNoneMatch, previous + ", " + tag})
	if base.err != nil {
		control.block(id, base.err.Error())
		return
	}
	if base.code != 304 || validatorsChanged(f.control, base) {
		f.report.gap(f.scope, id, "unobservable", "The two-tag list did not establish a match")
		return
	}
	a := f.audit("empty-list-element", "Matching If-None-Match list with one empty element")
	x := f.get(ctx, a, wireField{ifNoneMatch, previous + ", , " + tag})
	switch {
	case x.err != nil:
		a.block(id, x.err.Error())
	case validatorsChanged(f.control, x) || (x.code != 304 && x.code != 400 && !x.echoesIdentity(f.job)):
		f.report.gap(f.scope, id, "unobservable", "No comparable list response")
	default:
		a.check(id, "304 as for the original list", strconv.Itoa(x.code), x.code == 304)
	}
}

type dateControl struct {
	field         string
	before, equal int
}

// RFC 9110 sections 5.6.7 and 13.1.3. A later date distinguishes
// chronological comparison from matching the Last-Modified string.
func (f *fileChecks) comparesDates(ctx context.Context, modified time.Time) bool {
	later := modified.Add(time.Second)
	if later.Year() > 9999 {
		return false
	}
	date := later.Format(http.TimeFormat)
	a := f.audit("date-imf", "If-Modified-Since "+date)
	x := f.get(ctx, a, wireField{ifModifiedSince, date})
	if x.err != nil {
		a.block(dateFormatRule, x.err.Error())
		return false
	}
	if x.code != 304 || validatorsChanged(f.control, x) {
		f.report.gap(f.scope, dateFormatRule, "unobservable", "date-imf - A later date did not confirm chronological comparison")
		return false
	}
	return true
}

// RFC 9110 section 5.6.7. Compare each obsolete format on both sides
// of the modification boundary. A local time-zone offset can go either way.
func (f *fileChecks) dateFormats(ctx context.Context, modified, earlier string, control dateControl) bool {
	modifiedAt, _ := parseHTTPDate(modified)
	// Go cannot format a leap second in the obsolete forms.
	if modifiedAt.Format(http.TimeFormat) != modified {
		return false
	}
	before, _ := parseHTTPDate(earlier)
	// checkDates already saw the conditional 304 or 412. Confirm the
	// same field returns the known file on the other side of the boundary.
	date := modified
	if control.field == ifModifiedSince {
		if !f.comparesDates(ctx, modifiedAt) {
			return false
		}
		date = earlier
	}
	a := f.audit("date-imf", http.CanonicalHeaderKey(control.field)+" "+date)
	full := f.get(ctx, a, wireField{control.field, date})
	if full.err != nil {
		a.block(dateFormatRule, full.err.Error())
		return false
	}
	if !full.echoesIdentity(f.job) || validatorsChanged(f.control, full) {
		return false
	}
	a.check(dateFormatRule, "Distinct responses at and before Last-Modified", fmt.Sprintf("%d at modification time, %d one second earlier", control.equal, control.before), true)
	year := time.Now().UTC().Year()
	for _, format := range []struct{ name, layout string }{
		{"date-asctime", time.ANSIC}, {"date-rfc850", "Monday, 02-Jan-06 15:04:05 GMT"},
	} {
		// RFC 850 omits the century. Avoid a verdict if the year is ambiguous.
		if format.name == "date-rfc850" && (before.Year() < year-49 || modifiedAt.Year() > year+49) {
			f.report.gap(f.scope, dateFormatRule, "unobservable", "date-rfc850 - Two-digit year cannot reliably identify the modification century for either comparison")
			continue
		}
		f.compareDate(ctx, control.field, format.name, before.Format(format.layout), control.before)
		f.compareDate(ctx, control.field, format.name+"-equal", modifiedAt.Format(format.layout), control.equal)
	}
	return true
}

func (f *fileChecks) compareDate(ctx context.Context, field, name, value string, want int) {
	a := f.audit(name, http.CanonicalHeaderKey(field)+" "+value)
	x := f.get(ctx, a, wireField{field, value})
	switch {
	case x.err != nil:
		a.block(dateFormatRule, x.err.Error())
	case validatorsChanged(f.control, x) || (x.code != 412 && x.code != 304 && x.code != 400 && !x.echoesIdentity(f.job)):
		f.report.gap(f.scope, dateFormatRule, "unobservable", name+" - No comparable date response")
	default:
		a.check(dateFormatRule, strconv.Itoa(want)+" as for IMF-fixdate", strconv.Itoa(x.code), x.code == want)
	}
}
