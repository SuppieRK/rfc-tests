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
	lastModified    = "Last-Modified"
	ifModifiedSince = "if-modified-since"
)

var firstByte = wireField{"range", "bytes=0-0"}

// RFC 9110 sections 13 and 14 use the same representation on all transports.
func (r *Report) checkFile(ctx context.Context, o Options, i int, j contracts.Job, get observation) {
	r.checkTags(ctx, o, i, j, get)
	r.checkDates(ctx, o, i, j, get)
	r.checkIgnoredFields(ctx, o, i, j, get)
	r.checkConditional(ctx, o, i, j, get)
	r.checkRange(ctx, o, i, j, get)
}

// Supply the same conditional fields on the wire without a cache, redirect
// handler or automatic decompression changing the observed response.
func (a audit) fileGET(ctx context.Context, o Options, j contracts.Job, extra ...wireField) observation {
	return a.fileRequest(ctx, o, j, "GET", extra...)
}

func (a audit) fileRequest(ctx context.Context, o Options, j contracts.Job, method string, extra ...wireField) observation {
	if j.Category == "http1" {
		var b strings.Builder
		for _, f := range extra {
			b.WriteString(http.CanonicalHeaderKey(f.name) + ": " + f.value + "\r\n")
		}
		return o.observe(ctx, j, requestLine(j, method, j.Fixture.Path, b.String()), false)
	}
	x, err := o.httpExchange(ctx, j, method, extra...)
	a.responseFrames(x, err)
	return observation{version: x.protocol, code: x.status, fields: x.fields, body: x.data, err: err, hasClock: j.Fixture.HasClock}
}

// An HTTP/1.x status line alone cannot identify an HTTP/2 or HTTP/3 stream.
func (x observation) framedStream() bool {
	return x.raw == nil && (x.version == protocolHTTP2 || x.version == protocolHTTP3)
}

func (a audit) fileResponse(x observation) {
	if !x.framedStream() {
		a.response(x, "GET", false)
		return
	}
	a.metadata(x.message, x.hasClock)
	if x.code == 304 {
		// RFC 9110 section 15.4.5. DATA on this stream belongs to the 304.
		a.check("R9110-15.4.5-01.02", "No content in 304", fmt.Sprintf("%d content octets", len(x.body)), len(x.body) == 0)
	}
}

// RFC 9110 sections 13.1.3, 13.1.4 and 13.2.2. Use the origin's own
// modification time. The verifier's local clock never enters the comparison.
func (r *Report) checkDates(ctx context.Context, o Options, i int, j contracts.Job, get observation) {
	dates := get.fields.Values(lastModified)
	if len(dates) != 1 {
		return
	}
	modified, err := http.ParseTime(dates[0])
	if err != nil || modified.Add(-time.Second).Year() < 0 {
		return
	}
	for _, tc := range []struct {
		field, id string
		date      time.Time
		want      int
	}{
		{ifModifiedSince, "R9110-13.1.3-02.04", modified, 304},
		{"if-unmodified-since", "R9110-13.2.2-06.02", modified.Add(-time.Second), 412},
	} {
		field := wireField{tc.field, tc.date.UTC().Format(http.TimeFormat)}
		a := audit{r, i, tc.field, "Last-Modified " + dates[0] + ", " + tc.field + " " + field.value}
		x := a.fileGET(ctx, o, j, field)
		if x.err != nil || !slices.Contains([]int{200, 304, 412}, x.code) || (x.code == 200 && !x.echoesIdentity(j)) || validatorsChanged(get, x) {
			a.block(tc.id, "No comparable date precondition response")
			continue
		}
		if x.code == 304 {
			a.notModified(j, get, x)
		}
		if tc.want == 304 {
			a.recommend(tc.id, "304 for an unchanged representation", strconv.Itoa(x.code), x.code == tc.want)
		} else {
			a.check(tc.id, "412 for a representation modified after the supplied date", strconv.Itoa(x.code), x.code == tc.want)
		}
	}
}

func validatorsChanged(get, x observation) bool {
	for _, name := range []string{"ETag", lastModified} {
		if before, after := get.fields.Get(name), x.fields.Get(name); before != "" && after != "" && before != after {
			return true
		}
	}
	return false
}

// RFC 9110 sections 8.6 and 15.4.5 apply to every 304, regardless of
// which precondition selected it. Return whether the file is comparable.
func (a audit) notModified(j contracts.Job, get, x observation) bool {
	a.fileResponse(x)
	if !comparableRepresentation(get, x) {
		a.block("R9110-8.6-04.02", "GET and 304 representation metadata differ")
		return false
	}
	if cl := x.fields.Get(contentLength); digits(cl) {
		expected := len(j.Fixture.IdentityHex) / 2
		n, err := strconv.ParseUint(cl, 10, 64)
		a.check("R9110-8.6-04.02", fmt.Sprintf("Corresponding GET length %d", expected), cl, err == nil && n == uint64(expected))
	}
	a.requiredMetadata(get, x)
	return true
}

func differentTag(current string) string {
	if strings.TrimPrefix(current, "W/") == "\"rfc-tests-previous\"" {
		return "\"rfc-tests-other\""
	}
	return "\"rfc-tests-previous\""
}

// RFC 9110 sections 13.2.1 and 13.2.2. Establish that the origin
// evaluates If-Match before assessing strong comparison.
func (r *Report) ifMatchControl(ctx context.Context, o Options, i int, j contracts.Job, get observation) bool {
	const id = "R9110-13.2.1-03.01"
	a := audit{r, i, "if-match-control", "GET with a different strong tag from the current ETag"}
	x := a.fileGET(ctx, o, j, wireField{"if-match", differentTag(get.fields.Get("ETag"))})
	switch {
	case x.err != nil:
		a.block(id, x.err.Error())
	case validatorsChanged(get, x):
		r.gap(i, id, "unobservable", "Representation changed during If-Match control")
	case x.code == 412 || x.echoesIdentity(j):
		a.check(id, "412 for nonmatching If-Match", strconv.Itoa(x.code), x.code == 412)
		return x.code == 412
	default:
		r.gap(i, id, "unobservable", "No comparable response to nonmatching If-Match")
	}
	return false
}

// RFC 9110 section 13.1.3. The same wildcard alone just returned 304.
// A date earlier than Last-Modified would select a full response on its own.
func (r *Report) checkPrecedence(ctx context.Context, o Options, i int, j contracts.Job, get observation) {
	const id = "R9110-13.1.3-01.01"
	modified, err := http.ParseTime(get.fields.Get(lastModified))
	if err != nil || len(get.fields.Values(lastModified)) != 1 || modified.Add(-time.Second).Year() < 0 {
		return
	}
	earlier := modified.Add(-time.Second).UTC().Format(http.TimeFormat)
	a := audit{r, i, "if-none-match-precedence", "If-None-Match * returned 304. Added If-Modified-Since " + earlier}
	x := a.fileGET(ctx, o, j, wireField{"if-none-match", "*"}, wireField{ifModifiedSince, earlier})
	switch {
	case x.err != nil:
		a.block(id, x.err.Error())
	case validatorsChanged(get, x) || (x.code != 304 && !x.echoesIdentity(j)):
		r.gap(i, id, "unobservable", "No comparable conditional response")
	default:
		a.check(id, "Preserve 304 when If-Modified-Since is added", strconv.Itoa(x.code), x.code == 304)
	}
}

// RFC 9110 section 13.1.3. Change only the field that must be ignored.
func (r *Report) checkIgnoredFields(ctx context.Context, o Options, i int, j contracts.Job, get observation) {
	a := audit{r, i, "invalid-if-modified-since", "GET with If-Modified-Since outside HTTP-date grammar"}
	x := a.fileGET(ctx, o, j, wireField{ifModifiedSince, "not-a-date"})
	a.ignoredGET("R9110-13.1.3-01.03", j, get, x, 304, 400, 412)

	// RFC 9110 section 13.1.5. Deliberately omit Range to check the
	// server's obligation, even though a normal client must send both.
	b := audit{r, i, "if-range-alone", "GET with If-Range but no Range"}
	y := b.fileGET(ctx, o, j, wireField{"if-range", differentTag(get.fields.Get("ETag"))})
	b.ignoredGET("R9110-13.1.5-01.01", j, get, y, 206, 304, 400, 412, 416)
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
