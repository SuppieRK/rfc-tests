package verify

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	rangeEndRule      = "R9110-14.1.2-06.01"
	rangeSuffixRule   = "R9110-14.1.2-07.01"
	noComparableRange = "No comparable range response"
)

// RFC 9110 sections 14.1.2 and 14.4. Compare both the interval and
// the bytes. A sender might not know the total and may use an asterisk.
func validRange(x observation, data []byte, start, end int) bool {
	parts := byteRange.FindStringSubmatch(x.fields.Get(contentRange))
	if len(x.fields.Values(contentRange)) != 1 || parts == nil {
		return false
	}
	lo, e1 := strconv.Atoi(parts[1])
	hi, e2 := strconv.Atoi(parts[2])
	total, e3 := strconv.Atoi(parts[3])
	body, err := x.content(len(data))
	return err == nil && e1 == nil && e2 == nil && lo == start && hi == end && (parts[3] == "*" || e3 == nil && total == len(data)) && bytes.Equal(body, data[start:end+1])
}

func (f *fileChecks) moreRanges(ctx context.Context, data []byte) {
	size := len(data)
	for _, tc := range []struct {
		name, id, value string
		lo, hi          int
	}{
		{"range-unit-case", "R9110-14.1-04.01", "Bytes=0-0", 0, 0},
		{"range-leading-empty", emptyMemberRule, "bytes=,0-0", 0, 0},
		{"range-open", rangeEndRule, "bytes=5-", 5, size - 1},
		{"range-past-end", rangeEndRule, "bytes=5-99", 5, min(99, size-1)},
		{"range-suffix", rangeSuffixRule, "bytes=-3", max(0, size-3), size - 1},
		{"range-long-suffix", rangeSuffixRule, "bytes=-99", max(0, size-99), size - 1},
		{"range-large-bound", "R9110-14.1.2-13.01", "bytes=0-99999999999999999999", 0, size - 1},
	} {
		if tc.lo >= size {
			continue
		}
		a := f.audit(tc.name, "GET with Range "+tc.value+" after byte zero matched")
		x := f.get(ctx, a, wireField{"range", tc.value})
		f.rangeResult(a, tc.id, x, data, tc.lo, tc.hi)
	}
	if f.job.Category == "http1" {
		for _, name := range []string{"range", "RANGE"} {
			a := f.audit("range-name-"+name, "GET with "+name+": bytes=0-0")
			x := f.options.observe(ctx, f.job, a, requestLine(f.job, "GET", f.job.Fixture.Path, name+": bytes=0-0\r\n"), false)
			if x.code == 206 {
				a.rangeRelations(f.control, x, false)
			}
			f.rangeResult(a, caseNameRule, x, data, 0, 0)
		}
	}
	if size >= 3 {
		f.rangeSpaces(ctx)
	}
	f.moreRangeConditions(ctx, data)
	f.reversedRange(ctx)
}

func (f *fileChecks) rangeResult(a audit, id string, x observation, data []byte, lo, hi int) {
	switch {
	case a.missingResponse(id, x):
		return
	case x.err != nil || validatorsChanged(f.control, x):
		a.uncertain(id, noComparableRange)
	case x.echoesIdentity(f.job):
		f.report.gap(f.scope, id, "inapplicable", a.scenario+" - Origin ignored Range")
	case rejectedVariant(x.code) || x.code == 416:
		a.check(id, "Accept a satisfiable range", strconv.Itoa(x.code), false)
	case x.code == 206 && comparableRepresentation(f.control, x):
		a.check(id, fmt.Sprintf("Bytes %d through %d of the fixture", lo, hi), fmt.Sprintf("206 with %d Content-Range fields and %d body octets", len(x.fields.Values(contentRange)), len(x.body)), validRange(x, data, lo, hi))
	default:
		a.uncertain(id, noComparableRange)
	}
}

func (f *fileChecks) rangeSpaces(ctx context.Context) {
	const id = "R9110-14.1.1-03.01"
	a := f.audit("range-spaces", "GET with Range bytes=0-0 ,\\t2-2")
	c := f.get(ctx, f.audit("range-spaces-control", "GET with Range bytes=0-0,2-2"), wireField{"range", "bytes=0-0,2-2"})
	if a.missingResponse(id, c) {
		return
	}
	if c.err != nil || c.code != 206 || validatorsChanged(f.control, c) {
		a.uncertain(id, "No comparable multi-range response")
		return
	}
	x := f.get(ctx, a, wireField{"range", "bytes=0-0 ,\t2-2"})
	if a.missingResponse(id, x) {
		return
	}
	if x.echoesIdentity(f.job) {
		f.report.gap(f.scope, id, "inapplicable", "Origin ignored Range")
		return
	}
	if x.err != nil || validatorsChanged(f.control, x) || (x.code != 206 && !rejectedVariant(x.code) && x.code != 416) {
		a.uncertain(id, "No comparable multi-range response")
		return
	}
	a.check(id, "Accept optional whitespace", strconv.Itoa(x.code), x.code == 206)
}

func (f *fileChecks) moreRangeConditions(ctx context.Context, data []byte) {
	if tags := f.control.fields.Values("ETag"); len(tags) == 1 && len(tags[0]) <= 4096 && entityTag.MatchString(tags[0]) && !strings.HasPrefix(tags[0], "W/") {
		const id = "R9110-13.1.5-13.01"
		a := f.audit("if-range-current", "Range with the current strong If-Range tag")
		x := f.get(ctx, a, firstByte, wireField{ifRange, tags[0]})
		if x.err == nil && !validatorsChanged(f.control, x) && (x.echoesIdentity(f.job) || x.code == 206 && validRange(x, data, 0, 0)) {
			a.recommend(id, "Process the matching range", strconv.Itoa(x.code), x.code == 206)
		} else if !a.missingResponse(id, x) {
			a.uncertain(id, noComparableRange)
		}
	}
	if m, ok := parseHTTPDate(f.control.fields.Get(lastModified)); ok && m.Year() < 9999 {
		a := f.audit("if-range-later", "If-Range one second after Last-Modified")
		x := f.get(ctx, a, firstByte, wireField{ifRange, m.Add(time.Second).Format(http.TimeFormat)})
		a.ignoredGET("R9110-13.1.5-03.01", f.job, f.control, x, 206)
	}
	f.zeroSuffix(ctx)
}

func (f *fileChecks) zeroSuffix(ctx context.Context) {
	a := f.audit("range-zero-suffix", "GET with Range bytes=-0")
	x := f.get(ctx, a, wireField{"range", "bytes=-0"})
	if a.missingResponse(unsatisfiedRangeRule, x) || a.limitedRequest(unsatisfiedRangeRule, x.code) {
		return
	}
	if x.err == nil && (x.code == 416 || x.code == 206) {
		a.recommend(unsatisfiedRangeRule, "416 for a zero-length suffix", strconv.Itoa(x.code), x.code == 416)
	}
}

// RFC 9110 section 14.2 allows either ignoring or rejecting an invalid range.
func (f *fileChecks) reversedRange(ctx context.Context) {
	const id = "R9110-14.2-03.01"
	a := f.audit("range-reversed", "GET with Range bytes=5-2")
	x := f.get(ctx, a, wireField{"range", "bytes=5-2"})
	if x.err != nil {
		a.block(id, "No response to reversed range")
		return
	}
	if !a.limitedRequest(id, x.code) {
		a.decide(id, "Origin may ignore or reject reversed bounds", fmt.Sprintf("Status %d, returned the complete file: %t", x.code, x.echoesIdentity(f.job)), false, "info")
	}
}

func (f *fileChecks) rangeGaps(state string) {
	reason := "No comparable byte-zero range control"
	if state == "inapplicable" {
		reason = "Origin returned the whole file for the byte-zero control"
	}
	for _, id := range []string{"R9110-14.2-03.01", "R9110-14.1-04.01", "R9110-14.1.1-03.01", "R9110-14.1.2-03.01", rangeEndRule, rangeSuffixRule, "R9110-14.1.2-13.01", "R9110-13.1.5-13.01"} {
		f.report.gap(f.scope, id, state, reason)
	}
}
