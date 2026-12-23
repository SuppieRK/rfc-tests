package verify

import (
	"context"
	"strconv"
	"strings"
	"time"
)

const missingPreconditionRule = "R9110-13.2.1-01.01"

// RFC 9110 section 13.2.1. Compare only after observing the status
// the origin selects without any precondition on the same resource.
func (f *fileChecks) methodConditions(ctx context.Context) {
	j := f.job
	a := f.audit("options-control", "OPTIONS without preconditions")
	opt := a.fileRequest(ctx, f.options, j, "OPTIONS")
	const id = "R9110-13.2.1-02.01"
	if !a.missingResponse(id, opt) && opt.code >= 200 && opt.code < 300 {
		b := f.audit("options-if-match", "OPTIONS with a different tag after successful OPTIONS")
		x := b.fileRequest(ctx, f.options, j, "OPTIONS", wireField{ifMatch, differentTag(f.control.fields.Get("ETag"))})
		if !b.missingResponse(id, x) && !b.limitedRequest(id, x.code) && (x.code == opt.code || x.code == 412 || rejectedVariant(x.code)) {
			b.check(id, strconv.Itoa(opt.code), strconv.Itoa(x.code), x.code == opt.code)
		}
	}
	f.missingConditions(ctx)
}

func (f *fileChecks) missingConditions(ctx context.Context) {
	j := f.job
	path, _, _ := strings.Cut(j.Fixture.Path, "?")
	j.Fixture.Path = strings.TrimSuffix(path, "/") + "/rfc-tests-absent"
	c := f.audit("missing-control", "GET for "+j.Fixture.Path)
	missing := c.fileRequest(ctx, f.options, j, "GET")
	if c.missingResponse(missingPreconditionRule, missing) {
		return
	}
	if missing.err != nil || missing.code != 404 {
		c.uncertain(missingPreconditionRule, "No 404 control")
		return
	}
	for _, name := range []string{ifMatch, ifNoneMatch} {
		b := f.audit("missing-"+name, "GET on the 404 control with "+name+" *")
		x := b.fileRequest(ctx, f.options, j, "GET", wireField{name, "*"})
		if b.missingResponse(missingPreconditionRule, x) || b.limitedRequest(missingPreconditionRule, x.code) {
			continue
		}
		if x.err == nil && (x.code == 404 || x.code == 304 || x.code == 412) {
			b.check(missingPreconditionRule, "404", strconv.Itoa(x.code), x.code == 404)
		}
	}
}

func (f *fileChecks) conditionalHead(ctx context.Context, tag string, none bool) {
	j := f.job
	c := f.audit("head-control", "HEAD without preconditions")
	base := c.fileRequest(ctx, f.options, j, "HEAD")
	if base.err != nil || base.code != 200 || validatorsChanged(f.control, base) {
		return
	}
	for _, tc := range []struct {
		name, value, id string
		want            int
		ok              bool
	}{
		{ifNoneMatch, tag, ifNoneMatchRule, 304, none},
		{ifMatch, differentTag(tag), "R9110-13.2.1-03.01", 412, f.matchControl},
	} {
		if !tc.ok {
			continue
		}
		a := f.audit("head-"+tc.name, "HEAD with "+tc.name)
		x := a.fileRequest(ctx, f.options, j, "HEAD", wireField{tc.name, tc.value})
		if x.err == nil {
			a.headContent(x.body, x.framedStream() || x.ended("HEAD"))
			f.notModified(a, x, false)
		}
		if a.missingResponse(tc.id, x) || a.limitedRequest(tc.id, x.code) {
			continue
		}
		if x.err == nil && !validatorsChanged(f.control, x) && (x.code == 200 || x.code == tc.want || rejectedVariant(x.code)) {
			a.check(tc.id, strconv.Itoa(tc.want), strconv.Itoa(x.code), x.code == tc.want)
		}
	}
}

func (f *fileChecks) extraDates(ctx context.Context, modified, earlier string, ims, ius bool) {
	for _, tc := range []struct {
		field, date, id string
		ok              bool
	}{
		{ifModifiedSince, modified, "R9110-13.1.3-01.03", ims},
		{ifUnmodifiedSince, earlier, "R9110-13.1.4-01.02", ius},
	} {
		if !tc.ok {
			continue
		}
		a := f.audit("repeated-"+tc.field, "Two identical dates on separate "+tc.field+" lines")
		field := wireField{tc.field, tc.date}
		x := f.get(ctx, a, field, field)
		a.ignoredGET(tc.id, f.job, f.control, x, 304, 412)
	}
	if !ims {
		return
	}
	if f.job.Category == "http1" {
		f.casePair(ctx, ifModifiedSince, modified, 304)
	}
	// Using the origin's own Date avoids attributing clock skew to parsing.
	now, ok := parseHTTPDate(f.control.fields.Get("Date"))
	last, _ := parseHTTPDate(modified)
	if !ok {
		return
	}
	old := time.Date(now.Year()-48, 1, 1, 0, 0, 0, 0, time.UTC)
	if !old.Before(last) {
		return
	}
	date := old.Format("Monday, 02-Jan-06 15:04:05 GMT")
	a := f.audit("date-rfc850-century", "If-Modified-Since "+date+" predates "+modified)
	x := f.get(ctx, a, wireField{ifModifiedSince, date})
	a.ignoredGET("R9110-5.6.7-18.01", f.job, f.control, x, 304)
}
