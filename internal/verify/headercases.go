package verify

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

const (
	ifMatch          = "if-match"
	caseNameRule     = "R9110-5.1-01.01"
	repeatedListRule = "R9110-5.3-02.01"
	emptyMemberRule  = "R9110-5.6.1-01.01"
	noneMatchRule    = "R9110-13.1.2-01.03"
	matchRule        = "R9110-13.1.1-01.03"
)

func (f *fileChecks) checkHeaderCases(ctx context.Context) {
	if f.job.Category != "http1" {
		f.codingFields(ctx)
	}
	f.methodConditions(ctx)
	f.extensionCases(ctx)
	f.encodingCases(ctx)
	tags := f.control.fields.Values("ETag")
	if len(tags) == 1 && len(tags[0]) <= 4096 && entityTag.MatchString(tags[0]) {
		f.tagLists(ctx, tags[0])
	}
}

func (a audit) uncertain(id, reason string) {
	a.r.gap(a.i, id, "unobservable", a.scenario+" - "+reason)
}

// Only compare the conditional status against a stable representation.
func (f *fileChecks) conditionalResult(a audit, id string, x observation, want int) {
	switch {
	case a.missingResponse(id, x):
		return
	case x.err != nil || validatorsChanged(f.control, x) || (x.code == 200 && !x.echoesIdentity(f.job)):
		a.uncertain(id, "No comparable response to the conditional request")
	case x.code == want || rejectedVariant(x.code) || x.code == 200 || (want == 200 && (x.code == 412 || x.code == 304)):
		a.check(id, strconv.Itoa(want), strconv.Itoa(x.code), x.code == want)
	default:
		a.uncertain(id, fmt.Sprintf("Unexpected status %d", x.code))
	}
}

// RFC 9110 sections 5.3, 5.6.1 and 13.1. Check both outcomes before
// attributing a changed response to field spelling or list processing.
func (f *fileChecks) tagLists(ctx context.Context, tag string) {
	n := differentTag(tag)
	hit := f.get(ctx, f.audit("current-tag", "If-None-Match with the current tag"), wireField{ifNoneMatch, tag})
	miss := f.get(ctx, f.audit("other-tag", "If-None-Match with a different tag"), wireField{ifNoneMatch, n})
	ok := hit.err == nil && hit.code == 304 && miss.echoesIdentity(f.job) && !validatorsChanged(f.control, hit) && !validatorsChanged(f.control, miss)
	if f.job.Category != "http1" {
		f.conditionalCoding(ctx, tag, ok)
	}
	f.conditionalHead(ctx, tag, ok)
	f.tagListValues(ctx, tag, n, ok)
	if f.job.Category == "http1" {
		f.tagSpellings(ctx, tag, n, ok)
	}
}
func (f *fileChecks) tagListValues(ctx context.Context, tag, n string, ok bool) {
	comma := "\"a,b\""
	if strings.TrimPrefix(tag, "W/") == comma {
		comma = "\"b,a\""
	}
	for _, tc := range []struct {
		name, id, field, value, second string
	}{
		{"if-none-match-second", noneMatchRule, ifNoneMatch, n + ", " + tag, ""},
		{"if-none-match-compact", noneMatchRule, ifNoneMatch, n + "," + tag, ""},
		{"if-none-match-lines", repeatedListRule, ifNoneMatch, n, tag},
		{"if-none-match-lines-reversed", repeatedListRule, ifNoneMatch, tag, n},
		{"if-none-match-leading-empty", emptyMemberRule, ifNoneMatch, ", " + tag, ""},
		{"if-none-match-trailing-empty", emptyMemberRule, ifNoneMatch, tag + " ,", ""},
		{"if-none-match-quoted-comma", "R9110-8.8.3-02.01", ifNoneMatch, comma + ", " + tag, ""},
		{"if-match-second", matchRule, ifMatch, n + ", " + tag, ""},
		{"if-match-lines", repeatedListRule, ifMatch, n, tag},
	} {
		fields := []wireField{{tc.field, tc.value}}
		if tc.second != "" {
			fields = append(fields, wireField{tc.field, tc.second})
		}
		a := f.audit(tc.name, fmt.Sprintf("GET with %d %s field lines", len(fields), tc.field))
		want := 304
		if tc.field == ifMatch {
			if !f.matchControl || strings.HasPrefix(tag, "W/") {
				a.uncertain(tc.id, "No strong tag with a successful If-Match control")
				continue
			}
			want = 200
		} else if !ok {
			a.uncertain(tc.id, "If-None-Match controls did not distinguish the current tag")
			continue
		}
		f.conditionalResult(a, tc.id, f.get(ctx, a, fields...), want)
	}
}

func (f *fileChecks) tagSpellings(ctx context.Context, tag, n string, ok bool) {
	if ok {
		f.casePair(ctx, ifNoneMatch, tag, 304)
		for _, tc := range []struct{ name, line string }{
			{"if-none-match-tight", "If-None-Match:" + tag},
			{"if-none-match-tabs", "If-None-Match:\t " + tag + " \t"},
		} {
			f.exactCondition(ctx, tc.name, "R9112-5.1-01.02", tc.line, 304)
		}
	}
	if f.matchControl {
		f.casePair(ctx, ifMatch, n, 412)
	}
}

func (f *fileChecks) casePair(ctx context.Context, name, value string, want int) {
	f.exactCondition(ctx, name+"-lower", caseNameRule, name+": "+value, want)
	f.exactCondition(ctx, name+"-upper", caseNameRule, strings.ToUpper(name)+": "+value, want)
}

func (f *fileChecks) exactCondition(ctx context.Context, name, id, line string, want int) {
	a := f.audit(name, "GET using "+name+" spelling")
	req := requestLine(f.job, "GET", f.job.Fixture.Path, line+"\r\n")
	x := f.options.observe(ctx, f.job, a, req, false)
	f.notModified(a, f.control, x, true)
	f.conditionalResult(a, id, x, want)
}

// Resource limits and temporary overload can explain a refusal even
// after an otherwise identical control succeeded.
func (a audit) limitedRequest(id string, status int) bool {
	switch status {
	case 408, 413, 429, 431, 503:
		a.uncertain(id, fmt.Sprintf("Status %d can reflect a timeout, resource limit or overload", status))
		return true
	}
	return false
}

func rejectedVariant(status int) bool {
	return status == 400 || status == 415 || status == 422 || status == 500
}

// A missing response blocks the check. A received response can still
// leave the behavior unobservable (for example, changed validators).
// Compare a variant only when the status can be attributed to this request.
func (a audit) unavailable(id string, x observation) bool {
	if a.missingResponse(id, x) || a.limitedRequest(id, x.code) {
		return true
	}
	if x.err != nil {
		a.block(id, "No usable response to the request")
		return true
	}
	return false
}

func (a audit) missingResponse(id string, x observation) bool {
	if x.err == nil || x.code != 0 {
		return false
	}
	a.block(id, "No response to the request")
	return true
}
