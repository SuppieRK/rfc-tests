// Package verify evaluates only the explicitly implemented scenarios.
package verify

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	rfctests "github.com/SuppieRK/rfc-tests"
	"github.com/SuppieRK/rfc-tests/contracts"
)

type Report struct {
	fieldSeen         map[fieldObservation]bool
	secure            []bool
	FailOn            string         `json:"failOn"`
	Code              int            `json:"exitCode"`
	Revision          string         `json:"revision"`
	Synthetic         bool           `json:"synthetic"`
	Container         string         `json:"container"`
	TargetRevision    string         `json:"targetRevision"`
	InventoryRevision string         `json:"inventoryRevision"`
	Selection         string         `json:"selection"`
	Scopes            []Scope        `json:"scopes"`
	Findings          []Finding      `json:"findings"`
	Gaps              []Gap          `json:"gaps"`
	InventoryComplete bool           `json:"inventoryComplete"`
	Complete          bool           `json:"complete"`
	Violations        map[string]int `json:"violations"`
}
type Scope struct {
	Category string   `json:"category"`
	Endpoint string   `json:"endpoint"`
	Path     string   `json:"path"`
	Mode     string   `json:"mode"`
	Protocol string   `json:"protocol"`
	Observed *string  `json:"observedProtocol"`
	Gate     string   `json:"gate"`
	Reason   string   `json:"reason"`
	Evidence []string `json:"evidence"`
}
type Finding struct {
	rfctests.RuleDetails
	Scope    int      `json:"scope"`
	Standard string   `json:"standard"`
	Rule     string   `json:"rule"`
	Scenario string   `json:"scenario"`
	Expected string   `json:"expected"`
	Observed string   `json:"observed"`
	Producer string   `json:"producer"`
	Case     string   `json:"case"`
	Evidence []string `json:"evidence"`
	Outcome  string   `json:"outcome"`
	Reason   string   `json:"reason"`
}
type Gap struct {
	caseID         string   // Correlate upstream evidence without parsing the diagnostic.
	Setting        string   `json:"-"` // Missing target setting for readable reports.
	Coverage       string   `json:"coverage"`
	RelatedSources []string `json:"relatedSources,omitempty"`
	Source         string   `json:"source"`
	Scope          int      `json:"scope"`
	Rule           string   `json:"rule"`
	State          string   `json:"state"`
	Reason         string   `json:"reason"`
}

// Exit policy never changes a verdict or the completeness of the evidence.
func (r Report) ExitCode() int {
	if r.FailOn == "none" || r.FailOn == "" {
		return 0
	}
	if r.FailOn == "warning" {
		for _, f := range r.Findings {
			if f.Outcome == "warning" {
				return 1
			}
		}
	}
	if r.Violations["RFC"]+r.Violations["WHATWG-HTML"] > 0 {
		return 1
	}
	if r.FailOn == "incomplete" && !r.Complete && r.Selection != "empty" {
		return 2
	}
	return 0
}

const inventoryRevision = "origin-wire-30"
const statusLine = "R9112-4-01.01"
const noBody = "R9110-9.3.2-01.01"
const headLength = "R9110-8.6-03.02"

func Run(ctx context.Context, t contracts.Target, jobs []contracts.Job, opt Options) Report {
	r := Report{Revision: "report-4", FailOn: cmp.Or(opt.FailOn, "none"), Container: t.Container, TargetRevision: t.TargetRevision,
		InventoryRevision: inventoryRevision, Selection: "empty", Scopes: []Scope{}, Findings: []Finding{}, Gaps: []Gap{},
		Violations: map[string]int{"RFC": 0, "WHATWG-HTML": 0}}
	if len(jobs) == 0 {
		return r
	}
	r.Selection = "selected"
	r.Complete = true
	// Finish readiness for every selected scope before any RFC assertion.
	until := time.Now().Add(opt.Wait)
	samples := make([]exchange, len(jobs))
	for i, j := range jobs {
		s := opt.waitForReadiness(ctx, j, &samples[i], until)
		if s.Gate == "blocked" {
			r.Complete = false
		}
		r.secure = append(r.secure, j.Binding.Transport != "tcp")
		r.Scopes = append(r.Scopes, s)
	}
	for i, j := range jobs {
		if r.Scopes[i].Gate == "blocked" {
			continue
		}
		r.verifyScope(ctx, opt, i, j, samples[i])
	}
	r.secure = nil
	r.fieldSeen = nil
	r.Findings = uniqueFindings(r.Findings)
	for i := range r.Findings {
		f := &r.Findings[i]
		f.RuleDetails = rfctests.LookupRule(f.Rule)
	}
	r.summarize(jobs)
	r.Code = r.ExitCode()
	return r
}

// The report schema requires unique observations. Keep the first copy
// and preserve every distinct scenario, outcome and item of evidence.
func uniqueFindings(findings []Finding) []Finding {
	seen := make(map[scopeRule][]int)
	out := findings[:0]
	for _, f := range findings {
		k := scopeRule{f.Scope, f.Rule}
		if slices.ContainsFunc(seen[k], func(i int) bool { return reflect.DeepEqual(out[i], f) }) {
			continue
		}
		seen[k] = append(seen[k], len(out))
		out = append(out, f)
	}
	return out
}

func (r *Report) gap(i int, rule, state, reason string) {
	r.addGap(i, rule, Gap{State: state, Reason: reason})
}

func (r *Report) addGap(i int, rule string, g Gap) {
	details := rfctests.LookupRule(rule)
	// A client failure describes the tool, never a protocol requirement.
	if rule == "Autobahn" || strings.HasPrefix(rule, "Autobahn ") {
		details.Coverage = "tool"
		details.Source = "https://github.com/crossbario/autobahn-testsuite"
	}
	g.Scope, g.Rule = i, rule
	g.Coverage, g.Source, g.RelatedSources = details.Coverage, details.Source, details.RelatedSources
	r.Gaps = append(r.Gaps, g)
	if g.State == "blocked" || g.State == "pending" {
		r.Complete = false
	}
}

func (r *Report) blockHead(i int, reason string) {
	for _, id := range []string{statusLine, noBody, headLength} {
		r.gap(i, id, "blocked", reason)
	}
}

func (r *Report) checkHead(ctx context.Context, opt Options, i int, j contracts.Job, get observation) {
	// RFC 9112 sections 4-6. Preserve each header before any normalization.
	head := opt.capture(ctx, j, requestLine(j, "HEAD", j.Fixture.Path, ""), false)
	if head.err != nil && !errors.Is(head.err, errInvalidStatus) {
		r.blockHead(i, "HEAD: "+head.err.Error())
		return
	}
	a := audit{r, i, "head", fmt.Sprintf("GET 200 (%d identity octets), HEAD %d on a separate connection", len(j.Fixture.IdentityHex)/2, head.code)}
	// RFC 9112 section 4. Preserve syntax evidence, but only use a
	// recognizable HTTP response to judge HEAD support and its metadata.
	if !a.recognizeHead(head) {
		return
	}
	a.response(head, "HEAD", false)

	a.headContent(head.body, head.ended("HEAD"))
	if head.code == 200 {
		a.headRange(ctx, opt, j, head.fields)
		a.headFields(get.fields, head.fields)
		if comparableRepresentation(get, head) {
			if body, err := get.content(len(j.Fixture.IdentityHex) / 2); err == nil {
				a.digests(headerFields(head.fields), []byte{}, body)
			}
		}
	}
	a.headSupport(head.code, head.ended("HEAD") && len(head.body) == 0)
	// RFC 9110 section 8.6, compare with the current public GET representation.
	length := head.fields.Get(contentLength)
	switch {
	case head.fields.Values(contentLength) == nil:
		r.gap(i, headLength, "inapplicable", "HEAD omitted Content-Length")
	case head.code != 200 || !comparableRepresentation(get, head):
		a.block(headLength, "No equivalent GET representation for this HEAD response")
	default:
		n, err := strconv.ParseUint(length, 10, 64)
		if err != nil {
			a.block(headLength, "Cannot establish numeric Content-Length")
			return
		}
		a.check(headLength, fmt.Sprintf("Content-Length equals %d", len(j.Fixture.IdentityHex)/2), "Content-Length "+length, n == uint64(len(j.Fixture.IdentityHex)/2))
	}
}

// RFC 9110 section 9.3.2. Any content disproves the obligation,
// even if the client stopped capturing before the stream ended.
func (a audit) headContent(body []byte, ended bool) {
	if !ended && len(body) == 0 {
		a.block(noBody, "response boundary unavailable")
		return
	}
	a.check(noBody, "No response content", fmt.Sprintf("%d content octets observed", len(body)), len(body) == 0)
}

// RFC 9110 sections 9.1 and 15.6.2. The control GET established the
// representation. A resource-specific refusal cannot disprove support.
func (a audit) headSupport(status int, empty bool) {
	const rule = "R9110-9.1-06.01"
	switch {
	case status == 501:
		a.check(rule, "Support HEAD", "HEAD returned 501 Not Implemented", false)
	case status == 200 && empty:
		a.check(rule, "Support HEAD", "HEAD 200 without content", true)
	}
}

func requestLine(j contracts.Job, method, target, extra string) string {
	return method + " " + target + " HTTP/1.1\r\nHost: " + j.Binding.Authority + "\r\nAccept-Encoding: identity\r\n" + extra + "Connection: close\r\n\r\n"
}

func (r *Report) checkHTTP1(ctx context.Context, opt Options, i int, j contracts.Job) {
	switch j.Fixture.Mode {
	case "message":
		r.checkMessage(ctx, opt, i, j)
	case "busy":
		r.checkBusy(ctx, opt, i, j)
	case "alternate":
		r.checkAlternate(ctx, opt, i, j)
	case "uri":
		r.checkURI(ctx, opt, i, j)
	case "field":
		r.checkFields(ctx, opt, i, j)
	case "echo":
		r.checkEcho(ctx, opt, i, j)
	default:
		r.checkRequests(ctx, opt, i, j)
	}
}

// RFC 9112 section 4. Leave recognizable lines to the normal header
// checks, which report syntax once for each interim or final response.
func unrecognizedHeadStatus(head observation) bool {
	for _, m := range head.interim {
		if !m.validHTTPStatus() && !m.missingFinalSpace() {
			return true
		}
	}
	return !head.validHTTPStatus() && !head.missingFinalSpace()
}

func (r *Report) blockFile(i int, reason string) {
	for _, id := range []string{"R9110-9.1-05.01", noBody, headLength, absoluteFormRule, ifNoneMatchRule, "R9110-14.2-04.01"} {
		r.gap(i, id, "blocked", reason)
	}
}

func (r *Report) verifyScope(ctx context.Context, opt Options, i int, j contracts.Job, sample exchange) {
	switch {
	case j.Fixture.Mode == "field" && j.Category != "http1":
		r.checkFramedField(ctx, opt, i, j)
	case j.Fixture.Mode == "cookie":
		r.checkCookie(ctx, opt, i, j)
	case j.Fixture.Mode == "sample":
		r.sampleHeaders(i, j, sample)
	case j.Fixture.Mode == "upload":
		r.checkUpload(ctx, opt, i, j)
	case j.Category == "http2" || j.Category == "http3":
		r.multiplexed(ctx, opt, i, j, sample)
	case j.Category == "sse":
		r.events(i, sample)
	case j.Category == "websocket":
		r.webSocket(ctx, opt, i, j)
	default:
		if x := sample.firstHTTP1; x != nil {
			a := audit{r, i, "get", "HTTP/1.1 GET during readiness"}
			a.headers(x.message, j.Fixture.HasClock)
			a.interimResponses(*x)
			a.knownContent(*x)
			if sample.readErr != nil {
				r.blockFile(i, sample.readErr.Error())
				return
			}
		}
		if j.Fixture.Mode == "" {
			r.fieldSizes(ctx, opt, i, j, nil)
		}
		r.checkHTTP1(ctx, opt, i, j)
	}
}

func (a audit) recognizeHead(head observation) bool {
	if errors.Is(head.err, errInvalidStatus) || unrecognizedHeadStatus(head) {
		for n, m := range head.interim {
			sub := a
			sub.scenario += fmt.Sprintf("-interim-%d", n+1)
			sub.headerSyntax(m)
		}
		if head.fields == nil {
			a.recognizeStatus(head.message)
		} else {
			a.headerSyntax(head.message)
		}
		a.block("R9110-9.1-06.01", errInvalidStatus.Error())
		a.block(noBody, errInvalidStatus.Error())
		a.block(headLength, errInvalidStatus.Error())
		return false
	}
	return true
}
