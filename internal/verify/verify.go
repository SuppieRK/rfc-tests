// Package verify evaluates only the explicitly implemented scenarios.
package verify

import (
	"cmp"
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/SuppieRK/rfc-tests"
	"github.com/SuppieRK/rfc-tests/contracts"
)

type Report struct {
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

const inventoryRevision = "origin-wire-9"
const statusLine = "R9112-4-01.01"
const noBody = "R9110-9.3.2-01.01"
const headLength = "R9110-8.6-03.02"

func Run(ctx context.Context, t contracts.Target, jobs []contracts.Job, opt Options) Report {
	r := Report{Revision: "report-3", FailOn: cmp.Or(opt.FailOn, "none"), Container: t.Container, TargetRevision: t.TargetRevision,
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
		s := opt.readiness(ctx, j, &samples[i])
		for s.Gate == "blocked" && time.Until(until) > 250*time.Millisecond && ctx.Err() == nil {
			select {
			case <-ctx.Done():
				continue
			case <-time.After(250 * time.Millisecond):
				samples[i] = exchange{}
				s = opt.readiness(ctx, j, &samples[i])
			}
		}
		if s.Gate == "blocked" {
			r.Complete = false
		}
		r.Scopes = append(r.Scopes, s)
	}
	for i, j := range jobs {
		// RFC 9112 sections 6.1 and 6.3. These are inventory gaps, never verdicts.
		if j.Category == "http1" && j.Fixture.Mode == "echo" {
			r.gap(i, "R9112-6.3-07.01", "unimplemented", "Differing request Content-Length values are not checked")
			r.gap(i, "R9112-7.1-01.01", "unimplemented", "Invalid request chunk sizes are not checked")
			for _, id := range []string{
				"R9112-6.1-09.01", "R9112-6.1-09.02", "R9112-6.1-10.02",
				"R9112-6.3-03.01", "R9112-6.3-05.01", "R9112-6.3-05.02",
			} {
				r.gap(i, id, "unimplemented", "No live check for this request framing condition")
			}
		}
		if r.Scopes[i].Gate == "blocked" {
			continue
		}
		if j.Category == "http2" || j.Category == "http3" {
			r.multiplexed(ctx, opt, i, j, samples[i])
			continue
		}
		if j.Category == "sse" {
			r.events(i, samples[i])
			continue
		}
		if j.Category == "websocket" {
			r.webSocket(ctx, opt, i, j)
			continue
		}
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
	for i := range r.Findings {
		f := &r.Findings[i]
		f.RuleDetails = rfctests.LookupRule(f.Rule)
	}
	r.summarize(jobs)
	r.Code = r.ExitCode()
	return r
}
func (r *Report) gap(i int, rule, state, reason string) {
	details := rfctests.LookupRule(rule)
	// A client failure describes the tool, never a protocol requirement.
	if rule == "Autobahn" || strings.HasPrefix(rule, "Autobahn ") {
		details.Source = "https://github.com/crossbario/autobahn-testsuite"
	}
	r.Gaps = append(r.Gaps, Gap{Scope: i, Rule: rule, State: state, Reason: reason, Source: details.Source, RelatedSources: details.RelatedSources})
	if state == "blocked" || state == "pending" {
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
	head := opt.observe(ctx, j, requestLine(j, "HEAD", j.Fixture.Path, ""), false)
	if head.err != nil {
		r.blockHead(i, "HEAD: "+head.err.Error())
		return
	}
	a := audit{r, i, "head", fmt.Sprintf("GET 200 (%d identity octets), HEAD %d on a separate connection", len(j.Fixture.IdentityHex)/2, head.code)}
	a.response(head, "HEAD", false)

	// RFC 9110 section 9.3.2, independent of the advertised length.
	if !head.ended("HEAD") && len(head.body) == 0 {
		a.block(noBody, "response boundary unavailable")
	} else {
		a.check(noBody, "No response content", fmt.Sprintf("%d octets after the header section", len(head.body)), len(head.body) == 0)
	}
	// RFC 9110 section 9.1 concerns capability. A restriction on a single
	// resource cannot disprove general HEAD support.
	if head.code == 200 && head.ended("HEAD") && len(head.body) == 0 {
		a.check("R9110-9.1-06.01", "Demonstrate HEAD support", "HEAD 200 without content", true)
	}
	// RFC 9110 section 8.6, compare with the current public GET representation.
	length := head.fields.Get("Content-Length")
	switch {
	case head.fields.Values("Content-Length") == nil:
		r.gap(i, headLength, "inapplicable", "HEAD omitted Content-Length")
	case head.code != 200 || !comparable(get, head):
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

func requestLine(j contracts.Job, method, target, extra string) string {
	return method + " " + target + " HTTP/1.1\r\nHost: " + j.Binding.Authority + "\r\nAccept-Encoding: identity\r\n" + extra + "Connection: close\r\n\r\n"
}
