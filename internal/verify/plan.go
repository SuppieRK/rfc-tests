package verify

import (
	"strings"

	rfctests "github.com/SuppieRK/rfc-tests"
	"github.com/SuppieRK/rfc-tests/contracts"
)

// A selected rule must have a finding or an explicit coverage gap.
// Keep this list aligned with RULES.md and the assertion sites.
var sharedHTTP = strings.Fields(`
    R9110-6.6.1-01.01 R9110-6.6.1-02.01 R9110-9.1-05.01 R9110-9.1-06.01
    R9110-8.6-03.02 R9110-9.3.2-01.01 R9110-8.8.3-01.01 R9110-5.6.7-01.01
    R9110-5.6.7-01.02 R9110-10.2.1-01.01 R9110-8.6-01.01 R9110-8.6-04.02
    R9110-13.1.1-01.03 R9110-13.1.2-01.03 R9110-13.1.2-02.02 R9110-14.2-04.01
    R9110-14.2-07.01 R9110-14.4-02.01 R9110-14.4-02.02 R9110-14.4-02.03
    R9110-14.4-03.02 R9110-15.3.7-01.01 R9110-15.3.7-01.02 R9110-15.3.7-01.03
    R9110-15.3.7-01.04 R9110-15.3.7-01.05 R9110-15.3.7-01.06 R9110-15.3.7-03.01
    R9110-15.3.7.1-01.01 R9110-15.3.7.1-01.02 R9110-15.4.5-01.02 R9110-15.4.5-04.01
    R9110-15.4.5-05.01 R9110-15.4.5-06.01 R9110-15.4.5-07.01 R9110-15.4.5-08.01
    R9110-15.4.5-09.01 R9110-13.1.3-02.04 R9110-13.2.2-06.02 R9110-13.1.5-03.01
    R9110-15.3.7.2-01.01 R9110-15.3.7.2-01.02 R9110-15.3.7.2-01.03 R9110-15.3.7.2-01.04
    R9110-15.3.7.2-04.01 R9110-8.6-08.01 R9110-8.6-09.01 R9110-15-01.01
    R9110-15.3.5-01.02 R9110-15.3.6-01.02
`)
var sharedWS = strings.Fields(`R6455-5.2-02.01 R6455-5.5-01.01 R6455-5.5-01.02 R6455-5.5.1-01.02 R6455-5.5.1-01.03
 R6455-7.4.1-03.02 R6455-7.4.1-03.03 R6455-7.4.1-03.04 R6455-5.5.2-02.01 R6455-5.5.3-01.01
 R6455-4.2.2-06.02 R6455-4.2.2-07.02 R6455-5.1-02.01 R6455-5.4-01.02
 R6455-5.5.1-03.01 R6455-5.6-01.01 R6455-7.1.7-01.01 R6455-8.1-01.01`)
var plannedRules = map[string][]string{
	"http2": append(strings.Fields(`R9113-6.7-02.01 R9113-3.3-01.02 R9113-3.4-02.01 R9113-3.4-02.02 R9113-4.1-02.01
 R9113-8.2-01.01 R9113-8.2.2-01.01 R9113-8.3-01.01 R9113-8.3-01.02 R9113-8.3-01.03 R9113-8.3-01.04 R9113-8.3.2-01.01`), sharedHTTP...),
	"http3": append(strings.Fields(`R9114-6.2.1-01.02 R9114-7.2.4-03.01 R9114-3.2-01.01 R9114-3.2-01.02 R9114-4.2-01.01 R9114-4.2-02.01
 R9114-4.3-01.01 R9114-4.3-01.02 R9114-4.3-01.03 R9114-4.3-02.01 R9114-4.3.2-01.01`), sharedHTTP...),
	"sse":              strings.Fields("SSE-01 SSE-02 SSE-03 SSE-04 SSE-05 SSE-06 SSE-07"),
	"upgrade":          append([]string{"R6455-4.2.2-08.01", "R6455-4.2.2-08.02", "R6455-4.2.2-08.03", "R6455-4.2.2-09.04", "R6455-5.5.1-05.01"}, sharedWS...),
	"extended-connect": append([]string{"R8441-5-04.01", "R8441-5-02.01", "R8441-5-02.03", "R8441-5-05.01", "R9220-3-04.01", "R9220-3-04.02", "R8441-5-05.02"}, sharedWS...),
	"http": append(strings.Fields(`
    R9110-15.2-01.01 R9110-15.2-01.02 R9110-6.1-01.02 R9110-7.6.1-01.01
    R9110-7.6.1-02.01 R9112-10.1-01.01 R9112-10.1-01.02 R9112-10.2-01.01
    R9112-2.1-01.01 R9112-2.2-03.01 R9112-2.2-05.01 R9112-2.2-06.01
    R9112-2.2-08.01 R9112-2.2-08.02 R9112-2.3-01.01 R9112-3-01.01
    R9112-3-03.01 R9112-3-04.01 R9112-3-05.01 R9112-3.1-01.01
    R9112-3.2-01.01 R9112-3.2-02.01 R9112-3.2-03.01 R9112-3.2-04.01
    R9112-3.2-04.02 R9112-3.2-04.03 R9112-3.2.1-01.01 R9112-3.2.2-03.01
    R9112-3.2.4-01.01 R9112-4-01.01 R9112-4-02.01 R9112-5-01.01
    R9112-5.1-02.01 R9112-5.2-01.01 R9112-6-01.02 R9112-6.1-01.01
    R9112-6.1-02.01 R9112-6.1-03.01 R9112-6.1-06.01 R9112-6.1-06.02
    R9112-6.1-07.01 R9112-6.2-01.01 R9112-6.3-01.01 R9112-6.3-01.02
    R9112-6.3-01.03 R9112-6.3-01.04 R9112-6.3-04.01 R9112-6.3-06.01
    R9112-6.3-07.01 R9112-6.3-07.03 R9112-6.3-07.04 R9112-6.3-08.01
    R9112-6.3-11.01 R9112-6.3-11.02 R9112-7.1-01.01 R9112-7.1-02.01
    R9112-7.1.1-01.01 R9112-7.4-01.01 R9112-7.4-01.02 R9112-7.4-01.03
    R9112-7.4-02.01 R9112-7.4-02.02 R9112-9-01.01 R9112-9.1-01.01
    R9112-9.2-01.01 R9112-9.3-01.01 R9112-9.3-02.01 R9112-9.3-02.02
    R9112-9.3-02.03 R9112-9.3-02.04 R9112-9.3-03.01 R9112-9.3-04.01
    R9112-9.3.2-02.01 R9112-9.5-02.01 R9112-9.6-01.01 R9112-9.6-02.01
    R9112-9.6-03.01 R9112-9.6-04.01 R9112-9.6-05.02 R9112-9.7-01.01
    R9112-9.8-02.01 R9112-B.1-01.02 R9112-B.6-01.01
`), sharedHTTP...),
	"uri": strings.Fields(`
    R9112-3.3-02.01 R9112-3.3-03.01 R9112-3.3-04.01 R9112-3.3-05.01
    R9112-3.3-05.03
`),
	"alternate": strings.Fields(`
    R9112-3.2.2-02.01 R9112-3.3-01.01
`),
	"busy": strings.Fields(`
    R9112-9.5-04.01
`),
	"message": strings.Fields(`
    R9112-10.1-01.03
`),
	"echo": strings.Fields(`
    R9110-10.1.1-01.02 R9110-10.1.1-04.01 R9110-10.1.1-04.02 R9110-10.1.1-06.01
    R9112-6-01.01 R9112-6.1-08.01 R9112-6.3-07.02 R9112-6.3-08.01
    R9112-6.3-09.01 R9112-6.3-09.02 R9112-6.3-10.01 R9112-7-01.01
    R9112-7.1-03.01 R9112-7.1-04.01 R9112-7.1.1-02.01 R9112-7.2-01.01
    R9112-7.2-01.02 R9112-8-01.01 R9112-9.3-04.02 R9112-9.6-05.01
    R9112-B.5-01.01
`),
	"field": strings.Fields(`
    R9110-5.1-01.01 R9112-1.2-02.01 R9112-2.2-04.01 R9112-2.2-07.01
    R9112-5.1-01.02 R9112-5.2-02.01
`),
}

// Apply fixture and transport choices before accounting for coverage.
func selectedRule(j contracts.Job, id string) bool {
	switch id {
	case "SSE-07":
		return j.Fixture.Sample == "capacity"
	case "R9113-3.3-01.02", "R9112-9.7-01.01", "R9112-9.8-02.01":
		return j.Binding.Transport == "tls/tcp"
	case "R8441-5-05.01", "R8441-5-05.02":
		return j.Binding.Protocol == "HTTP/2"
	case "R9220-3-04.01", "R9220-3-04.02":
		return j.Binding.Protocol == "HTTP/3"
	case "R9110-6.6.1-01.01":
		return j.Fixture.HasClock != nil && *j.Fixture.HasClock
	case "R9110-6.6.1-02.01":
		return j.Fixture.HasClock != nil && !*j.Fixture.HasClock
	case "R9112-9.6-05.02", "R9112-9.6-05.01", "R9112-6.3-09.01", "R9112-6.3-09.02", "R9112-8-01.01":
		return j.Binding.Transport == "tcp"
	case "R9112-3-03.01":
		return j.Fixture.LongestMethodBytes > 0
	case "R9112-3-04.01":
		return j.Fixture.TargetLimitBytes > 0
	case "R9112-3.2.2-02.01", "R9112-3.3-01.01":
		return j.Fixture.AlternateAuthority != ""
	case "R9112-9.3-03.01":
		return j.Fixture.NonPersistent
	case "R9112-9-01.01", "R9112-9.1-01.01", "R9112-9.3-02.02", "R9112-9.3-04.01", "R9112-9.3.2-02.01":
		return !j.Fixture.NonPersistent
	}
	return true
}

// RFC 9112 sections 6.1, 6.3 and 7.1. Report omissions on each echo
// route, falling back to the endpoint's first file when no echo is selected.
func (r *Report) framingGaps() {
	reported := map[string]bool{}
	for _, s := range r.Scopes {
		if s.Category == "http1" && s.Mode == "echo" {
			reported[s.Endpoint] = true
		}
	}
	for i, s := range r.Scopes {
		if s.Category == "http1" && (s.Mode == "echo" || s.Mode == "http" && !reported[s.Endpoint]) {
			reported[s.Endpoint] = true
			r.gap(i, "R9112-6.3-07.01", "unimplemented", "Differing request Content-Length values are not checked")
			r.gap(i, "R9112-7.1-01.01", "unimplemented", "Invalid request chunk sizes are not checked")
			for _, id := range []string{
				"R9112-6.1-09.01", "R9112-6.1-09.02", "R9112-6.1-10.02",
				"R9112-6.3-03.01", "R9112-6.3-05.01", "R9112-6.3-05.02",
			} {
				rule := rfctests.LookupRule(id)
				r.gap(i, id, "unimplemented", "Request smuggling not checked. "+rule.Condition+" - "+rule.Requirement)
			}
		}
	}
}

// Track coverage separately from failure counts. A passing observation
// and a failing one for the same rule still count as one violation.
func (r *Report) summarize(jobs []contracts.Job) {
	r.framingGaps()
	covered := r.countViolations()
	for i, j := range jobs {
		scope := r.Scopes[i]
		r.protocolGaps(i, j.Category)
		category := j.Category
		if category == "http1" || category == "websocket" {
			category = scope.Mode
		}
		state, reason := "not-exercised", "No observation exercised this rule in the selected scope"
		if scope.Gate == "blocked" {
			state, reason = "blocked", scope.Reason
		}
		for _, id := range plannedRules[category] {
			if !selectedRule(j, id) || covered[scopeRule{i, id}] {
				continue
			}
			r.gap(i, id, state, reason)
		}
	}
}

func (r *Report) protocolGaps(i int, category string) {
	// Each area has one concrete, source-linked example of missing coverage.
	var ids []string
	switch category {
	case "http2":
		ids = []string{"R9113-5.1-02.01", "R9113-6.9-01.01", "R9113-4.2-02.01", "R9113-8.1.1-02.01", "R7541-4.2-01.01"}
	case "http3":
		ids = []string{"R9114-6.2.1-03.01", "R9114-7.1-02.01", "R9114-4.1.2-03.01", "R9114-5.2-06.02", "R9204-2.1.2-02.01", "R9000-4.5-03.01"}
	}
	for _, id := range ids {
		rule := rfctests.LookupRule(id)
		r.gap(i, id, "unimplemented", rule.Condition+" - "+rule.Requirement)
	}
	if category == "websocket" {
		r.gap(i, "R6455-5.1-01.01", "unimplemented", "Unmasked client frame handling is outside the selected cases")
		r.gap(i, "R6455-5.2-02.02", "unimplemented", "Unnegotiated client reserved bits are outside the selected cases")
		r.gap(i, "R6455-5.2-03.01", "unimplemented", "Unknown client opcodes are outside the selected cases")
	}
}

type scopeRule struct {
	scope int
	rule  string
}

func (r *Report) countViolations() map[scopeRule]bool {
	covered, failed := map[scopeRule]bool{}, map[scopeRule]bool{}
	for _, f := range r.Findings {
		k := scopeRule{f.Scope, f.Rule}
		covered[k] = true
		if f.Outcome == "fail" && !failed[k] {
			r.Violations[f.Standard]++
			failed[k] = true
		}
	}
	for _, g := range r.Gaps {
		covered[scopeRule{g.Scope, g.Rule}] = true
	}
	return covered
}
