package verify

import (
	"slices"

	"github.com/SuppieRK/rfc-tests/contracts"
)

// The state of a rule without an applicable observation.
const notExercised = "not-exercised"

// Optional HTTP/1.1 routes. Each one adds a scope with its own rules.
var optionalRoutes = []struct{ mode, setting string }{
	{"echo", "echoPath"}, {"field", "fieldPath"}, {"uri", "uriPath"},
	{"alternate", "alternateAuthority"}, {"message", "messagePath"}, {"busy", "busyPath"},
}

// The first file of an endpoint names the rules of each route that the target
// leaves out. Without these entries, the rules would go unnoticed.
func (r *Report) routeGaps(jobs []contracts.Job, covered map[scopeRule]bool) {
	type route struct{ endpoint, mode string }
	present := map[route]bool{}
	first := map[string]int{}
	for i, j := range jobs {
		if j.Category != "http1" && j.Category != "http2" && j.Category != "http3" {
			continue
		}
		present[route{j.Binding.ID, planName(j)}] = true
		if _, ok := first[j.Binding.ID]; !ok {
			first[j.Binding.ID] = i
		}
	}
	for i, j := range jobs {
		if at, ok := first[j.Binding.ID]; !ok || at != i {
			continue
		}
		r.optionalGaps(i, j, covered, func(mode string) bool { return present[route{j.Binding.ID, mode}] })
	}
}

func (r *Report) missingRoute(i int, j contracts.Job, mode, setting string, covered map[scopeRule]bool) {
	planned := plannedRules[planName(j)]
	for _, id := range plannedRules[mode] {
		// This scope already accounts for a rule that both plans contain.
		if covered[scopeRule{i, id}] || slices.Contains(planned, id) {
			continue
		}
		g, excluded := ruleExclusion(j, id, nil)
		if !excluded {
			g = missingSetting(setting)
		}
		r.addGap(i, id, g)
	}
}

func missingSetting(name string) Gap {
	return Gap{State: notExercised, Setting: name, Reason: "Target does not set " + name}
}

func selectedRule(j contracts.Job, id string) bool {
	_, excluded := ruleExclusion(j, id, nil)
	return !excluded
}

// A rule for another WebSocket carrier is outside the plan and has no gap.
func ruleExclusion(j contracts.Job, id string, jobs []contracts.Job) (Gap, bool) {
	switch id {
	case "R9113-8.2.3-02.01", "R9114-4.2.1-02.01":
		return cookieExclusion(j)
	case "R9110-7.4-01.01":
		return Gap{State: "inapplicable", Reason: "Requires a cleartext connection"}, j.Binding.Transport != "tcp"
	case "SSE-07":
		return capacityExclusion(j, jobs)
	case "R9113-3.3-01.02", "R9112-9.7-01.01", "R9112-9.8-02.01":
		return Gap{State: "inapplicable", Reason: "Applies only to TLS endpoints"}, j.Binding.Transport != "tls/tcp"
	case "R8441-5-05.01", "R8441-5-05.02":
		return Gap{}, j.Binding.Protocol != protocolHTTP2
	case "R9220-3-04.01", "R9220-3-04.02":
		return Gap{}, j.Binding.Protocol != protocolHTTP3
	case "R9112-9.6-05.02", "R9112-9.6-05.01", "R9112-6.3-09.01", "R9112-6.3-09.02", "R9112-8-01.01":
		return Gap{State: notExercised, Reason: "The client closes only one direction on cleartext TCP"}, j.Binding.Transport != "tcp"
	case "R9110-6.6.1-01.01", "R9110-6.6.1-02.01", "R9110-8.8.2.1-02.01":
		return clockExclusion(j.Fixture.HasClock, id)
	case "R9112-3-03.01":
		return missingSetting("longestMethodBytes"), j.Fixture.LongestMethodBytes == 0
	case "R9112-3-04.01":
		return missingSetting("targetLimitBytes"), j.Fixture.TargetLimitBytes == 0
	case "R9112-3.2.2-02.01", "R9112-3.3-01.01":
		return missingSetting("alternateAuthority"), j.Fixture.AlternateAuthority == ""
	case "R9112-9.3-03.01":
		return Gap{State: "inapplicable", Reason: "Applies only to a target that declares nonPersistent"}, !j.Fixture.NonPersistent
	case "R9112-9-01.01", "R9112-9.1-01.01", "R9112-9.3-02.02", "R9112-9.3-04.01", "R9112-9.3.2-02.01":
		return Gap{State: "inapplicable", Reason: "Target declares nonPersistent"}, j.Fixture.NonPersistent
	}
	return Gap{}, false
}

func capacityExclusion(j contracts.Job, jobs []contracts.Job) (Gap, bool) {
	if j.Fixture.Sample == "capacity" {
		return Gap{}, false
	}
	if slices.ContainsFunc(jobs, func(other contracts.Job) bool {
		return other.Category == "sse" && other.Binding.ID == j.Binding.ID && other.Fixture.Sample == "capacity"
	}) {
		return Gap{State: "inapplicable", Reason: "Separate capacity sample on this endpoint"}, true
	}
	return missingSetting("a capacity sample"), true
}

// MissingFramingCheck identifies the two framing checks that depend
// on an echo route and need to stay visible in short reports.
func (g Gap) MissingFramingCheck() bool {
	return g.Setting == "echoPath" && (g.Rule == codingPrecedenceRule || g.Rule == chunkOverflowRule)
}

func (r *Report) optionalGaps(i int, j contracts.Job, covered map[scopeRule]bool, present func(string) bool) {
	if !present("upload") {
		r.missingRoute(i, j, "upload", "uploadPath", covered)
	}
	if j.Category != "http1" {
		if !present("framed-field") {
			r.missingRoute(i, j, "framed-field", "fieldPath", covered)
		}
		return
	}
	for _, optional := range optionalRoutes {
		if !present(optional.mode) {
			r.missingRoute(i, j, optional.mode, optional.setting, covered)
		}
	}
}

func clockExclusion(clock *bool, id string) (Gap, bool) {
	if clock == nil {
		return missingSetting("hasClock"), true
	}
	needsClock := id != "R9110-6.6.1-02.01"
	return Gap{State: "inapplicable", Reason: "Excluded by the declared hasClock value"}, *clock != needsClock
}

func cookieExclusion(j contracts.Job) (Gap, bool) {
	if j.Fixture.Mode == "cookie" {
		return Gap{}, false
	}
	if j.Fixture.CookiePath == "" {
		return missingSetting("cookiePath"), true
	}
	return Gap{}, true
}
