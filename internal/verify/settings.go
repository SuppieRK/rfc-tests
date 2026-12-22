package verify

import (
	"slices"

	"github.com/SuppieRK/rfc-tests/contracts"
)

// MissingSetting starts the reason for each rule that needs an optional
// target setting. The readable reports count these rules by setting.
const MissingSetting = "Target does not set "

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
		if j.Category != "http1" {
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
		for _, optional := range optionalRoutes {
			if !present[route{j.Binding.ID, optional.mode}] {
				r.missingRoute(i, j, optional.mode, optional.setting, covered)
			}
		}
	}
}

func (r *Report) missingRoute(i int, j contracts.Job, mode, setting string, covered map[scopeRule]bool) {
	for _, id := range plannedRules[mode] {
		// The file checks already account for a rule that both plans contain.
		if covered[scopeRule{i, id}] || slices.Contains(plannedRules["http"], id) {
			continue
		}
		state, reason := unselected(j, id)
		if state == "" {
			state, reason = notExercised, MissingSetting+setting
		}
		r.gap(i, id, state, reason)
	}
}

// Explain why the target configuration leaves a planned rule out. The state
// is empty for a selected rule and for a rule of another WebSocket carrier.
func unselected(j contracts.Job, id string) (state, reason string) {
	if selectedRule(j, id) {
		return "", ""
	}
	switch id {
	case "SSE-07":
		return notExercised, MissingSetting + "a capacity sample"
	case "R9113-3.3-01.02", "R9112-9.7-01.01", "R9112-9.8-02.01":
		return "inapplicable", "Applies only to TLS endpoints"
	case "R9112-9.6-05.02", "R9112-9.6-05.01", "R9112-6.3-09.01", "R9112-6.3-09.02", "R9112-8-01.01":
		return notExercised, "The client closes only one direction on cleartext TCP"
	case "R9110-6.6.1-01.01", "R9110-6.6.1-02.01":
		if j.Fixture.HasClock == nil {
			return notExercised, MissingSetting + "hasClock"
		}
		return "inapplicable", "Excluded by the declared hasClock value"
	case "R9112-3-03.01":
		return notExercised, MissingSetting + "longestMethodBytes"
	case "R9112-3-04.01":
		return notExercised, MissingSetting + "targetLimitBytes"
	case "R9112-9.3-03.01":
		return "inapplicable", "Applies only to a target that declares nonPersistent"
	case "R9112-9-01.01", "R9112-9.1-01.01", "R9112-9.3-02.02", "R9112-9.3-04.01", "R9112-9.3.2-02.01":
		return "inapplicable", "Target declares nonPersistent"
	}
	return "", ""
}
