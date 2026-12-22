package main

import (
	"fmt"
	"html"
	"strings"
	"unicode"

	"github.com/SuppieRK/rfc-tests/internal/verify"
)

const passOnlyCoverage = "pass-only"

type totals struct {
	protocol, source                                  string
	passed, passOnly, violations, warnings, unchecked int
}

type scopeRule struct {
	scope int
	rule  string
}

// Count each scope and rule once, using its strongest observed outcome.
// Informational results and inapplicable conditions are outside the totals.
func summarize(r verify.Report) []totals {
	outcomes := make(map[scopeRule]string)
	for _, gap := range r.Gaps {
		if gap.State != "inapplicable" {
			outcomes[scopeRule{gap.Scope, gap.Rule}] = "unchecked"
		}
	}
	priority := map[string]int{"pass": 1, passOnlyCoverage: 1, "warning": 2, "fail": 3}
	for _, f := range r.Findings {
		k := scopeRule{f.Scope, f.Rule}
		if priority[f.Outcome] > priority[outcomes[k]] {
			outcomes[k] = f.Outcome
			if f.Coverage == passOnlyCoverage && f.Outcome == "pass" {
				outcomes[k] = passOnlyCoverage
			}
		}
	}
	var rows []totals
	index := map[string]int{}
	groups := make([]int, len(r.Scopes))
	for i, s := range r.Scopes {
		name, source := protocolReference(s)
		if _, ok := index[name]; !ok {
			index[name] = len(rows)
			rows = append(rows, totals{protocol: name, source: source})
		}
		groups[i] = index[name]
	}
	for k, outcome := range outcomes {
		t := &rows[groups[k.scope]]
		t.count(outcome)
	}
	return rows
}

func (t *totals) count(outcome string) {
	switch outcome {
	case "fail":
		t.violations++
	case "warning":
		t.warnings++
	case passOnlyCoverage:
		t.passOnly++
	case "pass":
		t.passed++
	case "unchecked":
		t.unchecked++
	}
}

// Each summary row names a protocol or a mapping. Individual checks
// link to their particular sections, including shared HTTP semantics.
func protocolReference(s verify.Scope) (name, source string) {
	name = s.Protocol
	rfc := map[string]string{"HTTP/1.1": "9112", "HTTP/2": "9113", "HTTP/3": "9114"}[s.Protocol]
	switch s.Category {
	case "websocket":
		name = "WebSocket / " + s.Protocol
		rfc = map[string]string{"HTTP/1.1": "6455", "HTTP/2": "8441", "HTTP/3": "9220"}[s.Protocol]
	case "sse":
		return "SSE / " + s.Protocol, "https://html.spec.whatwg.org/multipage/server-sent-events.html"
	}
	return name, "https://www.rfc-editor.org/rfc/rfc" + rfc + ".html"
}

// Match the summary's scope and rule, keeping each outcome in its own section.
// JSON and CSV keep a separate record for every observation.
func readableGroups(rows []row) [][]row {
	type key struct {
		scope         int
		rule, outcome string
	}
	var groups [][]row
	index := map[key]int{}
	for _, a := range rows {
		if a.kind == "finding" {
			k := key{a.scope, a.id, a.outcome}
			if i, ok := index[k]; ok {
				groups[i] = append(groups[i], a)
				continue
			}
			index[k] = len(groups)
		}
		groups = append(groups, []row{a})
	}
	return groups
}

type reportWriter struct {
	b           strings.Builder
	md, verbose bool
}

func readable(r verify.Report, md, verbose bool) []byte {
	w := reportWriter{md: md, verbose: verbose}
	if w.md {
		w.b.WriteString("# ")
	}
	fmt.Fprintf(&w.b, "HTTP conformance · %s · %s\n\n", w.clean(r.Container), w.clean(r.TargetRevision))
	if r.Selection == "empty" {
		w.b.WriteString("No work selected.\n")
		return []byte(w.b.String())
	}
	w.summary(r)
	groups := map[string][][]row{}
	for _, group := range readableGroups(rowsOf(r)) {
		a := group[0]
		if section := w.section(a, r.Scopes[a.scope]); section != "" {
			groups[section] = append(groups[section], group)
		}
	}
	for _, section := range []struct{ outcome, title string }{
		{"fail", "Violations"}, {"warning", "Warnings"}, {"blocked", "Blocked work"}, {"unimplemented", "Unimplemented checks"},
		{"framing", "Request framing not checked"}, {"other", "Other gaps"}, {"ready", "Readiness"}, {"info", "Information"}, {"pass", "Passed checks"},
	} {
		if len(groups[section.outcome]) == 0 {
			continue
		}
		w.heading(section.title)
		for _, group := range groups[section.outcome] {
			w.group(r.Scopes[group[0].scope], group)
		}
	}
	if !verbose {
		w.b.WriteString("Use --verbose for all observations and gaps.\n")
	}
	return []byte(w.b.String())
}

func (w *reportWriter) clean(v string) string {
	v = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, v)
	if w.md {
		v = html.EscapeString(v)
		v = strings.NewReplacer("\\", "&#92;", "|", "&#124;", "[", "&#91;", "]", "&#93;", "`", "&#96;", "*", "&#42;", "_", "&#95;").Replace(v)
	}
	return v
}

func (w *reportWriter) heading(title string) {
	w.b.WriteString("\n")
	if w.md {
		w.b.WriteString("## ")
	}
	w.b.WriteString(title + "\n\n")
}

func (w *reportWriter) summary(r verify.Report) {
	if w.md {
		w.b.WriteString("| Protocol | Passed | Pass only | Violations | Warnings | Not checked |\n|---|---:|---:|---:|---:|---:|\n")
	} else {
		fmt.Fprintf(&w.b, "%-23s %7s %10s %11s %9s %12s\n", "Protocol", "Passed", "Pass only", "Violations", "Warnings", "Not checked")
	}
	for _, t := range summarize(r) {
		if w.md {
			fmt.Fprintf(&w.b, "| [%s](%s) | %d | %d | %d | %d | %d |\n", t.protocol, t.source, t.passed, t.passOnly, t.violations, t.warnings, t.unchecked)
		} else {
			fmt.Fprintf(&w.b, "%-23s %7d %10d %11d %9d %12d\n", t.protocol, t.passed, t.passOnly, t.violations, t.warnings, t.unchecked)
		}
	}
	fmt.Fprintf(&w.b, "\nPlan complete %t · Inventory complete %t · Fail on %s · Exit %d\n", r.Complete, r.InventoryComplete, r.FailOn, r.Code)
	w.missingSettings(r)
}

// Count the rules that need a setting missing from the target. The verbose
// report lists each of them.
func (w *reportWriter) missingSettings(r verify.Report) {
	var settings []string
	rules := map[string]map[scopeRule]bool{}
	for _, g := range r.Gaps {
		setting := g.Setting
		key := scopeRule{g.Scope, g.Rule}
		if setting == "" {
			continue
		}
		if rules[setting] == nil {
			settings = append(settings, setting)
			rules[setting] = map[scopeRule]bool{}
		}
		rules[setting][key] = true
	}
	if len(settings) == 0 {
		return
	}
	for i, setting := range settings {
		settings[i] = fmt.Sprintf("%s %d", setting, len(rules[setting]))
	}
	fmt.Fprintf(&w.b, "\nRules not checked without these target settings · %s\n", strings.Join(settings, " · "))
}

func (w *reportWriter) section(a row, s verify.Scope) string {
	outcome := a.outcome
	if a.kind == "gap" && a.setting == "echoPath" && (a.id == "R9112-6.3-03.01" || a.id == "R9112-7.1-03.02") {
		return "framing"
	}
	if a.kind == "gap" && outcome != "blocked" && outcome != "unimplemented" {
		outcome = "other"
	}
	if !w.verbose {
		switch outcome {
		case "other", "pass", "info", "ready":
			return ""
		case "blocked":
			if s.Gate == "blocked" && a.kind == "gap" {
				return ""
			}
		}
	}
	return outcome
}

func (w *reportWriter) label(a row, s verify.Scope) {
	label := w.clean(a.id)
	if label == "" {
		label = a.kind
	}
	if w.md && a.source != "" {
		label = "[" + label + "](" + a.source + ")"
	}
	switch a.coverage {
	case passOnlyCoverage:
		label += " · Pass only"
	case "info-only":
		label += " · Info only"
	case "partial":
		label += " · Partial"
	}
	if a.level != "" {
		label += " · " + w.clean(a.level)
	}
	if w.md {
		w.b.WriteString("- ")
	}
	fmt.Fprintf(&w.b, "%s · %s %s %s", label, w.clean(s.Endpoint), s.Protocol, w.clean(s.Path))
	if w.verbose {
		observed := "unknown"
		if s.Observed != nil {
			observed = w.clean(*s.Observed)
		}
		fmt.Fprintf(&w.b, " · %s/%s · observed %s", w.clean(s.Category), w.clean(s.Mode), observed)
	}
}

func (w *reportWriter) group(s verify.Scope, group []row) {
	a := group[0]
	w.label(a, s)
	if a.kind == "finding" {
		w.findings(group)
	} else {
		fmt.Fprintf(&w.b, " · %s · %s\n", a.outcome, w.clean(a.reason))
	}
	if !w.md && a.source != "" {
		fmt.Fprintf(&w.b, "  %s\n", a.source)
	}
	for _, link := range a.related {
		if w.md {
			link = "<" + link + ">"
		}
		fmt.Fprintf(&w.b, "  See also %s\n", link)
	}
	if w.verbose && a.kind != "finding" && a.evidence != "" {
		fmt.Fprintf(&w.b, "  Evidence %s\n", w.clean(a.evidence))
	}
	w.b.WriteString("\n")
}

func (w *reportWriter) findings(group []row) {
	a := group[0]
	w.b.WriteString("\n  ")
	if a.condition != "" {
		fmt.Fprintf(&w.b, "%s — ", w.clean(a.condition))
	}
	fmt.Fprintln(&w.b, w.clean(a.requirement))
	for _, item := range group {
		fmt.Fprintf(&w.b, "  - %s · Expected %s. Observed %s.\n", w.clean(item.scenario), w.clean(item.expected), w.clean(item.observed))
		if w.verbose && item.evidence != "" {
			fmt.Fprintf(&w.b, "    Evidence %s\n", w.clean(item.evidence))
		}
	}
}
