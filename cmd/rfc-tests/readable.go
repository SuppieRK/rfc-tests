package main

import (
	"fmt"
	"html"
	"strings"
	"unicode"

	"github.com/SuppieRK/rfc-tests/internal/verify"
)

type totals struct {
	protocol, source                        string
	passed, violations, warnings, unchecked int
}

// Count each scope and rule once, using its strongest observed outcome.
// Informational results and inapplicable conditions are outside the totals.
func summarize(r verify.Report) []totals {
	type key struct {
		scope int
		rule  string
	}
	outcomes := make(map[key]string)
	for _, gap := range r.Gaps {
		if gap.State != "inapplicable" {
			outcomes[key{gap.Scope, gap.Rule}] = "unchecked"
		}
	}
	for _, f := range r.Findings {
		k := key{f.Scope, f.Rule}
		switch f.Outcome {
		case "fail":
			outcomes[k] = "fail"
		case "warning":
			if outcomes[k] != "fail" {
				outcomes[k] = "warning"
			}
		case "pass":
			if outcomes[k] != "warning" && outcomes[k] != "fail" {
				outcomes[k] = "pass"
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
		switch outcome {
		case "fail":
			t.violations++
		case "warning":
			t.warnings++
		case "pass":
			t.passed++
		case "unchecked":
			t.unchecked++
		}
	}
	return rows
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

func readable(r verify.Report, md, verbose bool) []byte {
	var b strings.Builder
	clean := func(v string) string {
		v = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return ' '
			}
			return r
		}, v)
		if md {
			v = html.EscapeString(v)
			v = strings.NewReplacer("\\", "&#92;", "|", "&#124;", "[", "&#91;", "]", "&#93;", "`", "&#96;", "*", "&#42;", "_", "&#95;").Replace(v)
		}
		return v
	}
	heading := func(title string) {
		b.WriteString("\n")
		if md {
			b.WriteString("## ")
		}
		b.WriteString(title + "\n\n")
	}
	if md {
		b.WriteString("# ")
	}
	fmt.Fprintf(&b, "HTTP conformance · %s · %s\n\n", clean(r.Container), clean(r.TargetRevision))
	if r.Selection == "empty" {
		b.WriteString("No work selected.\n")
		return []byte(b.String())
	}
	if md {
		b.WriteString("| Protocol | Passed | Violations | Warnings | Not checked |\n|---|---:|---:|---:|---:|\n")
	} else {
		fmt.Fprintf(&b, "%-23s %7s %11s %9s %12s\n", "Protocol", "Passed", "Violations", "Warnings", "Not checked")
	}
	for _, t := range summarize(r) {
		if md {
			fmt.Fprintf(&b, "| [%s](%s) | %d | %d | %d | %d |\n", t.protocol, t.source, t.passed, t.violations, t.warnings, t.unchecked)
		} else {
			fmt.Fprintf(&b, "%-23s %7d %11d %9d %12d\n", t.protocol, t.passed, t.violations, t.warnings, t.unchecked)
		}
	}
	fmt.Fprintf(&b, "\nPlan complete %t · Inventory complete %t · Fail on %s · Exit %d\n", r.Complete, r.InventoryComplete, r.FailOn, r.Code)
	groups := readableGroups(rowsOf(r))
	for _, section := range []struct{ outcome, title string }{
		{"fail", "Violations"}, {"warning", "Warnings"}, {"blocked", "Blocked work"}, {"unimplemented", "Unimplemented checks"},
		{"other", "Other gaps"}, {"ready", "Readiness"}, {"info", "Information"}, {"pass", "Passed checks"},
	} {
		shown := false
		for _, group := range groups {
			a := group[0]
			s := r.Scopes[a.scope]
			match := a.outcome == section.outcome
			if section.outcome == "other" {
				match = a.kind == "gap" && a.outcome != "blocked" && a.outcome != "unimplemented"
			}
			if !match {
				continue
			}
			if !verbose {
				if section.outcome == "other" || a.outcome == "pass" || a.outcome == "info" || a.outcome == "ready" {
					continue
				}
				if s.Gate == "blocked" && a.kind == "gap" && a.outcome == "blocked" {
					continue
				}
			}
			if !shown {
				heading(section.title)
				shown = true
			}
			label := clean(a.id)
			if label == "" {
				label = a.kind
			}
			if md && a.source != "" {
				label = "[" + label + "](" + a.source + ")"
			}
			if a.level != "" {
				label += " · " + clean(a.level)
			}
			if md {
				b.WriteString("- ")
			}
			fmt.Fprintf(&b, "%s · %s %s %s", label, clean(s.Endpoint), s.Protocol, clean(s.Path))
			if verbose {
				observed := "unknown"
				if s.Observed != nil {
					observed = clean(*s.Observed)
				}
				fmt.Fprintf(&b, " · %s/%s · observed %s", clean(s.Category), clean(s.Mode), observed)
			}
			if a.kind == "finding" {
				b.WriteString("\n  ")
				if a.condition != "" {
					fmt.Fprintf(&b, "%s — ", clean(a.condition))
				}
				fmt.Fprintln(&b, clean(a.requirement))
				for _, item := range group {
					fmt.Fprintf(&b, "  - %s · Expected %s. Observed %s.\n", clean(item.scenario), clean(item.expected), clean(item.observed))
					if verbose && item.evidence != "" {
						fmt.Fprintf(&b, "    Evidence %s\n", clean(item.evidence))
					}
				}
			} else {
				fmt.Fprintf(&b, " · %s · %s\n", a.outcome, clean(a.reason))
			}
			if !md && a.source != "" {
				fmt.Fprintf(&b, "  %s\n", a.source)
			}
			for _, link := range a.related {
				if md {
					link = "<" + link + ">"
				}
				fmt.Fprintf(&b, "  See also %s\n", link)
			}
			if verbose && a.kind != "finding" && a.evidence != "" {
				fmt.Fprintf(&b, "  Evidence %s\n", clean(a.evidence))
			}
			b.WriteString("\n")
		}
	}
	if !verbose {
		b.WriteString("Use --verbose for all observations and gaps.\n")
	}
	return []byte(b.String())
}
