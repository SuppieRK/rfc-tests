package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"strconv"
	"strings"
	"unicode"

	"github.com/SuppieRK/rfc-tests/contracts"
	"github.com/SuppieRK/rfc-tests/internal/verify"
)

func formatName(v string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "json", "csv", "markdown", "text":
		return strings.ToLower(strings.TrimSpace(v)), nil
	case "md":
		return "markdown", nil
	case "txt":
		return "text", nil
	}
	return "", fmt.Errorf("unknown format %q (choose json, csv, markdown or text)", v)
}

type row struct {
	scope                                                                                                 int
	kind, standard, id, scenario, outcome, expected, observed, reason, source, producer, caseID, evidence string
}

func rowsOf(r verify.Report) []row {
	var rows []row
	for i, s := range r.Scopes {
		rows = append(rows, row{scope: i, kind: "readiness", outcome: s.Gate, reason: s.Reason, evidence: strings.Join(s.Evidence, "; ")})
	}
	for _, f := range r.Findings {
		rows = append(rows, row{f.Scope, "finding", f.Standard, f.Rule, f.Scenario, f.Outcome, f.Expected, f.Observed, f.Reason, f.Source, f.Producer, f.Case, strings.Join(f.Evidence, "; ")})
	}
	for _, g := range r.Gaps {
		rows = append(rows, row{scope: g.Scope, kind: "gap", id: g.Rule, outcome: g.State, reason: g.Reason})
	}
	return rows
}

func render(r verify.Report, format string) ([]byte, error) {
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	if err = contracts.ValidateReport(raw); err != nil {
		return nil, err
	}
	switch format {
	case "json":
		return append(raw, '\n'), nil
	case "csv":
		return csvReport(r)
	case "text", "markdown":
		return readable(r, format == "markdown"), nil
	default:
		return nil, fmt.Errorf("invalid report format")
	}
}

func csvReport(r verify.Report) ([]byte, error) {
	var buf bytes.Buffer
	writer := csv.NewWriter(&buf)
	header := []string{"revision", "container", "targetRevision", "inventoryRevision", "selection", "complete", "rfcViolations", "htmlViolations", "exitCode", "kind", "scope", "category", "endpoint", "path", "mode", "protocol", "observedProtocol", "gate", "standard", "rule", "scenario", "outcome", "expected", "observed", "reason", "source", "producer", "case", "evidence", "inventoryComplete"}
	records := [][]string{header}
	prefix := []string{r.Revision, r.Container, r.TargetRevision, r.InventoryRevision, r.Selection, strconv.FormatBool(r.Complete), strconv.Itoa(r.Violations["RFC"]), strconv.Itoa(r.Violations["WHATWG-HTML"]), strconv.Itoa(r.ExitCode())}
	if len(r.Scopes) == 0 {
		empty := make([]string, len(header))
		copy(empty, prefix)
		empty[len(prefix)] = "summary"
		empty[len(empty)-1] = strconv.FormatBool(r.InventoryComplete)
		records = append(records, empty)
	}
	for _, a := range rowsOf(r) {
		s := r.Scopes[a.scope]
		v := ""
		if s.Observed != nil {
			v = *s.Observed
		}
		record := append(prefix[:len(prefix):len(prefix)], a.kind, strconv.Itoa(a.scope), s.Category, s.Endpoint, s.Path, s.Mode, s.Protocol, v, s.Gate, a.standard, a.id, a.scenario, a.outcome, a.expected, a.observed, a.reason, a.source, a.producer, a.caseID, a.evidence, strconv.FormatBool(r.InventoryComplete))
		for i, s := range record {
			if s != "" && strings.ContainsAny(s[:1], "=+-@\t\r\n") {
				record[i] = "'" + s
			}
		}
		records = append(records, record)
	}
	if err := writer.WriteAll(records); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func readable(r verify.Report, md bool) []byte {
	var b bytes.Buffer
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
	if md {
		b.WriteString("# ")
	}
	fmt.Fprintf(&b, "HTTP conformance · %s · %s\n\n", clean(r.Container), clean(r.TargetRevision))
	fmt.Fprintf(&b, "Plan %s · Selection %s · Plan complete %t · Inventory complete %t · RFC violations %d · HTML violations %d · Exit %d\n\n", clean(r.InventoryRevision), r.Selection, r.Complete, r.InventoryComplete, r.Violations["RFC"], r.Violations["WHATWG-HTML"], r.ExitCode())
	if r.Selection == "empty" {
		b.WriteString("No work selected.\n")
		return b.Bytes()
	}
	if md {
		b.WriteString("| Scope | Result | Rule or gate | Scenario | Expected | Observed | Reason | Evidence |\n|---|---|---|---|---|---|---|---|\n")
	}
	for _, a := range rowsOf(r) {
		s := r.Scopes[a.scope]
		who := clean(fmt.Sprintf("%d %s %s %s %s %s", a.scope, s.Category, s.Endpoint, s.Protocol, s.Path, s.Mode))
		observed := a.observed
		if a.kind == "readiness" && s.Observed != nil {
			observed = *s.Observed
		}
		id := a.id
		if id == "" {
			id = a.kind
		}
		label := clean(id)
		if a.source != "" {
			if md {
				label = "[" + label + "](" + a.source + ")"
			} else {
				label += " " + a.source
			}
		}
		evidence := strings.TrimSpace(a.producer + " " + a.evidence)
		if md {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s |\n", who, a.outcome, label, clean(a.scenario), clean(a.expected), clean(observed), clean(a.reason), clean(evidence))
		} else {
			fmt.Fprintf(&b, "%s  %s  %s  %s\n", strings.ToUpper(a.outcome), who, label, clean(a.scenario))
			if a.expected != "" {
				fmt.Fprintf(&b, "  Expected %s\n", clean(a.expected))
			}
			if observed != "" {
				fmt.Fprintf(&b, "  Observed %s\n", clean(observed))
			}
			fmt.Fprintf(&b, "  %s\n", clean(a.reason))
			if evidence != "" {
				fmt.Fprintf(&b, "  Evidence %s\n", clean(evidence))
			}
		}
	}
	return b.Bytes()
}
