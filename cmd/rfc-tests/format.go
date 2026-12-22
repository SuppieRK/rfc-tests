package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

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
	related                                                                                               []string
	missingFraming                                                                                        bool
	level, condition, requirement, coverage                                                               string
	scope                                                                                                 int
	kind, standard, id, scenario, outcome, expected, observed, reason, source, producer, caseID, evidence string
}

func rowsOf(r verify.Report) []row {
	var rows []row
	for i, s := range r.Scopes {
		rows = append(rows, row{scope: i, kind: "readiness", outcome: s.Gate, reason: s.Reason, evidence: strings.Join(s.Evidence, "; ")})
	}
	for _, f := range r.Findings {
		rows = append(rows, row{
			coverage: f.Coverage, level: f.Level, condition: f.Condition, requirement: f.Requirement,
			scope: f.Scope, kind: "finding", standard: f.Standard, id: f.Rule, scenario: f.Scenario,
			outcome: f.Outcome, expected: f.Expected, observed: f.Observed, reason: f.Reason,
			source: f.Source, related: f.RelatedSources, producer: f.Producer, caseID: f.Case, evidence: strings.Join(f.Evidence, "; "),
		})
	}
	for _, g := range r.Gaps {
		rows = append(rows, row{scope: g.Scope, kind: "gap", missingFraming: g.MissingFramingCheck(), coverage: g.Coverage, id: g.Rule, source: g.Source, related: g.RelatedSources, outcome: g.State, reason: g.Reason})
	}
	return rows
}

func render(r verify.Report, format string, verbose bool) ([]byte, error) {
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
		return readable(r, format == "markdown", verbose), nil
	default:
		return nil, errors.New("invalid report format")
	}
}

func csvReport(r verify.Report) ([]byte, error) {
	var buf bytes.Buffer
	writer := csv.NewWriter(&buf)
	header := []string{"revision", "container", "targetRevision", "inventoryRevision", "selection", "complete", "rfcViolations", "htmlViolations", "exitCode", "kind", "scope", "category", "endpoint", "path", "mode", "protocol", "observedProtocol", "gate", "standard", "rule", "scenario", "outcome", "expected", "observed", "reason", "source", "producer", "case", "evidence", "inventoryComplete", "failOn", "level", "condition", "requirement", "relatedSources", "coverage"}
	records := [][]string{header}
	prefix := []string{r.Revision, r.Container, r.TargetRevision, r.InventoryRevision, r.Selection, strconv.FormatBool(r.Complete), strconv.Itoa(r.Violations["RFC"]), strconv.Itoa(r.Violations["WHATWG-HTML"]), strconv.Itoa(r.ExitCode())}
	if len(r.Scopes) == 0 {
		empty := make([]string, len(header))
		copy(empty, prefix)
		empty[len(prefix)] = "summary"
		empty[slices.Index(header, "inventoryComplete")] = strconv.FormatBool(r.InventoryComplete)
		empty[slices.Index(header, "failOn")] = r.FailOn
		records = append(records, empty)
	}
	for _, a := range rowsOf(r) {
		s := r.Scopes[a.scope]
		v := ""
		if s.Observed != nil {
			v = *s.Observed
		}
		record := append(slices.Clip(prefix), a.kind, strconv.Itoa(a.scope), s.Category, s.Endpoint, s.Path, s.Mode, s.Protocol, v, s.Gate, a.standard, a.id, a.scenario, a.outcome, a.expected, a.observed, a.reason, a.source, a.producer, a.caseID, a.evidence, strconv.FormatBool(r.InventoryComplete), r.FailOn, a.level, a.condition, a.requirement, strings.Join(a.related, " "), a.coverage)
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
