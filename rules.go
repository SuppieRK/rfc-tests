// Package rfctests supplies the published rule descriptions to the validator.
package rfctests

import (
	_ "embed"
	"html"
	"maps"
	"slices"
	"strings"
)

//go:embed RULES.md
var reference string

type RuleDetails struct {
	Coverage       string   `json:"coverage"`
	RelatedSources []string `json:"relatedSources,omitempty"`
	Source         string   `json:"source"`
	Level          string   `json:"level"`
	Condition      string   `json:"condition,omitempty"`
	Requirement    string   `json:"requirement"`
}

var rules = loadRules()

func loadRules() map[string]RuleDetails {
	rules := make(map[string]RuleDetails)
	plans := map[string]string{
		"Live": "live", "Partial": "partial", "Pass only": "pass-only", "Info only": "info-only", "**Gap**": "gap",
	}
	for line := range strings.Lines(reference) {
		columns := strings.Split(strings.TrimSpace(line), " | ")
		if len(columns) != 7 || !strings.HasPrefix(columns[0], "| ") || columns[0] == "| #" {
			continue
		}
		// Row numbers and suite names are for readers. IDs remain stable.
		id, sources, level, description := columns[1], columns[3], columns[4], columns[5]
		condition, sentence, ok := strings.Cut(description, " &mdash; ")
		if !ok {
			sentence = condition
			condition = ""
		}
		links := strings.Split(sources, ", ")
		for i, label := range links {
			_, link, _ := strings.Cut(label, "](")
			links[i] = strings.TrimSuffix(link, ")")
		}
		rules[id] = RuleDetails{
			Coverage: plans[strings.TrimSuffix(columns[6], " |")],
			Source:   links[0], RelatedSources: links[1:],
			Level: level, Condition: html.UnescapeString(condition),
			Requirement: html.UnescapeString(sentence),
		}
	}
	return rules
}

// LookupRule returns an empty rule for an unknown identifier. Report schema
// validation rejects findings that lack a source, level or requirement.
func LookupRule(id string) RuleDetails { return rules[id] }

// RuleIDs lists the identifiers in the embedded rule reference.
func RuleIDs() []string { return slices.Sorted(maps.Keys(rules)) }
