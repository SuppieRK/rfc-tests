// Package rfctests supplies the published rule descriptions to the validator.
package rfctests

import (
	_ "embed"
	"html"
	"strings"
)

//go:embed RULES.md
var reference string

type RuleDetails struct {
	RelatedSources []string `json:"relatedSources,omitempty"`
	Source         string   `json:"source"`
	Level          string   `json:"level"`
	Condition      string   `json:"condition,omitempty"`
	Requirement    string   `json:"requirement"`
}

var rules = loadRules()

func loadRules() map[string]RuleDetails {
	rules := make(map[string]RuleDetails)
	for line := range strings.Lines(reference) {
		columns := strings.Split(strings.TrimSpace(line), " | ")
		if len(columns) != 5 || !strings.HasPrefix(columns[0], "| ") || columns[0] == "| Rule" {
			continue
		}
		id := strings.TrimPrefix(columns[0], "| ")
		condition, sentence, ok := strings.Cut(columns[3], " &mdash; ")
		if !ok {
			sentence = condition
			condition = ""
		}
		links := strings.Split(columns[1], ", ")
		for i, label := range links {
			_, link, _ := strings.Cut(label, "](")
			links[i] = strings.TrimSuffix(link, ")")
		}
		rules[id] = RuleDetails{
			Source: links[0], RelatedSources: links[1:],
			Level: columns[2], Condition: html.UnescapeString(condition),
			Requirement: html.UnescapeString(sentence),
		}
	}
	return rules
}

// LookupRule returns an empty rule for an unknown identifier. Report schema
// validation rejects findings that lack a source, level or requirement.
func LookupRule(id string) RuleDetails { return rules[id] }
