package verify

import (
	"fmt"
	"os"
	"sync"
	"testing"

	rfctests "github.com/SuppieRK/rfc-tests"
)

// Collect only real outcomes from the public verifier. A rule ID in a
// fixture or a passing example alone does not demonstrate detection.
var negativeExamples sync.Map

func recordNegativeExamples(t *testing.T, r Report) {
	t.Helper()
	for _, f := range r.Findings {
		if f.Outcome != "fail" && f.Outcome != "warning" {
			continue
		}
		if f.Coverage != "live" && f.Coverage != "partial" {
			t.Errorf("%s produced %s but is labeled %s", f.Rule, f.Outcome, f.Coverage)
		}
		negativeExamples.Store(f.Rule, true)
	}
}

// Partial runs with -run need only the cases under development.
// scripts/validate.sh requires evidence for the entire published catalog.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "-m" && os.Getenv("RFC_TESTS_TOOL_FIXTURE") != "" {
		if err := disconnectedClient(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	code := m.Run()
	if path := os.Getenv("RFC_TESTS_MISSING_NEGATIVES"); code == 0 && path != "" {
		if err := os.WriteFile(path, missingNegativeExamples(), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			code = 1
		}
	}
	os.Exit(code)
}

// One rule ID per line. scripts/validate.sh runs the tests in several
// processes and rejects a rule only if every process lacks an example.
func missingNegativeExamples() []byte {
	var missing []byte
	for _, id := range rfctests.RuleIDs() {
		coverage := rfctests.LookupRule(id).Coverage
		if coverage != "live" && coverage != "partial" {
			continue
		}
		if _, ok := negativeExamples.Load(id); !ok {
			missing = append(missing, id+"\n"...)
		}
	}
	return missing
}
