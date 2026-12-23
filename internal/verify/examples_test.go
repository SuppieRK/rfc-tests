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
	if code == 0 && os.Getenv("RFC_TESTS_REQUIRE_NEGATIVES") == "1" {
		code = checkNegativeExamples()
	}
	os.Exit(code)
}

func checkNegativeExamples() int {
	missing := 0
	for _, id := range rfctests.RuleIDs() {
		coverage := rfctests.LookupRule(id).Coverage
		if coverage != "live" && coverage != "partial" {
			continue
		}
		if _, ok := negativeExamples.Load(id); !ok {
			fmt.Fprintln(os.Stderr, "Missing failure or warning example for", id)
			missing++
		}
	}
	if missing > 0 {
		return 1
	}
	return 0
}
