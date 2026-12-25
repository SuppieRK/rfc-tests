package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	rfctests "github.com/SuppieRK/rfc-tests"
	"github.com/SuppieRK/rfc-tests/internal/verify"
)

func writeBody(t *testing.T, w http.ResponseWriter, body string) {
	t.Helper()
	if _, err := fmt.Fprint(w, body); err != nil {
		t.Errorf("write fixture response: %v", err)
	}
}

func targetForServer(t *testing.T, server *httptest.Server, name string) string {
	t.Helper()
	data, err := os.ReadFile("../../testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"origin:8080", "origin:8443"} {
		data = bytes.ReplaceAll(data, []byte(address), []byte(server.Listener.Addr().String()))
	}
	input := filepath.Join(t.TempDir(), "target.json")
	if err := os.WriteFile(input, data, 0600); err != nil {
		t.Fatal(err)
	}
	return input
}

// RFC 9112 section 6.1. The Go server keeps the connection open after a
// request with both framing fields. Leave only the intended violation.
func closeCoded(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Host, "app.example.test:8080") || (r.URL.IsAbs() && r.URL.Host == "") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.ProtoMinor == 0 || len(r.TransferEncoding) > 0 {
			w.Header().Set("Connection", "close")
		}
		next(w, r)
	}
}

func TestVerifyCommand(t *testing.T) {
	t.Setenv("RFC_TESTS_FORMAT", "")
	t.Setenv("RFC_TESTS_FAIL_ON", "")
	s := httptest.NewServer(closeCoded(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == "*" {
			w.WriteHeader(304)
			return
		}

		if r.Method == "HEAD" {
			w.Header().Set("Content-Length", "9")
			return
		}
		writeBody(t, w, "0123456789")
	}))
	defer s.Close()
	input := targetForServer(t, s, "http1-only")
	blocked := targetForServer(t, s, "target")
	result := filepath.Join(t.TempDir(), "report.json")
	for _, tc := range []struct {
		name, file string
		flags      []string
		code       int
	}{
		{"violation", input, []string{"--report", result, "--fail-on", "violation"}, 1},
		{"default violation", input, nil, 0},
		{"warning includes violations", input, []string{"--fail-on", "warning"}, 1},
		{"incomplete includes violations", input, []string{"--fail-on", "incomplete"}, 1},
		{"invalid policy", input, []string{"--fail-on", "all"}, 3},
		{"default blocked", blocked, []string{"--only", "websocket"}, 0},
		{"violation allows blocked", blocked, []string{"--only", "websocket", "--fail-on", "violation"}, 0},
		{"omitted", input, []string{"--only", "sse"}, 0},
		{"empty filter", input, []string{"--only="}, 0},
		{"empty file report", input, []string{"--only=", "--report", result}, 0},
		{"blocked", blocked, []string{"--only", "websocket", "--fail-on", "incomplete"}, 2},
		{"invalid filter", input, []string{"--only", "http6"}, 3},
		{"external evidence rejected", input, []string{"--only=", "--observations", input}, 3},
		{"report alias", input, []string{"--report", input}, 3},
		{"invalid target", "../../contracts/report.schema.json", nil, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			args := append([]string{"verify", "--target", tc.file}, tc.flags...)
			if got := run(context.Background(), args, &out, &diagnostics); got != tc.code {
				t.Fatalf("got %d %s %s", got, out.String(), diagnostics.String())
			}
			if tc.code == 3 {
				checkCommandError(t, out.String(), diagnostics.String())
				return
			}
			raw := commandReport(t, tc.flags, result, &out)
			r := decodeReport(t, raw, tc.code)
			checkVerifyReport(t, tc.name, r)
		})
	}
}

func checkCommandError(t *testing.T, out, diagnostics string) {
	t.Helper()
	if diagnostics == "" || out != "" {
		t.Fatal("missing error or polluted stdout")
	}
}

func commandReport(t *testing.T, flags []string, path string, stdout *bytes.Buffer) []byte {
	t.Helper()
	if !slices.Contains(flags, "--report") {
		return stdout.Bytes()
	}
	if stdout.Len() != 0 {
		t.Fatal("unexpected stdout")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func decodeReport(t *testing.T, raw []byte, code int) verify.Report {
	t.Helper()
	var r verify.Report
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if r.Synthetic || r.ExitCode() != code {
		t.Fatal(r)
	}
	var resultFields struct {
		FailOn   string
		ExitCode *int
	}
	if err := json.Unmarshal(raw, &resultFields); err != nil || resultFields.ExitCode == nil || *resultFields.ExitCode != code || resultFields.FailOn == "" {
		t.Error("wrong policy in JSON")
	}
	if code == 1 && (r.Violations["RFC"] != 1 || len(r.Findings) < 3) {
		t.Fatal(r)
	}
	if code == 2 && (len(r.Findings) > 0 || len(r.Scopes) != 3 || r.Scopes[0].Gate != "blocked") {
		t.Fatal(r)
	}
	return r
}

func checkVerifyReport(t *testing.T, name string, r verify.Report) {
	t.Helper()
	if name == "default violation" && r.Violations["RFC"] != 1 {
		t.Error("default hid violation")
	}
	if name == "default blocked" && r.Complete {
		t.Error("default hid blocked work")
	}
	if slices.Contains([]string{"empty filter", "empty file report", "omitted"}, name) && (r.Selection != "empty" || len(r.Scopes) != 0) {
		t.Fatal(r)
	}
}

func TestOutputFormats(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Date", "invalid-date")
		if q.Method == "HEAD" {
			w.Header().Set("Content-Length", "9")
			return
		}
		writeBody(t, w, "0123456789")
	}))
	defer server.Close()
	input := targetForServer(t, server, "http1-only")
	// An explicit CLI choice wins over the Docker environment.
	t.Setenv("RFC_TESTS_FORMAT", "text")
	t.Setenv("RFC_TESTS_FAIL_ON", "violation")
	for _, format := range []string{"json", "csv", "markdown", "text"} {
		t.Run(format, func(t *testing.T) {
			body := runFormat(t, input, format)
			switch format {
			case "markdown", "text":
				checkBriefReport(t, body)
				body = runFormat(t, input, format, "--verbose")
				checkVerboseReport(t, body)
			case "csv", "json":
				if strings.Count(body, "R9110-5.6.7-01.01") < 2 {
					t.Error("expected individual Date observations")
				}
			}
			checkReportFields(t, body)
			checkFormat(t, format, body)
		})
	}
}

func runFormat(t *testing.T, input, format string, flags ...string) string {
	t.Helper()
	var out, diagnostics bytes.Buffer
	args := append([]string{"verify", "--target", input, "--format", format}, flags...)
	if exit := run(t.Context(), args, &out, &diagnostics); exit != 1 || diagnostics.Len() != 0 {
		t.Fatalf("exit %d %s", exit, diagnostics.String())
	}
	return out.String()
}

func checkBriefReport(t *testing.T, body string) {
	t.Helper()
	if !strings.Contains(body, "Pass only") {
		t.Error("summary hides pass-only evidence")
	}
	if strings.Count(body, "R9110-5.6.7-01.01") != 1 || !strings.Contains(body, "get · Expected IMF-fixdate") || !strings.Contains(body, "head · Expected IMF-fixdate") {
		t.Error("expected one Date violation retaining both GET and HEAD observations")
	}
	start, v, w := strings.Index(body, "Not checked"), strings.Index(body, "R9110-8.6-03.02"), strings.Index(body, "R9112-2.2-05.01")
	if !strings.Contains(body, "HEAD response") || start < 0 || v <= start || w <= v || strings.Contains(body, "R9112-3.2-04.01") || !strings.Contains(body, "MUST NOT") || !strings.Contains(body, "Do not send Content-Length unless equal") {
		t.Error("expected summary, violations and warnings without passes")
	}
}

func checkVerboseReport(t *testing.T, body string) {
	t.Helper()
	_, tail, found := strings.Cut(body, "R9110-9.1-05.01")
	line, _, _ := strings.Cut(tail, "\n")
	if !found || !strings.Contains(line, "Pass only") {
		t.Error("missing GET evidence label")
	}
	if !strings.Contains(body, "R9112-3.2-04.01") {
		t.Error("missing verbose results")
	}
	if !strings.Contains(body, "http1/http") || !strings.Contains(body, "observed HTTP/1.1") {
		t.Error("missing scope mode or observed protocol")
	}
}

func checkReportFields(t *testing.T, body string) {
	t.Helper()
	normalized := strings.ReplaceAll(strings.ToLower(body), " ", "")
	for _, needle := range []string{"R9110-8.6-03.02", "R9112-3.2-04.01", "R9112-2.2-05.01", "warning", "fail", "ready", "inventoryComplete"} {
		if !strings.Contains(normalized, strings.ToLower(needle)) {
			t.Errorf("missing %s", needle)
		}
	}
}

func checkFormat(t *testing.T, format, body string) {
	t.Helper()
	switch format {
	case "csv":
		checkCSV(t, body)
	case "json":
		var r verify.Report
		if err := json.Unmarshal([]byte(body), &r); err != nil {
			t.Fatal(err)
		}
		if r.Revision != "report-4" || !slices.ContainsFunc(r.Findings, func(f verify.Finding) bool {
			return f.Rule == "R9110-9.1-05.01" && f.Coverage == "pass-only" && f.Outcome == "pass"
		}) {
			t.Error("missing GET evidence in report revision 4")
		}
		if !strings.Contains(body, `"level": "MUST NOT"`) || !strings.Contains(body, `"requirement": "Do not send Content-Length unless equal`) {
			t.Error("missing level or requirement")
		}
	case "markdown":
		if !strings.HasPrefix(body, "# HTTP") {
			t.Fatal("missing heading")
		}
	case "text":
		if !strings.HasPrefix(body, "HTTP") {
			t.Fatal("missing title")
		}
	}
}

func checkCSV(t *testing.T, body string) {
	t.Helper()
	rec, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if !strings.Contains(body, "MUST NOT") || !strings.Contains(body, "Do not send Content-Length unless equal") {
		t.Error("missing CSV rule metadata")
	}
	if err != nil || len(rec) < 3 || len(rec[0]) <= 19 || rec[0][19] != "rule" {
		t.Fatalf("invalid CSV %v", err)
	}
	coverage := slices.Index(rec[0], "coverage")
	if coverage < 0 || !slices.ContainsFunc(rec[1:], func(r []string) bool { return r[19] == "R9110-9.1-05.01" && r[coverage] == "pass-only" }) {
		t.Error("missing GET coverage in CSV")
	}
}

func TestDockerFormat(t *testing.T) {
	t.Setenv("RFC_TESTS_FORMAT", "csv")
	for _, option := range []string{"", "--format=xml"} {
		args := []string{"verify", "--target", "../../testdata/http1.json", "--only="}
		if option != "" {
			args = append(args, option)
		}
		var out, diagnostics bytes.Buffer
		exit := run(context.Background(), args, &out, &diagnostics)
		if option != "" {
			if exit != 3 || out.Len() != 0 || diagnostics.Len() == 0 {
				t.Fatal("invalid option must fail cleanly")
			}
			continue
		}
		rows, err := csv.NewReader(&out).ReadAll()
		if exit != 0 || err != nil || len(rows) != 2 || rows[1][9] != "summary" {
			t.Fatal(exit, err, rows)
		}
	}
}

func TestMultiplexedClock(t *testing.T) {
	file := "../../testdata/target.json"
	var out, diag bytes.Buffer
	if code := run(t.Context(), []string{"verify", "--target", file, "--only="}, &out, &diag); code != 0 {
		t.Fatal(code, diag.String())
	}
}

func TestOutputBeforeExchange(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		t.Error("contacted origin before opening report")
		w.WriteHeader(404)
	}))
	defer server.Close()
	input := targetForServer(t, server, "http1-only")
	dir := filepath.Dir(input)
	for _, path := range []string{dir, filepath.Join(dir, "missing", "result")} {
		var out, diagnostics bytes.Buffer
		if code := run(t.Context(), []string{"verify", "--target", input, "--report", path}, &out, &diagnostics); code != 3 {
			t.Fatal(code)
		}
	}
}

func TestTerminalControls(t *testing.T) {
	data, err := os.ReadFile("../../testdata/http1-only.json")
	if err != nil {
		t.Fatal(err)
	}
	var target map[string]any
	if err = json.Unmarshal(data, &target); err != nil {
		t.Fatal(err)
	}
	target["targetRevision"] = "build\x1b[31m\u009b"
	data, err = json.Marshal(target)
	if err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(t.TempDir(), "target.json")
	if err = os.WriteFile(input, data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"text", "markdown"} {
		var out, diagnostics bytes.Buffer
		if code := run(t.Context(), []string{"verify", "--target", input, "--only=", "--format", format}, &out, &diagnostics); code != 0 || strings.ContainsAny(out.String(), "\x1b\u009b") {
			t.Error(format, code, diagnostics.String())
		}
	}
}

// TestPackagedValidator checks the CLI's actual Docker report, including
// the pinned wstest process. Normal Go tests need no Docker daemon.
func TestPackagedValidator(t *testing.T) {
	path := os.Getenv("RFC_TESTS_SMOKE_REPORT")
	if path == "" {
		t.Skip("set RFC_TESTS_SMOKE_REPORT to a Compose JSON report")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var r verify.Report
	if err = json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if r.FailOn != "incomplete" || !r.Complete || r.ExitCode() != 1 || len(r.Scopes) != 15 {
		t.Fatalf("incomplete packaged run: %+v", r.Gaps)
	}
	checkPackagedSources(t, r)
	checkPackagedViolations(t, r)
	for _, id := range []string{"R6455-5.4-03.01", "R9113-6.3-01.01", "R9113-6.7-02.01", "R9114-6.2.1-01.02", "R9114-7.2.4-03.01"} {
		if !slices.ContainsFunc(r.Findings, func(f verify.Finding) bool { return f.Rule == id && f.Outcome == "pass" }) {
			t.Errorf("no passing control check for %s", id)
		}
	}
	checkAutobahnCases(t, r)
}

// RFC 9113 sections 6.2 and 8.3.1, RFC 9114 sections 4.3.1 and 7.2,
// and RFC 9204 sections 2.2.3 and 3.1.
// Check each observed response against the pinned samples.
func checkPackagedViolations(t *testing.T, r verify.Report) {
	t.Helper()
	const accepted = "HTTP 200 on the affected request stream"
	const reset = "Only a stream reset with QPACK_DECOMPRESSION_FAILED"
	type check struct{ rule, scenario string }
	want := map[check]string{
		{"R9110-5.6.1-01.01", "coding-leading-comma"}:   "501",
		{"R9110-5.6.1-01.01", "coding-trailing-comma"}:  "501",
		{"R9110-5.6.3-01.01", "chunk-extension-bws"}:    "400",
		{"R9113-6.2-02.01", "headers-padding"}:          "RST_STREAM PROTOCOL_ERROR",
		{"R9113-8.3.1-02.01", "path-space"}:             "200",
		{"R9114-4.3.1-01.01", "path-space"}:             "200",
		{"R9114-7.2.5-01.01", "client-push-promise"}:    accepted,
		{"R9114-7.2.7-01.01", "request-max-push-id"}:    accepted,
		{"R9114-7.2.3-01.01", "request-cancel-push"}:    accepted,
		{"R9204-2.2.3-01.01", "dynamic-index-at-count"}: reset,
		{"R9204-3.1-01.01", "invalid-static-index"}:     reset,
	}
	// RFC 9110 section 6.6.1. The clock-enabled Go origin omits
	// Date on these 400 responses before dispatch to a handler.
	for _, scenario := range []string{
		"invalid-target", "target-query-control", "initial-empty-line", "missing-host", "absolute-no-host",
		"absolute-duplicate-host", "absolute-invalid-host", "duplicate-host", "host-userinfo",
		"host-slash", "invalid-host", "space-before-colon", "missing-colon",
		"plus-length", "negative-length", "underscore-length", "invalid-length",
		"differing-lengths", "differing-length-list",
		"hex-length", "octal-length", "spaced-length", "formfeed-length", "minus-zero-length", "empty-length", "length-64-next",
		"coding-and-signed-length", "coding-and-invalid-length", "coding-vtab-and-length",
		"coding-formfeed-and-length", "coding-nul-and-length", "coding-space-before-colon",
		"host-list", "request-line-in-fields", "rejected-content",
	} {
		want[check{"R9110-6.6.1-01.01", scenario}] = "Status 400, Date present false"
	}
	for _, f := range r.Findings {
		if f.Outcome != "fail" {
			continue
		}
		key := check{f.Rule, f.Scenario}
		if expected, ok := want[key]; !ok || expected != f.Observed {
			t.Errorf("unexpected sample failure: %+v", f)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Errorf("missing sample failures: %v", want)
	}
}

func checkPackagedSources(t *testing.T, r verify.Report) {
	t.Helper()
	rules, err := os.ReadFile("../../RULES.md")
	if err != nil {
		t.Fatal(err)
	}
	checkSource := func(id, source string) {
		t.Helper()
		start := bytes.Index(rules, []byte("| "+id+" |"))
		if start >= 0 {
			line, _, _ := bytes.Cut(rules[start:], []byte("\n"))
			if source != "" && bytes.Contains(line, []byte("]("+source+")")) {
				return
			}
		}
		t.Errorf("wrong or missing source for %s: %s", id, source)
	}
	for _, g := range r.Gaps {
		checkSource(g.Rule, g.Source)
	}
	for _, f := range r.Findings {
		checkSource(f.Rule, f.Source)
	}
}

func checkAutobahnCases(t *testing.T, r verify.Report) {
	t.Helper()
	seen := map[string]bool{}
	frames := map[string][]string{}
	for _, f := range r.Findings {
		s := r.Scopes[f.Scope]
		if s.Category != "websocket" || f.Scenario != f.Case {
			continue
		}
		if f.Case == "6.2.3" && f.Outcome == "pass" {
			switch f.Rule {
			case "R6455-5.1-02.01":
				_, frame, _ := strings.Cut(f.Evidence[0], ", frame ")
				frames[s.Protocol] = append(frames[s.Protocol], frame)
			case "R6455-5.4-01.02":
				frames[s.Protocol] = append(frames[s.Protocol], "echo")
			}
		}
		if hasAutobahnResult(t, s.Protocol, f.Case, f.Evidence) {
			seen[s.Protocol+"/"+f.Case] = true
		}
	}
	checkPackagedCarriers(t, frames, seen)
}

func checkPackagedCarriers(t *testing.T, frames map[string][]string, seen map[string]bool) {
	t.Helper()
	for _, proto := range []string{"HTTP/1.1", "HTTP/2", "HTTP/3"} {
		want := []string{"1 opcode 1", "2 opcode 1", "3 opcode 1", "echo", "4 opcode 8"}
		if proto == "HTTP/1.1" {
			want = []string{"1 opcode 10", "2 opcode 1", "echo", "3 opcode 8"}
		}
		if !slices.Equal(frames[proto], want) {
			t.Errorf("%s case 6.2.3 received %v, want %v", proto, frames[proto], want)
		}
		for _, id := range []string{"6.2.3", "6.3.1", "6.3.2"} {
			if !seen[proto+"/"+id] {
				t.Errorf("missing upstream report for %s case %s", proto, id)
			}
		}
	}
}

func hasAutobahnResult(t *testing.T, protocol, id string, evidence []string) bool {
	t.Helper()
	found := false
	for _, e := range evidence {
		if !strings.HasPrefix(e, "Autobahn client ") {
			continue
		}
		var result struct{ ID, Behavior, BehaviorClose string }
		if err := json.Unmarshal([]byte(strings.TrimPrefix(e, "Autobahn client ")), &result); err != nil || result.ID != id || result.Behavior != "OK" || result.BehaviorClose != "OK" {
			t.Fatal(protocol, e)
		}
		found = true
	}
	return found
}

func TestPublishedRules(t *testing.T) {
	data, err := os.ReadFile("../../RULES.md")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for line := range strings.SplitSeq(string(data), "\n") {
		if !strings.HasPrefix(line, "| ") || strings.HasPrefix(line, "| # |") {
			continue
		}
		fields := strings.Split(line, " | ")
		if len(fields) != 7 || fields[0] != "| "+strconv.Itoa(len(seen)+1) {
			t.Fatal("invalid or out-of-sequence rule entry", line)
		}
		id := fields[1]
		if seen[id] || id == "" || !strings.Contains(fields[3], "](https://") || fields[4] == "" || fields[5] == "" {
			t.Error("duplicate or incomplete rule", id)
		}
		if strings.HasPrefix(id, "R") {
			checkRuleSection(t, id, fields[3])
		}
		checkRuleLabels(t, id, fields[2], fields[4])
		seen[id] = true
	}
	if !seen["R9112-6.3-07.04"] {
		t.Fatal("missing invalid length closure rule")
	}
}

func checkRuleLabels(t *testing.T, id, protocols, level string) {
	t.Helper()
	if rfctests.LookupRule(id).Coverage == "" {
		t.Errorf("%s has unknown coverage", id)
	}
	for protocol := range strings.SplitSeq(protocols, ", ") {
		if !slices.Contains([]string{"HTTP/1.1", "HTTP/2", "HTTP/3", "WebSocket", "SSE"}, protocol) {
			t.Errorf("%s has unknown protocol %q", id, protocol)
		}
	}
	if strings.HasPrefix(level, "Rule") {
		t.Errorf("%s has unclear level %q", id, level)
	}
}

func checkRuleSection(t *testing.T, id, sources string) {
	t.Helper()
	parts := strings.Split(id, "-")
	anchor := "section-"
	if strings.HasPrefix(parts[1], "B.") {
		anchor = "appendix-"
	}
	want := "](https://www.rfc-editor.org/rfc/rfc" + parts[0][1:] + ".html#" + anchor + parts[1] + ")"
	if !strings.HasSuffix(strings.Split(sources, ", ")[0], want) {
		t.Errorf("%s must cite its own section, got %s", id, sources)
	}
}

func TestWarningPolicy(t *testing.T) {
	t.Setenv("RFC_TESTS_FAIL_ON", "warning")
	t.Setenv("RFC_TESTS_FORMAT", "json")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("X-Example-Capacity", "exhausted")
		w.WriteHeader(429)
	}))
	defer server.Close()
	data := fmt.Sprintf(`{"revision":"origin-1","container":"origin","targetRevision":"sample","endpoints":[{"id":"clear","protocol":"HTTP/1.1","transport":"tcp","destination":"%s","authority":"app.example.test"}],"suites":{"sse":[{"endpoint":"clear","path":"/events","sample":"capacity"}]}}`, server.Listener.Addr())
	input := filepath.Join(t.TempDir(), "target.json")
	if err := os.WriteFile(input, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		flag string
		code int
	}{{"", 1}, {"warning", 1}, {"violation", 0}, {"incomplete", 0}, {"none", 0}} {
		args := []string{"verify", "--target", input}
		if tc.flag != "" {
			args = append(args, "--fail-on", tc.flag)
		}
		var out, diag bytes.Buffer
		got := run(t.Context(), args, &out, &diag)
		if got != tc.code || !strings.Contains(out.String(), `"outcome": "warning"`) {
			t.Errorf("%s got %d: %s", tc.flag, got, diag.String())
		}
	}
}

// The default text report counts the rules that need another target setting.
func TestMissingSettings(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	t.Setenv("RFC_TESTS_FAIL_ON", "")
	const note = "Rules not checked without these target settings · "
	for _, tc := range []struct{ target, want string }{
		{"http1-only", note + "uploadPath 23 · echoPath 28 · fieldPath 5 · uriPath 5 · alternateAuthority 2 · messagePath 1 · busyPath 1 · longestMethodBytes 1 · targetLimitBytes 1 · hasClock 3\n"},
		{"sse-only", note + "a capacity sample 1\n"},
		{"websocket-only", ""},
	} {
		for _, format := range []string{"text", "markdown"} {
			var out, diag bytes.Buffer
			args := []string{"verify", "--target", targetForServer(t, server, tc.target), "--timeout", "100ms", "--format", format}
			if run(t.Context(), args, &out, &diag) != 0 || !strings.Contains(out.String(), tc.want) || strings.Contains(out.String(), note) != (tc.want != "") {
				t.Errorf("%s %s\n%s%s", tc.target, format, out.String(), diag.String())
			}
		}
	}
}

func TestStarters(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	t.Setenv("RFC_TESTS_FORMAT", "json")
	t.Setenv("RFC_TESTS_FAIL_ON", "")
	for _, name := range []string{"http1", "http2", "http3", "websocket", "sse"} {
		var out, diag bytes.Buffer
		file := targetForServer(t, server, name+"-only")
		args := []string{"verify", "--target", file, "--timeout", "1ms"}
		if run(t.Context(), args, &out, &diag) != 0 {
			t.Errorf("%s: %s", name, diag.String())
			continue
		}
		var r verify.Report
		if err := json.Unmarshal(out.Bytes(), &r); err != nil || len(r.Scopes) != 1 || r.Scopes[0].Category != name {
			t.Error(name, "expected one scope")
		}
	}
}

func TestBlockedProtocolCoverage(t *testing.T) {
	for _, tc := range []struct {
		suite string
		rules []string
	}{
		{"http2", []string{"R9113-5.2.1-01.01", "R9113-6.9-01.01", "R7541-4.2-01.01"}},
		{"http3", []string{"R9114-6.2.1-03.01", "R9114-7.1-02.01", "R9114-5.2-06.02", "R9204-2.1.2-02.01", "R9000-4.5-03.01"}},
	} {
		var out, diag bytes.Buffer
		args := []string{"verify", "--target", "../../testdata/" + tc.suite + "-only.json", "--format", "json", "--fail-on", "none"}
		if run(t.Context(), args, &out, &diag) != 0 {
			t.Fatal(diag.String())
		}
		var report verify.Report
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		blocked := blockedRules(report)
		for _, id := range tc.rules {
			if !blocked[id] {
				t.Errorf("%s missing blocked rule %s", tc.suite, id)
			}
		}
	}
}

func blockedRules(report verify.Report) map[string]bool {
	blocked := map[string]bool{}
	for _, g := range report.Gaps {
		if g.State == "blocked" && g.Coverage != "gap" && strings.HasPrefix(g.Source, "https://www.rfc-editor.org/rfc/") {
			blocked[g.Rule] = true
		}
	}
	return blocked
}

func TestWaitForOrigin(t *testing.T) {
	t.Setenv("RFC_TESTS_FORMAT", "json")
	t.Setenv("RFC_TESTS_FAIL_ON", "incomplete")
	var ready atomic.Bool
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if !ready.Swap(true) {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		writeBody(t, w, "data: ready\n\n")
	}))
	defer s.Close()
	input := targetForServer(t, s, "sse-only")
	var out, diag bytes.Buffer
	if code := run(t.Context(), []string{"verify", "--target", input, "--wait", "2s"}, &out, &diag); code != 0 || !strings.Contains(out.String(), `"gate": "ready"`) {
		t.Fatal(code, diag.String())
	}
}

func TestMarkdownLinksCoverageGaps(t *testing.T) {
	// The starter has no CA here. Compact output groups blocked work
	// by scope. Verbose output links each blocked rule.
	for _, verbose := range []bool{false, true} {
		var out, diag bytes.Buffer
		args := []string{"verify", "--target", "../../testdata/http2-only.json", "--format", "markdown", "--fail-on", "none"}
		if verbose {
			args = append(args, "--verbose")
		}
		if code := run(t.Context(), args, &out, &diag); code != 0 {
			t.Fatal(code, diag.String())
		}
		if !strings.Contains(out.String(), "| [HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html) |") {
			t.Errorf("summary lacks the HTTP/2 specification (verbose=%t)", verbose)
		}
		if verbose && !strings.Contains(out.String(), "[R9113-6.7-02.01](https://www.rfc-editor.org/rfc/rfc9113.html#section-6.7)") {
			t.Errorf("missing link to the HTTP/2 PING requirement (verbose=%t)", verbose)
		}
		if strings.Contains(out.String(), "\n- R9") {
			t.Errorf("unlinked RFC rule (verbose=%t)", verbose)
		}
	}
}

func TestRuleSourcesInAllReports(t *testing.T) {
	// The absent CA blocks HTTP/3 before any connection.
	checkGapSources(t, "../../testdata/http3-only.json", "R9114-6.2.1-01.02", "https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1", "")
}

func TestRelatedRuleSources(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeBody(t, w, "0123456789")
	}))
	defer server.Close()
	input := targetForServer(t, server, "http1-only")
	// A full response makes the single-part 206 rule inapplicable.
	checkGapSources(t, input, "R9110-15.3.7.1-01.01", "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.7.1", "https://www.rfc-editor.org/rfc/rfc9110.html#section-14.2")
}

func checkGapSources(t *testing.T, input, id, source, related string) {
	t.Helper()
	for _, format := range []string{"json", "csv", "markdown", "text"} {
		t.Run(format, func(t *testing.T) {
			var out, diag bytes.Buffer
			if run(t.Context(), []string{"verify", "--target", input, "--format", format, "--fail-on", "none", "--verbose"}, &out, &diag) != 0 {
				t.Fatal(diag.String())
			}
			var found bool
			switch format {
			case "json":
				found = hasJSONSource(t, out.Bytes(), id, source, related)
			case "csv":
				found = hasCSVSource(t, &out, id, source, related)
			default:
				found = hasReadableSource(out.String(), format, id, source, related)
			}
			if !found {
				t.Errorf("wrong or missing sources for %s", id)
			}
		})
	}
}

func hasJSONSource(t *testing.T, data []byte, id, source, related string) bool {
	t.Helper()
	var report verify.Report
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	for _, g := range report.Gaps {
		if g.Rule == id && g.Source == source && (related == "" || slices.Contains(g.RelatedSources, related)) {
			return true
		}
	}
	return false
}

func hasCSVSource(t *testing.T, out *bytes.Buffer, id, source, related string) bool {
	t.Helper()
	rows, err := csv.NewReader(out).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("empty CSV report")
	}
	ruleCol, sourceCol, relatedCol := slices.Index(rows[0], "rule"), slices.Index(rows[0], "source"), slices.Index(rows[0], "relatedSources")
	if ruleCol < 0 || sourceCol < 0 || relatedCol < 0 {
		t.Fatal("missing rule or source column")
	}
	for _, row := range rows[1:] {
		if row[ruleCol] == id && row[sourceCol] == source && row[relatedCol] == related {
			return true
		}
	}
	return false
}

func hasReadableSource(body, format, id, source, related string) bool {
	label := id
	if format == "markdown" {
		label = "- [" + id + "](" + source + ")"
	}
	for entry := range strings.SplitSeq(body, "\n\n") {
		if strings.HasPrefix(entry, label) && strings.Contains(entry, source) && strings.Contains(entry, related) {
			return true
		}
	}
	return false
}

func TestMissingSettingsCountScopes(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	// The combined target declares a finite sample on each of three endpoints.
	input := targetForServer(t, server, "target")
	for _, format := range []string{"text", "markdown"} {
		var out, diag bytes.Buffer
		args := []string{"verify", "--target", input, "--only", "sse", "--format", format, "--fail-on", "none", "--timeout", "100ms"}
		if run(t.Context(), args, &out, &diag) != 0 || !strings.Contains(out.String(), "a capacity sample 3") {
			t.Errorf("%s: %s%s", format, out.String(), diag.String())
		}
	}
}

func TestMissingEchoCoverage(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	for _, format := range []string{"text", "markdown"} {
		var out, diag bytes.Buffer
		args := []string{"verify", "--target", targetForServer(t, server, "http1-only"), "--format", format, "--fail-on", "none"}
		if run(t.Context(), args, &out, &diag) != 0 {
			t.Fatal(diag.String())
		}
		for _, want := range []string{"Request framing not checked", "R9112-6.3-03.01", "R9112-7.1-03.02", "rfc9112.html#section-6.3", "rfc9112.html#section-7.1"} {
			if strings.Count(out.String(), want) != 1 {
				t.Errorf("%s: expected one mention of %s", format, want)
			}
		}
	}
}

func TestPackagedHeaders(t *testing.T) {
	path := os.Getenv("RFC_TESTS_HEADER_REPORT")
	if path == "" {
		t.Skip("set RFC_TESTS_HEADER_REPORT to a Compose header report")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var r verify.Report
	if err = json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if !r.Complete || len(r.Scopes) != 23 {
		t.Fatalf("complete %t, scopes %d", r.Complete, len(r.Scopes))
	}
	checkPackagedSources(t, r)
	passes := map[string]int{}
	for _, f := range r.Findings {
		if f.Outcome == "fail" && r.Scopes[f.Scope].Mode != "http" {
			t.Errorf("unexpected failure %s in %s", f.Rule, f.Scenario)
		}
		if f.Outcome == "pass" {
			passes[f.Scenario]++
		}
	}
	for name, count := range map[string]int{"split-cookie": 2, "upload-media-case": 3, "large-field": 3, "many-fields": 3} {
		if passes[name] < count {
			t.Errorf("%s passed %d checks, want at least %d", name, passes[name], count)
		}
	}
}
