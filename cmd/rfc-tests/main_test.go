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
	"strings"
	"testing"

	"github.com/SuppieRK/rfc-tests/internal/verify"
)

func TestVerifyCommand(t *testing.T) {
	t.Setenv("RFC_TESTS_FORMAT", "")
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == "*" {
			w.WriteHeader(304)
			return
		}

		if r.Method == "HEAD" {
			w.Header().Set("Content-Length", "9")
			return
		}
		fmt.Fprint(w, "0123456789")
	}))
	defer s.Close()
	dir := t.TempDir()
	input := filepath.Join(dir, "target.json")
	result := filepath.Join(dir, "report.json")
	sample, err := os.ReadFile("../../testdata/http1-only.json")
	if err != nil {
		t.Fatal(err)
	}
	sample = bytes.ReplaceAll(sample, []byte("origin:8080"), []byte(s.Listener.Addr().String()))
	if err = os.WriteFile(input, sample, 0600); err != nil {
		t.Fatal(err)
	}
	blocked := filepath.Join(dir, "ws.json")
	all, err := os.ReadFile("../../testdata/target.json")
	if err != nil {
		t.Fatal(err)
	}
	all = bytes.ReplaceAll(all, []byte("origin:8080"), []byte(s.Listener.Addr().String()))
	all = bytes.ReplaceAll(all, []byte("origin:8443"), []byte(s.Listener.Addr().String()))
	if err = os.WriteFile(blocked, all, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, file string
		flags      []string
		code       int
	}{
		{"violation", input, []string{"--report", result}, 1},
		{"omitted", input, []string{"--only", "sse"}, 0},
		{"empty filter", input, []string{"--only="}, 0},
		{"blocked", blocked, []string{"--only", "websocket"}, 2},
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
				if diagnostics.Len() == 0 || out.Len() != 0 {
					t.Fatal("missing error or polluted stdout")
				}
				return
			}
			raw := out.Bytes()
			if tc.name == "violation" {
				if out.Len() != 0 {
					t.Fatal("unexpected stdout")
				}
				raw, err = os.ReadFile(result)
				if err != nil {
					t.Fatal(err)
				}
			}
			var r verify.Report
			if err := json.Unmarshal(raw, &r); err != nil {
				t.Fatal(err)
			}
			if r.Synthetic || r.ExitCode() != tc.code {
				t.Fatal(r)
			}
			if tc.code == 0 && (r.Selection != "empty" || len(r.Scopes) != 0) {
				t.Fatal(r)
			}
			if tc.code == 1 && (r.Violations["RFC"] != 1 || len(r.Findings) < 3) {
				t.Fatal(r)
			}
			if tc.code == 2 && (len(r.Findings) > 0 || len(r.Scopes) != 3 || r.Scopes[0].Gate != "blocked") {
				t.Fatal(r)
			}
		})
	}
}

func TestOutputFormats(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "HEAD" {
			w.Header().Set("Content-Length", "9")
			return
		}
		fmt.Fprint(w, "0123456789")
	}))
	defer server.Close()
	data, err := os.ReadFile("../../testdata/http1-only.json")
	if err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(t.TempDir(), "target.json")
	data = bytes.ReplaceAll(data, []byte("origin:8080"), []byte(server.Listener.Addr().String()))
	if err = os.WriteFile(input, data, 0600); err != nil {
		t.Fatal(err)
	}
	// An explicit CLI choice wins over the Docker environment.
	t.Setenv("RFC_TESTS_FORMAT", "text")
	for _, format := range []string{"json", "csv", "markdown", "text"} {
		t.Run(format, func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			exit := run(context.Background(), []string{"verify", "--target", input, "--format", format}, &out, &diagnostics)
			if exit != 1 || diagnostics.Len() != 0 {
				t.Fatalf("exit %d %s", exit, diagnostics.String())
			}
			for _, needle := range []string{"R9110-8.6-03.02", "R9112-3.2-04.01", "R9112-2.2-05.01", "warning", "fail", "ready", "inventoryComplete"} {
				if !strings.Contains(strings.ReplaceAll(strings.ToLower(out.String()), " ", ""), strings.ToLower(needle)) {
					t.Errorf("missing %s", needle)
				}
			}
			switch format {
			case "csv":
				rec, err := csv.NewReader(&out).ReadAll()
				if err != nil || len(rec) < 3 || rec[0][19] != "rule" {
					t.Fatalf("invalid CSV %v", err)
				}
			case "json":
				if !json.Valid(out.Bytes()) {
					t.Fatal("invalid JSON")
				}
			case "markdown":
				if !strings.HasPrefix(out.String(), "# HTTP") {
					t.Fatal("missing heading")
				}
			case "text":
				if !strings.HasPrefix(out.String(), "HTTP") {
					t.Fatal("missing title")
				}
			}
		})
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
	data, err := os.ReadFile("../../testdata/http1-only.json")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	input := filepath.Join(dir, "target.json")
	data = bytes.ReplaceAll(data, []byte("origin:8080"), []byte(server.Listener.Addr().String()))
	if err = os.WriteFile(input, data, 0600); err != nil {
		t.Fatal(err)
	}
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
	if !r.Complete || r.ExitCode() != 0 || len(r.Scopes) != 15 {
		t.Fatalf("incomplete packaged run: %+v", r.Gaps)
	}
	rules, err := os.ReadFile("../../RULES.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range r.Gaps {
		if !bytes.Contains(rules, []byte("| "+g.Rule+" |")) {
			t.Errorf("undocumented gap %s", g.Rule)
		}
	}
	seen := map[string]bool{}
	for _, f := range r.Findings {
		if !bytes.Contains(rules, []byte("| "+f.Rule+" |")) || !bytes.Contains(rules, []byte("]("+f.Source+")")) {
			t.Errorf("undocumented finding %s %s", f.Rule, f.Source)
		}
		s := r.Scopes[f.Scope]
		if s.Category != "websocket" || f.Scenario != f.Case {
			continue
		}
		for _, e := range f.Evidence {
			if !strings.HasPrefix(e, "Autobahn client ") {
				continue
			}
			var result struct{ ID, Behavior, BehaviorClose string }
			if err = json.Unmarshal([]byte(strings.TrimPrefix(e, "Autobahn client ")), &result); err != nil || result.ID != f.Case || result.Behavior != "OK" || result.BehaviorClose != "OK" {
				t.Fatal(s.Protocol, e)
			}
			seen[s.Protocol+"/"+f.Case] = true
		}
	}
	for _, proto := range []string{"HTTP/1.1", "HTTP/2", "HTTP/3"} {
		for _, id := range []string{"6.2.3", "6.3.1", "6.3.2"} {
			if !seen[proto+"/"+id] {
				t.Errorf("missing upstream report for %s case %s", proto, id)
			}
		}
	}
}
func TestPublishedRules(t *testing.T) {
	data, err := os.ReadFile("../../RULES.md")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "| R") && !strings.HasPrefix(line, "| SSE-") {
			continue
		}
		if strings.HasPrefix(line, "| Rule |") {
			continue
		}
		fields := strings.Split(line, " | ")
		if len(fields) != 5 {
			t.Fatal("invalid rule entry", line)
		}
		id := strings.TrimPrefix(fields[0], "| ")
		if seen[id] || !strings.Contains(fields[1], "](https://") || fields[2] == "" || fields[3] == "" {
			t.Error("duplicate or incomplete rule", id)
		}
		seen[id] = true
	}
	if !bytes.Contains(data, []byte("R9112-6.3-07.04")) {
		t.Fatal("missing invalid length closure rule")
	}
}
