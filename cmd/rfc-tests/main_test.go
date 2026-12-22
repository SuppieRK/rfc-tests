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
