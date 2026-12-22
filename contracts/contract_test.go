// Offline checks for the draft contract. No network, server or suite dependency.
package contracts

import (
	"bytes"
	"encoding/hex"
	"encoding/json"

	"os"
	"path/filepath"
	"slices"
	"testing"
	"unicode/utf8"
)

func load[T any](t *testing.T, name string) T {
	t.Helper()
	buf, err := os.ReadFile(filepath.Join("..", "testdata", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var value T
	if err = json.Unmarshal(buf, &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func selected(x Target, filter []string) ([]string, error) {
	jobs, err := x.Select(filter)
	var result []string
	for _, job := range jobs {
		result = append(result, job.Category)
	}
	return result, err
}

func TestSelections(t *testing.T) {
	example := load[Target](t, "target")
	names := []string{"http1", "http2", "http3", "websocket", "sse"}
	for mask := 0; mask < 1<<len(names); mask++ {
		filter := []string{}
		for bit, name := range names {
			if mask&(1<<bit) != 0 {
				filter = append(filter, name)
			}
		}
		got, err := selected(example, filter)
		if err != nil || !slices.Equal(got, filter) {
			t.Fatalf("filter %v gave %v (%v)", filter, got, err)
		}
	}
	for _, name := range names {
		single := example
		single.Suites = map[string][]Fixture{name: example.Suites[name]}
		got, err := selected(single, nil)
		if err != nil || !slices.Equal(got, []string{name}) {
			t.Fatalf("%s gave %v (%v)", name, got, err)
		}
	}
	if got, err := selected(Target{}, nil); err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
}
func TestReferences(t *testing.T) {
	for name, edit := range map[string]func(*Target){
		"duplicate binding": func(x *Target) { x.Endpoints = append(x.Endpoints, x.Endpoints[0]) },
		"missing binding":   func(x *Target) { x.Suites["sse"][0].Endpoint = "absent" },
		"wrong version":     func(x *Target) { x.Suites["http2"][0].Endpoint = "clear" },
		"wrong handshake":   func(x *Target) { x.Suites["websocket"][0].Mode = "extended-connect" },
		"duplicate route":   func(x *Target) { x.Suites["sse"] = append(x.Suites["sse"], x.Suites["sse"][0]) },
	} {
		x := load[Target](t, "target")
		edit(&x)
		if _, err := selected(x, nil); err == nil {
			t.Error("accepted", name)
		}
	}
}

// Check encoding and event boundaries only. Input is already HTTP-decoded.
func inspect(chunks [][]byte, end string) string {
	var pending []byte
	first, cr, line, atBoundary := true, false, false, true
	for _, chunk := range chunks {
		pending = append(pending, chunk...)
		for utf8.FullRune(pending) {
			r, n := utf8.DecodeRune(pending)
			if r == utf8.RuneError && n == 1 {
				return "SSE-04"
			}
			pending = pending[n:]
			if first {
				first = false
				if r == '\uFEFF' {
					continue
				}
			}
			if cr && r == '\n' {
				cr = false
				continue
			}
			cr = r == '\r'
			if cr || r == '\n' {
				atBoundary = !line
				line = false
			} else {
				line = true
				atBoundary = false
			}
		}
	}
	if end != "clean" {
		return "inconclusive"
	}
	if len(pending) > 0 {
		return "SSE-04"
	}
	if !atBoundary {
		return "SSE-06"
	}
	return "valid"
}
func TestStreamFixtures(t *testing.T) {
	type vector struct {
		ID, End, Expected string
		ReadsHex          []string
	}
	vectors := load[struct{ Cases []vector }](t, "sse-vectors").Cases
	if len(vectors) == 0 {
		t.Fatal("empty fixture set")
	}
	checks := 0
	for _, v := range vectors {
		var chunks [][]byte
		for _, h := range v.ReadsHex {
			b, err := hex.DecodeString(h)
			if err != nil {
				t.Fatal(err)
			}
			chunks = append(chunks, b)
		}
		check := func(ch [][]byte) {
			checks++
			if got := inspect(ch, v.End); got != v.Expected {
				t.Fatalf("%s (%x) got %s, want %s", v.ID, ch, got, v.Expected)
			}
		}
		check(chunks)
		raw := bytes.Join(chunks, nil)
		for i := 0; i <= len(raw); i++ {
			check([][]byte{raw[:i], raw[i:]})
		}
	}
	t.Logf("%d stream examples, %d read layouts", len(vectors), checks)
}
