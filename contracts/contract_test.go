// Offline checks for the draft contract. No network, server or suite dependency.
package contracts

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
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
	counts := map[string]int{"http1": 7, "http2": 1, "http3": 1, "websocket": 3, "sse": 3}
	for mask := 0; mask < 1<<len(names); mask++ {
		filter := []string{}
		var want []string
		for bit, name := range names {
			if mask&(1<<bit) != 0 {
				filter = append(filter, name)
				want = append(want, slices.Repeat([]string{name}, counts[name])...)
			}
		}
		got, err := selected(example, filter)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("filter %v gave %v (%v)", filter, got, err)
		}
	}
	for _, name := range names {
		single := example
		single.Suites = map[string][]Fixture{name: example.Suites[name]}
		got, err := selected(single, nil)
		if err != nil || !slices.Equal(got, slices.Repeat([]string{name}, counts[name])) {
			t.Fatalf("%s gave %v (%v)", name, got, err)
		}
	}
	if got, err := selected(Target{}, nil); err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
}
func TestReferences(t *testing.T) {
	for name, edit := range map[string]func(*Target){
		"duplicate file with different authority": func(x *Target) {
			f := x.Suites["http1"][0]
			f.AlternateAuthority = "new.example.test"
			x.Suites["http1"] = append(x.Suites["http1"], f)
		},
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

func TestHeaderRoutes(t *testing.T) {
	data, err := os.ReadFile("../testdata/target.json")
	if err != nil {
		t.Fatal(err)
	}
	var target map[string]any
	if err = json.Unmarshal(data, &target); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"http1", "http2", "http3"} {
		f := target["suites"].(map[string]any)[name].([]any)[0].(map[string]any)
		f["samplePaths"] = []string{"/down", "/moved"}
		f["uploadPath"] = "/upload"
		if name != "http1" {
			f["cookiePath"] = "/cookie"
			f["fieldPath"] = "/field"
		}
	}
	blob, _ := json.Marshal(target)
	x, err := Parse(blob)
	if err != nil {
		t.Fatal(err)
	}
	jobs, err := x.Select([]string{"http2", "http3"})
	if err != nil || len(jobs) != 12 {
		t.Fatalf("%d jobs: %v", len(jobs), err)
	}
}
