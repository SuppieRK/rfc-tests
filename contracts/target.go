// Package contracts owns the JSON contracts and deterministic scope selection.
package contracts

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	schema "github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed target.schema.json
var targetSchema []byte

//go:embed report.schema.json
var reportSchema []byte

func validator(name string, src []byte) func() (*schema.Schema, error) {
	return sync.OnceValues(func() (*schema.Schema, error) {
		doc, err := schema.UnmarshalJSON(bytes.NewReader(src))
		if err != nil {
			return nil, err
		}
		c := schema.NewCompiler()
		if err = c.AddResource(name, doc); err != nil {
			return nil, err
		}
		return c.Compile(name)
	})
}

var targetValidator = validator("target.json", targetSchema)
var reportValidator = validator("report.json", reportSchema)

func validate(data []byte, get func() (*schema.Schema, error)) error {
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	v, err := get()
	if err != nil {
		return err
	}
	return v.Validate(value)
}

func ValidateReport(data []byte) error { return validate(data, reportValidator) }

var categories = []string{"http1", "http2", "http3", "websocket", "sse"}

type Binding struct{ ID, Protocol, Transport, Destination, Authority, ServerName, Trust, ALPN string }
type Fixture struct {
	UploadPath, CookiePath                                                                                             string
	SamplePaths                                                                                                        []string
	HasClock                                                                                                           *bool
	NonPersistent                                                                                                      bool
	LongestMethodBytes, TargetLimitBytes                                                                               int
	Endpoint, Path, EchoPath, FieldPath, BusyPath, MessagePath, URIPath, AlternateAuthority, IdentityHex, Mode, Sample string
}
type Target struct {
	Container, TargetRevision string
	Endpoints                 []Binding
	Suites                    map[string][]Fixture
}
type Job struct {
	Category string
	Binding  Binding
	Fixture  Fixture
}

func Parse(data []byte) (Target, error) {
	var t Target
	if err := validate(data, targetValidator); err != nil {
		return t, err
	}
	err := json.Unmarshal(data, &t)
	return t, err
}

var trustName = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

func validBinding(e Binding, container string) error {
	host, port, err := net.SplitHostPort(e.Destination)
	n, conv := strconv.ParseUint(port, 10, 16)
	if err != nil || conv != nil || n == 0 || host == "" {
		return fmt.Errorf("invalid destination %q", e.Destination)
	}
	if host != container && host != "localhost" && !net.ParseIP(host).IsLoopback() {
		return errors.New("destination must name the supplied container or loopback")
	}
	u, err := url.Parse("//" + e.Authority)
	if err != nil || u.Hostname() == "" || u.Host != e.Authority || strings.ContainsAny(e.Authority, " \t\r\n\\/?#@") {
		return errors.New("invalid HTTP authority")
	}
	if e.Trust != "" && !trustName.MatchString(e.Trust) {
		return errors.New("invalid trust name")
	}
	return nil
}

func (t Target) bindingsByID() (map[string]Binding, error) {
	ids := map[string]Binding{}
	for _, e := range t.Endpoints {
		if _, ok := ids[e.ID]; ok {
			return nil, fmt.Errorf("duplicate endpoint %q", e.ID)
		}
		if err := validBinding(e, t.Container); err != nil {
			return nil, fmt.Errorf("endpoint %s: %w", e.ID, err)
		}
		ids[e.ID] = e
	}
	return ids, nil
}

func validOriginPath(path string) bool {
	_, err := url.ParseRequestURI(path)
	return err == nil && strings.IndexFunc(path, func(c rune) bool { return c < 33 || c > 126 }) < 0
}

func validFixture(category string, f Fixture, b Binding, container string) error {
	versions := map[string]string{"http1": "HTTP/1.1", "http2": "HTTP/2", "http3": "HTTP/3"}
	if want := versions[category]; want != "" && want != b.Protocol {
		return fmt.Errorf("%s on %s", category, b.Protocol)
	}
	if category == "websocket" && (f.Mode == "upgrade") != (b.Protocol == "HTTP/1.1") {
		return fmt.Errorf("incompatible WebSocket opening on %s", b.ID)
	}
	for _, path := range append([]string{f.Path, f.EchoPath, f.FieldPath, f.BusyPath, f.MessagePath, f.URIPath, f.UploadPath, f.CookiePath}, f.SamplePaths...) {
		if path == "" {
			continue
		}
		if !validOriginPath(path) {
			return fmt.Errorf("invalid origin path %q", path)
		}
	}
	if f.AlternateAuthority != "" {
		alt := b
		alt.Authority = f.AlternateAuthority
		if err := validBinding(alt, container); err != nil || strings.EqualFold(alt.Authority, b.Authority) {
			return errors.New("alternateAuthority must be a distinct HTTP authority")
		}
	}
	return nil
}

type fixtureKey struct{ endpoint, path, mode, sample, alternate string }

func (f Fixture) key() fixtureKey {
	k := fixtureKey{endpoint: f.Endpoint, path: f.Path, mode: f.Mode, sample: f.Sample}
	if f.Mode == "alternate" {
		k.alternate = f.AlternateAuthority
	}
	return k
}
func appendFixtureJobs(jobs []Job, job Job, seen map[fixtureKey]bool) []Job {
	jobs = append(jobs, job)
	f := job.Fixture
	extras := []Fixture{
		{Endpoint: f.Endpoint, Path: f.UploadPath, UploadPath: f.UploadPath, Mode: "upload"},
		{Endpoint: f.Endpoint, Path: f.CookiePath, Mode: "cookie"},
		{Endpoint: f.Endpoint, Path: f.EchoPath, Mode: "echo"},
		{Endpoint: f.Endpoint, Path: f.FieldPath, Mode: "field"},
		{Endpoint: f.Endpoint, Path: f.BusyPath, Mode: "busy"},
		{Endpoint: f.Endpoint, Path: f.MessagePath, Mode: "message"},
		{Endpoint: f.Endpoint, Path: f.URIPath, Mode: "uri"},
	}
	if f.AlternateAuthority != "" {
		extras = append(extras, Fixture{Endpoint: f.Endpoint, Path: f.URIPath, Mode: "alternate", AlternateAuthority: f.AlternateAuthority})
	}
	for _, path := range f.SamplePaths {
		extras = append(extras, Fixture{Endpoint: f.Endpoint, Path: path, Mode: "sample", HasClock: f.HasClock})
	}
	for _, extra := range extras {
		if extra.Path != "" && !seen[extra.key()] {
			jobs = append(jobs, Job{Category: job.Category, Binding: job.Binding, Fixture: extra})
			seen[extra.key()] = true
		}
	}
	return jobs
}

// Select validates all references before returning work. nil means all declared
// suites. An explicit empty filter schedules nothing.
func (t Target) Select(filter []string) ([]Job, error) {
	ids, err := t.bindingsByID()
	if err != nil {
		return nil, err
	}
	for _, category := range filter {
		if !slices.Contains(categories, category) {
			return nil, fmt.Errorf("unknown suite %q", category)
		}
	}
	var jobs []Job
	for _, category := range categories {
		selected := filter == nil || slices.Contains(filter, category)
		suite, err := t.suiteJobs(category, ids, selected)
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, suite...)
	}
	return jobs, nil
}

func (t Target) suiteJobs(category string, ids map[string]Binding, selected bool) ([]Job, error) {
	var jobs []Job
	seen := map[fixtureKey]bool{}
	for _, f := range t.Suites[category] {
		b, ok := ids[f.Endpoint]
		if !ok {
			return nil, fmt.Errorf("missing endpoint %q", f.Endpoint)
		}
		if err := validFixture(category, f, b, t.Container); err != nil {
			return nil, err
		}
		key := f.key()
		if seen[key] {
			return nil, fmt.Errorf("duplicate %s fixture %q", category, f.Path)
		}
		seen[key] = true
		if selected {
			jobs = appendFixtureJobs(jobs, Job{Category: category, Binding: b, Fixture: f}, seen)
		}
	}
	return jobs, nil
}
