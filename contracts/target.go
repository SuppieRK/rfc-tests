// Package contracts owns the JSON contracts and deterministic scope selection.
package contracts

import (
	"bytes"
	_ "embed"
	"encoding/json"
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
		return fmt.Errorf("destination must name the supplied container or loopback")
	}
	u, err := url.Parse("http://" + e.Authority)
	if err != nil || u.Hostname() == "" || u.Host != e.Authority || strings.ContainsAny(e.Authority, " \t\r\n\\/?#@") {
		return fmt.Errorf("invalid HTTP authority")
	}
	if e.Trust != "" && !trustName.MatchString(e.Trust) {
		return fmt.Errorf("invalid trust name")
	}
	return nil
}

// Select validates all references before returning work. nil means all declared
// suites. An explicit empty filter schedules nothing.
func (t Target) Select(filter []string) ([]Job, error) {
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
	for _, k := range filter {
		if !slices.Contains(categories, k) {
			return nil, fmt.Errorf("unknown suite %q", k)
		}
	}
	versions := map[string]string{"http1": "HTTP/1.1", "http2": "HTTP/2", "http3": "HTTP/3"}
	var jobs []Job
	for _, k := range categories {
		seen := map[Fixture]bool{}
		for _, f := range t.Suites[k] {
			b, ok := ids[f.Endpoint]
			if !ok {
				return nil, fmt.Errorf("missing endpoint %q", f.Endpoint)
			}
			if want := versions[k]; want != "" && want != b.Protocol {
				return nil, fmt.Errorf("%s on %s", k, b.Protocol)
			}
			if k == "websocket" && (f.Mode == "upgrade") != (b.Protocol == "HTTP/1.1") {
				return nil, fmt.Errorf("incompatible WebSocket opening on %s", b.ID)
			}
			for _, path := range []string{f.Path, f.EchoPath, f.FieldPath, f.BusyPath, f.MessagePath, f.URIPath} {
				if path == "" {
					continue
				}
				if _, err := url.ParseRequestURI(path); err != nil || strings.IndexFunc(path, func(c rune) bool { return c < 33 || c > 126 }) >= 0 {
					return nil, fmt.Errorf("invalid origin path %q", path)
				}
			}
			if f.AlternateAuthority != "" {
				alt := b
				alt.Authority = f.AlternateAuthority
				if err := validBinding(alt, t.Container); err != nil || strings.EqualFold(alt.Authority, b.Authority) {
					return nil, fmt.Errorf("alternateAuthority must be a distinct HTTP authority")
				}
			}
			key := Fixture{Endpoint: f.Endpoint, Path: f.Path, Mode: f.Mode, Sample: f.Sample}
			if seen[key] {
				return nil, fmt.Errorf("duplicate %s fixture %q", k, f.Path)
			}
			seen[key] = true
			if filter != nil && !slices.Contains(filter, k) {
				continue
			}
			jobs = append(jobs, Job{Category: k, Binding: b, Fixture: f})
			for _, extra := range []Fixture{
				{Endpoint: f.Endpoint, Path: f.EchoPath, Mode: "echo"},
				{Endpoint: f.Endpoint, Path: f.FieldPath, Mode: "field"},
				{Endpoint: f.Endpoint, Path: f.BusyPath, Mode: "busy"},
				{Endpoint: f.Endpoint, Path: f.MessagePath, Mode: "message"},
				{Endpoint: f.Endpoint, Path: f.URIPath, Mode: "uri"},
				{Endpoint: f.Endpoint, Path: f.URIPath, Mode: "alternate", AlternateAuthority: f.AlternateAuthority},
			} {
				if extra.Mode == "alternate" && extra.AlternateAuthority == "" {
					continue
				}
				if extra.Path != "" && !seen[extra] {
					jobs = append(jobs, Job{Category: k, Binding: b, Fixture: extra})
					seen[extra] = true
				}
			}
		}
	}
	return jobs, nil
}
