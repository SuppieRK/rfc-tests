package verify

import (
	"cmp"
	"context"
	"fmt"
	"strings"

	"github.com/SuppieRK/rfc-tests/contracts"
)

// Readiness identifies the public fixture. It never writes findings.
func (opt Options) readiness(ctx context.Context, j contracts.Job) Scope {
	s := Scope{Category: j.Category, Endpoint: j.Binding.ID, Path: j.Fixture.Path,
		Mode: cmp.Or(j.Fixture.Mode, j.Fixture.Sample, "http"), Protocol: j.Binding.Protocol,
		Gate: "blocked", Evidence: []string{}}
	switch {
	case j.Category != "http1":
		s.Reason = j.Category + " adapter not implemented in " + inventoryRevision
	case j.Fixture.Mode == "busy":
		x := opt.observe(ctx, j, requestLine(j, "GET", j.Fixture.Path, ""), false)
		s.Reason = "Simulated busy response unavailable"
		if x.version == "HTTP/1.1" {
			s.Observed = &x.version
			if x.code == 503 {
				s.Gate = "ready"
				s.Reason = "Simulated 503 available"
				s.Evidence = []string{"GET " + j.Fixture.Path + " 503"}
			}
		}
	case j.Fixture.Mode == "alternate":
		scheme, path := uriTarget(j)
		s.Gate = "ready"
		s.Reason = "Distinct public authority controls available"
		for _, host := range []string{j.Binding.Authority, j.Fixture.AlternateAuthority} {
			alt := j
			alt.Binding.Authority = host
			x := opt.observe(ctx, j, requestLine(alt, "GET", path, ""), false)
			if x.version == "HTTP/1.1" {
				s.Observed = &x.version
			}
			u, ok := x.selfLink()
			if !ok || !strings.EqualFold(u.Host, host) || u.Scheme != scheme || u.RequestURI() != path {
				s.Gate = "blocked"
				s.Reason = "No distinct self link for " + host
				break
			}
			s.Evidence = append(s.Evidence, "GET "+u.String())
		}
	case j.Fixture.Mode == "uri":
		x := opt.observe(ctx, j, requestLine(j, "GET", j.Fixture.Path, ""), false)
		if x.version == "HTTP/1.1" {
			s.Observed = &x.version
		}
		s.Reason = "Expected a public absolute self link"
		if _, ok := x.selfLink(); ok {
			s.Gate = "ready"
			s.Reason = "Public self link available"
			s.Evidence = []string{"GET " + j.Fixture.Path}
		}
	case j.Fixture.Mode != "":
		var x observation
		want := "normal"
		switch j.Fixture.Mode {
		case "field":
			x = opt.observe(ctx, j, requestLine(j, "GET", j.Fixture.Path, "X-Example: normal\r\n"), false)
		case "message":
			x = opt.enclosedField(ctx, j, "normal")
		case "echo":
			want = "test"
			x = opt.observe(ctx, j, requestLine(j, "POST", j.Fixture.Path, "Content-Length: 4\r\n")+want, false)
		}
		if x.version == "HTTP/1.1" {
			s.Observed = &x.version
		}
		s.Reason = "Expected public " + s.Mode + " control unavailable"
		if x.echoes(want) {
			s.Gate = "ready"
			s.Reason = "Public " + s.Mode + " control matched"
			s.Evidence = []string{"Control bytes from " + s.Path}
		}
	default:
		res, err := opt.baseline(ctx, j)
		if res.version == "HTTP/1.1" {
			s.Observed = &res.version
		}
		if res.code != 0 {
			s.Evidence = append(s.Evidence, fmt.Sprintf("GET %s %d", res.version, res.code))
		}
		if err != nil {
			s.Reason = err.Error()
		} else {
			s.Gate = "ready"
			s.Reason = fmt.Sprintf("GET matched the known %d-byte representation", len(j.Fixture.IdentityHex)/2)
		}
	}
	return s
}
