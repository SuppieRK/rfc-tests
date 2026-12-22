package verify

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/SuppieRK/rfc-tests/contracts"
)

// A response can provide protocol evidence before a file is available.
// Keep the last attributable response if a later attempt cannot connect.
func (opt Options) waitForReadiness(ctx context.Context, j contracts.Job, sample *exchange, until time.Time) Scope {
	interval := min(250*time.Millisecond, time.Until(until)/2)
	var last Scope
	for {
		var x exchange
		s, retry := opt.readiness(ctx, j, &x)
		if s.Gate == "ready" && last.Gate == "ready" {
			// Keep earlier diagnostics after the current response, without
			// counting startup attempts as conformance observations.
			for _, detail := range last.Evidence {
				if !slices.Contains(s.Evidence, detail) {
					s.Evidence = append(s.Evidence, detail)
				}
			}
		}
		if s.Gate == "ready" || last.Gate != "ready" {
			last, *sample = s, x
		}
		if !retry || interval <= 0 || time.Until(until) <= interval {
			return last
		}
		select {
		case <-ctx.Done():
			return last
		case <-time.After(interval):
			if time.Until(until) <= 0 {
				return last
			}
		}
	}
}

// Readiness identifies the public fixture and reports whether to retry.
// Protocol evidence can be ready for evaluation while the file is missing.
func (opt Options) readiness(ctx context.Context, j contracts.Job, sample *exchange) (Scope, bool) {
	s := Scope{Category: j.Category, Endpoint: j.Binding.ID, Path: j.Fixture.Path,
		Mode: cmp.Or(j.Fixture.Mode, j.Fixture.Sample, "http"), Protocol: j.Binding.Protocol,
		Gate: "blocked", Evidence: []string{}}
	switch {
	case j.Category == "http2" || j.Category == "http3":
		x, err := opt.httpExchange(ctx, j, "GET")
		*sample = x
		if err != nil && (len(x.sections) > 0 || x.oversized || x.firstFrame != "" && x.firstFrame != "SETTINGS") {
			s.Gate = "ready"
			s.Reason = "Received protocol evidence, identity unavailable"
			s.Observed = &x.protocol
			s.Evidence = []string{err.Error()}
			sample.readErr = err
			return s, true
		}
		if err != nil {
			s.Reason = err.Error()
			break
		}
		s.Observed = &x.protocol
		s.Evidence = []string{fmt.Sprintf("GET %s %d, %d bytes", x.protocol, x.status, len(x.data))}
		if !x.identity(j) {
			if len(x.sections) > 0 {
				s.Gate = "ready"
			}
			s.Reason = "Response fields available, expected identity representation unavailable"
			return s, true
		}
		s.Gate = "ready"
		s.Reason = "Matched the public identity representation"
	case j.Category == "sse":
		x, err := opt.fetch(ctx, j, "GET", 256<<10)
		if err != nil {
			s.Reason = err.Error()
			break
		}
		*sample = x
		s.Gate = "ready"
		s.Observed = &x.protocol
		s.Evidence = []string{fmt.Sprintf("GET %s %d", x.protocol, x.status)}
		s.Reason = "Received the selected HTTP response"
		if j.Fixture.Sample != "capacity" && !x.eventOpening() {
			s.Gate = "blocked"
			s.Reason = fmt.Sprintf("Expected 200 text/event-stream, received %d with Content-Type %q", x.status, x.fields.Values("Content-Type"))
		}
	case j.Category == "websocket":
		if err := opt.withSocket(ctx, j, func(socket) error { return nil }); err != nil {
			s.Reason = err.Error()
			break
		}
		s.Observed = &s.Protocol
		s.Gate = "ready"
		s.Reason = "WebSocket route accepted the opening request"
		s.Evidence = []string{s.Protocol + " " + s.Mode + " opening"}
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
	return s, s.Gate == "blocked"
}
