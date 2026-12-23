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
			s.retainEvidence(last)
		}
		if j.Category == "http1" || s.Gate == "ready" || last.Gate != "ready" {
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

// Keep earlier diagnostics after the current response, without counting
// startup attempts as conformance observations.
func (s *Scope) retainEvidence(last Scope) {
	for _, detail := range last.Evidence {
		if !slices.Contains(s.Evidence, detail) {
			s.Evidence = append(s.Evidence, detail)
		}
	}
}

// Readiness identifies the public fixture and reports whether to retry.
// Protocol evidence can be ready for evaluation while the file is missing.
func (opt Options) readiness(ctx context.Context, j contracts.Job, sample *exchange) (Scope, bool) {
	s := Scope{Category: j.Category, Endpoint: j.Binding.ID, Path: j.Fixture.Path,
		Mode: cmp.Or(j.Fixture.Mode, j.Fixture.Sample, "http"), Protocol: j.Binding.Protocol,
		Gate: "blocked", Evidence: []string{}}
	if j.Fixture.Mode == "cookie" || j.Fixture.Mode == "field" && j.Category != "http1" {
		opt.reflectReady(ctx, j, &s)
		return s, s.Gate == "blocked"
	}
	switch j.Fixture.Mode {
	case "upload":
		s.Reason = "Expected the uploaded file bytes"
		if opt.uploadReady(ctx, j) {
			s.Gate = "ready"
			s.Observed = &s.Protocol
			s.Evidence = []string{"POST " + j.Fixture.Path}
			s.Reason = "Multipart file echoed"
		}
		return s, s.Gate == "blocked"
	case "sample":
		opt.sampleReadiness(ctx, j, &s, sample)
		return s, s.Gate == "blocked"
	}
	switch j.Category {
	case "http2", "http3":
		x, err := opt.httpExchange(ctx, j, "GET")
		*sample = x
		return s.multiplexedReadiness(j, sample, err)
	case "sse":
		x, err := opt.fetchEvents(ctx, j)
		if err != nil {
			s.Reason = err.Error()
			break
		}
		*sample = x
		s.eventReadiness(x)
	case "websocket":
		if err := opt.withSocket(ctx, j, func(socket) error { return nil }); err != nil {
			s.Reason = err.Error()
			break
		}
		s.Observed = &s.Protocol
		s.Gate = "ready"
		s.Reason = "WebSocket route accepted the opening request"
		s.Evidence = []string{s.Protocol + " " + s.Mode + " opening"}
	case "http1":
		opt.http1Readiness(ctx, j, &s, sample)
		if sample.readErr != nil {
			return s, true
		}
	default:
		s.Reason = j.Category + " adapter not implemented in " + inventoryRevision
	}
	return s, s.Gate == "blocked"
}

func (s Scope) multiplexedReadiness(j contracts.Job, x *exchange, err error) (Scope, bool) {
	if err != nil && x.hasFrameEvidence() {
		s.Gate = "ready"
		s.Reason = "Received protocol evidence, identity unavailable"
		s.Observed = &x.protocol
		s.Evidence = []string{err.Error()}
		x.readErr = err
		return s, true
	}
	if err != nil {
		s.Reason = err.Error()
		return s, true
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
	return s, false
}

func (s *Scope) eventReadiness(x exchange) {
	s.Gate = "ready"
	s.Observed = &x.protocol
	s.Evidence = []string{fmt.Sprintf("GET %s %d", x.protocol, x.status)}
	s.Reason = "Received the selected HTTP response"
	if s.Mode != "capacity" && !x.eventOpening() {
		s.Gate = "blocked"
		s.Reason = fmt.Sprintf("Expected 200 text/event-stream, received %d with Content-Type %q", x.status, x.fields.Values("Content-Type"))
	}
}

func (opt Options) http1Readiness(ctx context.Context, j contracts.Job, s *Scope, sample *exchange) {
	switch j.Fixture.Mode {
	case "busy":
		x := opt.capture(ctx, j, requestLine(j, "GET", j.Fixture.Path, ""), false)
		s.Reason = "Simulated busy response unavailable"
		if x.version == http11 {
			s.Observed = &x.version
			if x.code == 503 {
				s.Gate = "ready"
				s.Reason = "Simulated 503 available"
				s.Evidence = []string{"GET " + j.Fixture.Path + " 503"}
			}
		}
	case "alternate":
		opt.authorityReadiness(ctx, j, s)
	case "uri":
		x := opt.capture(ctx, j, requestLine(j, "GET", j.Fixture.Path, ""), false)
		if x.version == http11 {
			s.Observed = &x.version
		}
		s.Reason = "Expected a public absolute self link"
		if _, ok := x.selfLink(); ok {
			s.Gate = "ready"
			s.Reason = "Public self link available"
			s.Evidence = []string{"GET " + j.Fixture.Path}
		}
	case "":
		opt.fileReadiness(ctx, j, s, sample)
	default:
		opt.controlReadiness(ctx, j, s)
	}
}

func (opt Options) authorityReadiness(ctx context.Context, j contracts.Job, s *Scope) {
	scheme, path := uriTarget(j)
	s.Gate = "ready"
	s.Reason = "Distinct public authority controls available"
	for _, host := range []string{j.Binding.Authority, j.Fixture.AlternateAuthority} {
		alt := j
		alt.Binding.Authority = host
		x := opt.capture(ctx, j, requestLine(alt, "GET", path, ""), false)
		if x.version == http11 {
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
}

func (opt Options) controlReadiness(ctx context.Context, j contracts.Job, s *Scope) {
	var x observation
	want := "normal"
	switch j.Fixture.Mode {
	case "field":
		x = opt.capture(ctx, j, requestLine(j, "GET", j.Fixture.Path, "X-Example: normal\r\n"), false)
	case "message":
		x = opt.enclosedField(ctx, j, "normal")
	case "echo":
		want = "test"
		x = opt.capture(ctx, j, requestLine(j, "POST", j.Fixture.Path, "Content-Length: 4\r\n")+want, false)
	}
	if x.version == http11 {
		s.Observed = &x.version
	}
	s.Reason = "Expected public " + s.Mode + " control unavailable"
	if x.echoes(want) {
		s.Gate = "ready"
		s.Reason = "Public " + s.Mode + " control matched"
		s.Evidence = []string{"Control bytes from " + s.Path}
	}
}

func (s *Scope) baselineReadiness(res observation, err error, size int) {
	if res.version == http11 {
		s.Observed = &res.version
	}
	if res.code != 0 {
		s.Evidence = append(s.Evidence, fmt.Sprintf("GET %s %d", res.version, res.code))
	}
	if err != nil {
		s.Reason = err.Error()
	} else {
		s.Gate = "ready"
		s.Reason = fmt.Sprintf("GET matched the known %d-byte representation", size)
	}
}

func (x *exchange) hasFrameEvidence() bool {
	if x.protocol == protocolHTTP3 {
		return len(x.sections) > 0 || x.earlyData || x.responseGoAway || x.responseCancelPush || x.responseSettings || x.serverTypes != (serverFrames3{})
	}
	return len(x.sections) > 0 || x.earlyData || x.observedServerFrames2() || x.oversized || x.firstFrame != "" && x.firstFrame != "SETTINGS"
}

func (opt Options) fileReadiness(ctx context.Context, j contracts.Job, s *Scope, sample *exchange) {
	res, err := opt.baseline(ctx, j)
	s.baselineReadiness(res, err, len(j.Fixture.IdentityHex)/2)
	if res.err == nil && res.version == http11 && res.validHTTPStatus() {
		sample.firstHTTP1 = &res
		sample.readErr = err
		if err != nil {
			s.Gate = "ready"
			s.Reason = "Received protocol evidence, identity unavailable"
		}
	}
}
