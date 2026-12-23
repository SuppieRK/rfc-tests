package verify

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A rule outside the target configuration still has to appear in the report.
func TestEveryPlannedRuleReported(t *testing.T) {
	s := httptest.NewServer(closeCoded(staticRepresentation))
	defer s.Close()
	r := evaluate(t, fixture(t, s, "/file", "/second"), Options{})
	reported := map[string]bool{}
	for _, f := range r.Findings {
		reported[f.Rule] = true
	}
	for _, g := range r.Gaps {
		reported[g.Rule] = true
		if g.Setting == "echoPath" && g.Scope != 0 {
			t.Error("route listed again for the second file", g)
		}
	}
	for _, mode := range []string{"http", "echo", "field", "uri", "alternate", "busy", "message"} {
		for _, id := range plannedRules[mode] {
			if !reported[id] {
				t.Errorf("%s rule %s is missing from the report", mode, id)
			}
		}
	}
	if !r.Complete {
		t.Fatal(r.Gaps)
	}
}

func TestUnselectedRules(t *testing.T) {
	yes := true
	s := httptest.NewServer(http.NotFoundHandler())
	defer s.Close()
	for _, tc := range []struct {
		id, state, setting string
		clock              *bool
	}{
		{"R9110-6.6.1-01.01", "not-exercised", "hasClock", nil},
		{"R9110-6.6.1-02.01", "inapplicable", "", &yes},
		{"R9112-3-03.01", "not-exercised", "longestMethodBytes", nil},
		{"R9112-3-04.01", "not-exercised", "targetLimitBytes", nil},
		{"R9112-10.1-01.03", "not-exercised", "messagePath", nil},
		{"R9112-9.3-03.01", "inapplicable", "", nil},
		{"R9112-9.8-02.01", "inapplicable", "", nil},
	} {
		target := fixture(t, s, "/")
		target.Suites["http1"][0].HasClock = tc.clock
		r := evaluate(t, target, Options{})
		expectCoverageGap(t, r, tc.id, tc.state)
		for _, g := range r.Gaps {
			if g.Rule == tc.id && g.Setting != tc.setting {
				t.Errorf("%s reason %q", tc.id, g.Reason)
			}
		}
	}
}

// RFC 9112 section 9.7. HTTP/1.1 over TLS works without ALPN. HTTP/2 does not.
func TestTLSWithoutALPN(t *testing.T) {
	s := httptest.NewUnstartedServer(closeCoded(staticRepresentation))
	s.StartTLS()
	defer s.Close()
	s.TLS.NextProtos = nil
	for _, tc := range []struct{ category, protocol, alpn, gate string }{
		{"http1", "HTTP/1.1", "http/1.1", "ready"}, {"http2", "HTTP/2", "h2", "blocked"},
	} {
		target := protocolTarget(t, s, tc.category, tc.protocol)
		opt := trustServer(t, s, &target.Endpoints[0], tc.alpn)
		r := evaluate(t, target, opt)
		if r.Scopes[0].Gate != tc.gate {
			t.Errorf("%s gate %s, %s", tc.protocol, r.Scopes[0].Gate, r.Scopes[0].Reason)
		}
		if tc.gate == "ready" {
			expectCoverageGap(t, r, "R9112-8-01.01", "not-exercised")
			expectRule(t, r, "R9112-9.7-01.01", "get", "pass")
		}
	}
}

func TestCapacitySampleOnSameEndpoint(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/capacity" {
			w.Header().Set("X-Example-Capacity", "exhausted")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		writeFixture(t, w, "data: ready\n\n")
	}))
	defer s.Close()
	target := protocolTarget(t, s, "sse", "HTTP/1.1")
	sample := target.Suites["sse"][0]
	sample.Path, sample.Sample = "/capacity", "capacity"
	target.Suites["sse"] = append(target.Suites["sse"], sample)
	r := evaluate(t, target, Options{})
	expectRule(t, r, "SSE-07", "event-stream", "pass")
	for _, g := range r.Gaps {
		if g.Rule == "SSE-07" && g.State != "inapplicable" {
			t.Errorf("capacity sample already selected: %+v", g)
		}
	}
}

// Only selected protocols report the deferred receiver-side frame checks.
func TestFrameCoverageGaps(t *testing.T) {
	target, opt := http2Fixture(t, "http2", true, staticRepresentation)
	h2 := evaluate(t, target, opt)
	for _, id := range []string{
		"R9113-8.4-01.01",
		"R9113-6.4-02.01",
		"R9113-6.4-02.02",
		"R9113-6.4-02.03",
		"R9113-6.3-01.01",
		"R9113-6.3-01.02",
		"R9113-6.8-01.01",
		"R9113-6.8-01.02",
		"R9113-6.1-02.01",
		"R9113-6.2-02.01",
		"R9113-8.1-03.01",
		"R9113-5.1.1-01.01", "R9113-6.2-01.01", "R9113-6.7-03.01", "R9113-6.5.2-01.01", "R9113-6.9-02.01", "R9113-6.9.1-01.01", "R9113-6.10-01.01", "R9113-4.3-01.01"} {
		expectCoverageGap(t, h2, id, "unimplemented")
	}
	target, opt = http3Fixture(t, "http3", staticRepresentation)
	h3 := evaluate(t, target, opt)
	for _, id := range []string{
		"R9114-7.2.8-01.01",
		"R9114-7.2.5-01.01",
		"R9114-7.2.7-01.01",
		"R9114-7.2.7-01.02",
		"R9114-7.2.3-01.01",
		"R9114-7.2.3-01.02",
		"R9114-7.2.3-01.03",
		"R9114-6.2.2-01.01",
		"R9114-6.2.1-04.01",
		"R9114-6.2.1-04.02",
		"R9114-4.1-01.01",
		"R9114-7.2.1-01.01", "R9114-7.2.4-04.01", "R9114-7.2.4.1-01.01", "R9204-3.1-01.01"} {
		expectCoverageGap(t, h3, id, "unimplemented")
	}
}
