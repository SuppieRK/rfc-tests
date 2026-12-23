package verify

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestFirstResponseEvidence(t *testing.T) {
	for _, tc := range []struct{ name, lines, id string }{
		{"signed", "Content-Length: +10", "R9110-8.6-01.01"},
		{"different", "Content-Length: 10\r\nContent-Length: 9", "R9110-8.6-01.01"},
		{"nul", "X-Note: a\x00b\r\nContent-Length: 10", "R9112-5-01.01"},
		{"coding", "Content-Encoding: gzip\r\nContent-Length: 10", "R9110-8.4-05.01"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := publicOrigin(t, func(w http.ResponseWriter, _ *http.Request) {
				raw(t, w, "HTTP/1.1 200 OK\r\n"+tc.lines+"\r\nConnection: close\r\n\r\n"+identity)
			})
			expectRule(t, r, tc.id, "get", "fail")
			if r.ExitCode() != 1 || r.Complete {
				t.Fatalf("complete=%v, exit=%d", r.Complete, r.ExitCode())
			}
		})
	}
}

func TestSampleHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.Path {
		case "/login":
			w.WriteHeader(401)
		case "/moved":
			w.WriteHeader(302)
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	target := fixture(t, server, "/file")
	target.Suites["http1"][0].SamplePaths = []string{"/login", "/moved"}
	r := evaluate(t, target, Options{})
	expectRule(t, r, "R9110-11.6.1-03.01", "sample", "fail")
	expectRule(t, r, "R9110-15.4.3-02.01", "sample", "warning")
	if r.Scopes[1].Gate != "ready" || r.Scopes[2].Gate != "ready" {
		t.Fatal(r.Scopes)
	}
}

func TestCookieRoutes(t *testing.T) {
	for _, category := range []string{"http2", "http3"} {
		t.Run(category, func(t *testing.T) {
			var calls atomic.Int32
			serve := func(w http.ResponseWriter, q *http.Request) {
				if q.URL.Path != "/cookie" {
					w.WriteHeader(404)
					return
				}
				if calls.Add(1) == 1 {
					writeFixture(t, w, q.Header.Get("Cookie"))
					return
				}
				writeFixture(t, w, "b=2")
			}
			target, opt := http2Fixture(t, "http2", false, serve)
			id := "R9113-8.2.3-02.01"
			if category == "http3" {
				target, opt = http3Fixture(t, category, serve)
				id = "R9114-4.2.1-02.01"
			}
			target.Suites[category][0].CookiePath = "/cookie"
			r := evaluate(t, target, opt)
			expectRule(t, r, id, "split-cookie", "fail")
		})
	}
}

func TestResponseHeaderRelations(t *testing.T) {
	for _, tc := range []struct{ name, reply, id, want string }{
		{"empty-host", "302 Found\r\nLocation: http:///path", "R9110-4.2.1-04.01", "fail"},
		{"userinfo", "200 OK\r\nContent-Location: https://user@example.com", "R9110-4.2.4-03.01", "fail"},
		{"network-userinfo", "302 Found\r\nLocation: //user:pass@host/x", "R9110-4.2.4-03.01", "fail"},
		{"escaped-authority", "302 Found\r\nLocation: //example@%65xample.com/x", "R9110-4.2.4-03.01", "fail"},
		{"escaped-host", "200 OK\r\nContent-Location: https://%65xample.com/?x=@", "R9110-4.2.4-03.01", "pass"},
		{"network-content", "200 OK\r\nContent-Location: //user@host/x", "R9110-4.2.4-03.01", "fail"},
		{"network-path", "200 OK\r\nLocation: //host/path@name", "R9110-4.2.4-03.01", "pass"},
		{"ows", "200 OK\r\nX-Test:  yes", "R9110-5.6.3-02.01", "warning"},
		{"unsupported", "415 No\r\nAccept-Encoding: gzip", "R9110-12.5.3-15.01", "fail"},
		{"upgrade", "426 Upgrade Required", upgradeRequiredRule, "fail"},
		{"redirect", "301 Moved", "R9110-15.4.2-02.01", "warning"},
		{"temporary", "307 Moved", "R9110-15.4.8-02.01", "warning"},
		{"permanent", "308 Moved", "R9110-15.4.9-02.01", "warning"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := sampleResponse(t, "HTTP/1.1 "+tc.reply+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			expectRule(t, r, tc.id, "sample", tc.want)
		})
	}
}

func TestResponseTrailers(t *testing.T) {
	r := responseForMethod(t, "OPTIONS", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n0\r\nContent-Type: invalid\r\n\r\n")
	expectRule(t, r, "R9110-6.5.1-02.01", "options", "fail")
	expectRule(t, r, "R9110-6.6.2-04.01", "options", "warning")
	expectRule(t, r, "R9110-5.3-01.01", "options", "fail")
	for _, f := range r.Findings {
		if f.Rule == "R9110-8.3-02.01" && f.Outcome == "fail" {
			return
		}
	}
	t.Fatal("no field syntax failure for trailer")
}
func TestMultiplexedTrailerValues(t *testing.T) {
	handler := func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Trailer", "Content-Language")
		w.Header().Set("Content-Type", "no-subtype")
		writeFixture(t, w, identity)
		w.Header().Set("Content-Language", "a_b")
	}
	target, o := http2Fixture(t, "http2", false, handler)
	r := evaluate(t, target, o)
	expectRule(t, r, "R9110-8.3-02.01", "get", "fail")
	expectRule(t, r, "R9110-8.5-02.01", "get", "fail")
	expectRule(t, r, "R9110-6.5.1-02.01", "get", "fail")
	target, o = http3Fixture(t, "http3", handler)
	r = evaluate(t, target, o)
	expectRule(t, r, "R9110-8.3-02.01", "get", "fail")
	expectRule(t, r, "R9110-8.5-02.01", "get", "fail")
	expectRule(t, r, "R9110-6.5.1-02.01", "get", "fail")
}

func TestRepresentationHeaders(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("ETag", `"one"`)
		w.Header().Set("Content-Type", "text/plain")
		if q.Method == "HEAD" {
			w.Header().Set("Content-Type", "image/png")
			return
		}
		if q.Header.Get("Range") != "" {
			w.Header().Set("Content-Range", "bytes 0-0/10")
			w.WriteHeader(206)
			writeFixture(t, w, "0")
			return
		}
		w.Header().Set("Content-Language", "en")
		writeFixture(t, w, identity)
	})
	expectRule(t, r, "R9110-9.3.2-02.01", "head", "warning")
	expectRule(t, r, "R9110-15.3.7-06.01", "single-range", "fail")
	expectRule(t, r, "R9110-15.3.7-06.02", "if-range", "warning")
}

func TestFramedFieldEcho(t *testing.T) {
	handler := func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path != "/field" {
			w.WriteHeader(404)
			return
		}
		if q.Header.Get("X-Example") == "normal" {
			writeFixture(t, w, "normal")
			return
		}
		if q.Header.Get("X-Example") == "" {
			writeFixture(t, w, "trailer-only")
			return
		}
		writeFixture(t, w, "wrong")
	}
	target, o := http2Fixture(t, "http2", false, handler)
	target.Suites["http2"][0].FieldPath = "/field"
	r := evaluate(t, target, o)
	expectRule(t, r, "R9112-1.2-02.01", "opaque-field", "fail")
	expectRule(t, r, "R9112-7.1.2-01.01", "trailer-as-header", "fail")
}

func TestPostOnlySample(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Allow", "POST"); w.WriteHeader(405) }))
	defer s.Close()
	target := fixture(t, s, "/file")
	target.Suites["http1"][0].SamplePaths = []string{"/post"}
	r := evaluate(t, target, Options{})
	expectRule(t, r, "R9110-10.2.1-01.01", "sample", "pass")
	if r.Violations["RFC"] != 0 {
		t.Fatal(r.Violations)
	}
}
func TestCookieControlUnavailable(t *testing.T) {
	target, opt := http2Fixture(t, "http2", false, http.NotFound)
	target.Suites["http2"][0].CookiePath = "/cookie"
	r := evaluate(t, target, opt)
	for _, g := range r.Gaps {
		if g.Scope == 1 && g.State == "blocked" && g.Rule == "R9113-8.2.3-02.01" {
			return
		}
	}
	t.Fatal("missing blocked cookie finding")
}

func TestLargeFieldRefusal(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if len(q.Header.Get("X-Rfc-Tests")) == 64<<10 {
			w.WriteHeader(500)
			return
		}
		if len(q.Header.Values("X-Rfc-Tests")) == 200 {
			w.WriteHeader(431)
			return
		}
		serveIdentity(w, q)
	})
	expectRule(t, r, "R9110-5.4-02.01", "large-field", "fail")
	expectRule(t, r, "R9110-5.4-02.01", "many-fields", "pass")
}

func TestTrailerDigest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Trailer", "Content-Digest")
		writeFixture(t, w, identity)
		w.Header().Set("Content-Digest", "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:")
	}))
	defer server.Close()
	target := fixture(t, server, "/")
	target.Suites["http1"][0].SamplePaths = []string{"/sample"}
	expectRule(t, evaluate(t, target, Options{}), "R9530-2-01.01", "sample", "fail")
}

func TestErrorContentDigest(t *testing.T) {
	r := sampleResponse(t, "HTTP/1.1 404 Not Found\r\nContent-Digest: sha-256=:AAAA:\r\nRepr-Digest: sha-256=:AAAA:\r\nContent-Length: 10\r\nConnection: close\r\n\r\n"+identity)
	expectRule(t, r, "R9530-2-01.01", "sample", "fail")
	for _, f := range r.Findings {
		if f.Scenario == "sample" && f.Rule == "R9530-3-01.01" && f.Outcome == "fail" {
			t.Fatal("the selected representation is unknown")
		}
	}
}

func TestTrailerTag(t *testing.T) {
	r := sampleResponse(t, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: ETag\r\nConnection: close\r\n\r\n0\r\nETag: unquoted\r\n\r\n")
	expectRule(t, r, "R9110-8.8.3-01.01", "sample", "fail")
}

func TestHeadMetadataComparison(t *testing.T) {
	const rule = "R9110-9.3.2-02.01"
	for _, tc := range []struct{ name, want string }{
		{"equivalent", "pass"}, {"changed-second-line", "warning"}, {"changed-tag", "unobservable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
				h := w.Header()
				h.Set("Content-Type", "text/html;charset=utf-8")
				h.Set("ETag", "\"current\"")
				h.Add("Content-Language", "en")
				h.Add("Content-Language", "fr")
				if q.Method == "HEAD" {
					switch tc.name {
					case "equivalent":
						h.Set("Content-Type", "Text/HTML;Charset=\"UTF-8\"")
						h.Set("Content-Language", "en, fr")
					case "changed-second-line":
						h.Set("Content-Language", "en")
						h.Add("Content-Language", "de")
					case "changed-tag":
						h.Set("ETag", "\"other\"")
					}
				}
				writeFixture(t, w, identity)
			})
			if tc.want == "unobservable" {
				expectScenarioGap(t, r, rule, "head", tc.want)
				return
			}
			expectRule(t, r, rule, "head", tc.want)
		})
	}
}

// RFC 9113 section 8.2.2 and RFC 9114 section 4.2 prohibit Upgrade.
func TestFramedUpgradeRequired(t *testing.T) {
	serve := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUpgradeRequired)
	}
	target, opt := http2Fixture(t, "http2", false, serve)
	target.Suites["http2"][0].SamplePaths = []string{"/sample"}
	expectNoUpgradeRequirement(t, evaluate(t, target, opt))

	target, opt = http3Fixture(t, "http3", serve)
	target.Suites["http3"][0].SamplePaths = []string{"/sample"}
	expectNoUpgradeRequirement(t, evaluate(t, target, opt))
}

func expectNoUpgradeRequirement(t *testing.T, r Report) {
	t.Helper()
	if r.Scopes[1].Gate != "ready" {
		t.Fatal(r.Scopes)
	}
	for _, f := range r.Findings {
		if f.Rule == upgradeRequiredRule {
			t.Errorf("unexpected 426 check on %s", f.Scenario)
		}
	}
	for _, g := range r.Gaps {
		if g.Rule == upgradeRequiredRule {
			t.Errorf("unexpected 426 gap on %s", r.Scopes[g.Scope].Category)
		}
	}
}

// RFC 9110 sections 15.3.5, 15.3.6 and 15.4.5 apply on sample paths too.
func TestBodylessSamples(t *testing.T) {
	for _, tc := range []struct{ status, id string }{
		{"204 No Content", "R9110-15.3.5-01.02"},
		{"205 Reset Content\r\nContent-Length: 1", "R9110-15.3.6-01.02"},
		{"304 Not Modified", "R9110-15.4.5-01.02"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			r := sampleResponse(t, "HTTP/1.1 "+tc.status+"\r\nConnection: close\r\n\r\nx")
			expectRule(t, r, tc.id, "sample", "fail")
		})
	}
}

// RFC 9110 section 6.6.1 applies to each exchange with a configured clock.
func TestClockOnCloseVariant(t *testing.T) {
	s := httptest.NewServer(closeCoded(func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Connection") == "Close" {
			raw(t, w, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n"+identity)
			return
		}
		serveIdentity(w, q)
	}))
	defer s.Close()
	target := fixture(t, s, "/file")
	target.Suites["http1"][0].HasClock = new(true)
	expectRule(t, evaluate(t, target, Options{}), "R9110-6.6.1-01.01", "close-mixed", "fail")
}

func TestClockOnInformationalResponse(t *testing.T) {
	target, opt := http2Fixture(t, "http2", false, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Date", "Sun, 06 Nov 1994 08:49:37 GMT")
		w.WriteHeader(103)
		w.Header()["Date"] = nil
		w.WriteHeader(404)
	})
	target.Suites["http2"][0].SamplePaths = []string{"/sample"}
	target.Suites["http2"][0].HasClock = new(false)
	for _, f := range evaluate(t, target, opt).Findings {
		if f.Rule == "R9110-6.6.1-02.01" && f.Scenario == "sample" && f.Outcome == "fail" && strings.Contains(f.Observed, "103") {
			return
		}
	}
	t.Fatal("Date on a clockless 103 went unchecked")
}

// RFC 9113 section 8.1.1. The end of DATA is independent of Content-Length.
func TestFramedSampleLength(t *testing.T) {
	target, opt := http2Fixture(t, "http2", false, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "4")
		w.WriteHeader(400)
		writeFixture(t, w, "abc")
	})
	target.Suites["http2"][0].SamplePaths = []string{"/sample"}
	expectRule(t, evaluate(t, target, opt), "R9113-8.1.1-01.02", "sample", "fail")
}
