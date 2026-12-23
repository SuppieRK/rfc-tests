package verify

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHeaderCasesTagLists(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		for _, name := range []string{"If-Match", "If-None-Match"} {
			if v := q.Header.Get(name); v != "" {
				first, _, _ := strings.Cut(v, ",")
				q.Header.Set(name, first)
			}
		}
		staticRepresentation(w, q)
	})
	expectRule(t, r, "R9110-13.1.2-01.03", "if-none-match-second", "fail")
	expectRule(t, r, "R9110-5.3-02.01", "if-none-match-lines", "fail")
	expectRule(t, r, "R9110-5.3-02.01", "if-none-match-lines-reversed", "pass")
	expectRule(t, r, "R9110-13.1.1-01.03", "if-match-second", "fail")
	expectRule(t, r, "R9110-5.6.1-01.01", "if-none-match-leading-empty", "fail")
	expectRule(t, r, "R9110-8.8.3-02.01", "if-none-match-quoted-comma", "fail")
	expectRule(t, r, "R9110-5.1-01.01", "if-none-match-lower", "pass")
	expectRule(t, r, "R9112-5.1-01.02", "if-none-match-tabs", "pass")
}
func TestHeaderCasesRanges(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		switch q.Header.Get("Range") {
		case "Bytes=0-0":
			w.WriteHeader(416)
		case "bytes=-3":
			w.Header().Set("Content-Range", "bytes 7-9/10")
			w.WriteHeader(206)
			writeFixture(t, w, "123")
		case "bytes=0-99999999999999999999":
			serveIdentity(w, q)
		default:
			staticRepresentation(w, q)
		}
	})
	expectRule(t, r, "R9110-14.2-03.01", "range-reversed", "info")
	expectRule(t, r, "R9110-14.1-04.01", "range-unit-case", "fail")
	expectRule(t, r, "R9110-14.1.2-07.01", "range-suffix", "fail")
	expectRule(t, r, "R9110-14.1.2-06.01", "range-open", "pass")
	expectRule(t, r, "R9110-13.1.5-13.01", "if-range-current", "pass")
	for _, g := range r.Gaps {
		if g.Rule == "R9110-14.1.2-13.01" && g.State == "inapplicable" {
			return
		}
	}
	t.Fatal("ignored range should be inapplicable")
}
func TestHeaderCasesCoding(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("ETag", "\"constant\"")
		if strings.Contains(q.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			_, _ = z.Write([]byte(identity))
			_ = z.Close()
			return
		}
		serveIdentity(w, q)
	})
	expectRule(t, r, "R9110-12.5.3-12.01", "gzip-zero", "warning")
	expectRule(t, r, "R9110-12.5.3-12.01", "gzip-zero-uppercase-q", "warning")
	expectRule(t, r, "R9110-12.5.5-10.01", "gzip-vary", "info")
	expectRule(t, r, "R9110-8.8.3-07.01", "gzip-strong-tag", "fail")
}
func TestHeaderCasesExtensionFields(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Values("X-Rfc-Tests") != nil || q.Header.Get("Prefer") == "rfc-tests-unknown" {
			w.WriteHeader(400)
			return
		}
		serveIdentity(w, q)
	})
	expectRule(t, r, "R9110-5.1-06.01", "unknown-field", "warning")
	expectRule(t, r, "R9110-5.5-02.01", "empty-field", "fail")
	expectRule(t, r, "R9110-5.5-04.01", "opaque-field", "warning")
	expectRule(t, r, "R9110-5.1-03.01", "token-field", "pass")
	expectRule(t, r, "R7240-2-01.01", "unknown-preference", "fail")
	expectRule(t, r, "R9110-7.6.1-03.01", "close-mixed", "pass")
}
func TestHeaderCasesPost(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path != "/echo" {
			serveIdentity(w, q)
			return
		}
		if q.Header.Get("Range") != "" {
			w.WriteHeader(206)
			return
		}
		echoBody(w, q)
	}))
	defer s.Close()
	target := fixture(t, s, "/file")
	target.Suites["http1"][0].EchoPath = "/echo"
	r := evaluate(t, target, Options{})
	expectRule(t, r, "R9110-14.2-04.02", "post-range", "fail")
	expectRule(t, r, "R9110-8.7-09.01", "post-content-location", "pass")
	expectRule(t, r, "R9110-14.4-04.01", "post-content-range", "pass")
	expectRule(t, r, "R9112-6.3-08.01", "length-leading-zeros", "pass")
}
func TestHeaderCasesConditions(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path != "/file" {
			if q.Header.Get("If-Match") != "" {
				w.WriteHeader(412)
				return
			}
			w.WriteHeader(404)
			return
		}
		if q.Method == "OPTIONS" {
			if q.Header.Get("If-Match") != "" {
				w.WriteHeader(412)
				return
			}
			w.WriteHeader(204)
			return
		}
		staticRepresentation(w, q)
	})
	expectRule(t, r, "R9110-13.2.1-01.01", "missing-if-match", "fail")
	expectRule(t, r, "R9110-13.2.1-01.01", "missing-if-none-match", "pass")
	expectRule(t, r, "R9110-13.2.1-02.01", "options-if-match", "fail")
	expectRule(t, r, "R9110-5.6.7-18.01", "date-rfc850-century", "pass")
	expectRule(t, r, "R9110-13.1.2-02.02", "head-if-none-match", "pass")
}

func TestHeaderCasesRejectedVariants(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		switch {
		case q.Header.Get("Upgrade") != "":
			raw(t, w, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: other\r\n\r\n")
		case q.Host == "APP.EXAMPLE.TEST":
			w.WriteHeader(421)
		case q.Header.Get("X!#$%&'*+-.^_\x60|~1") != "":
			w.WriteHeader(400)
		case strings.Contains(q.Header.Get("If-Modified-Since"), "-Jan-"):
			w.WriteHeader(304)
		case q.Header.Get("If-Range") == "\"v1\"":
			serveIdentity(w, q)
		case q.Header.Get("Range") == "bytes=5-" || strings.Contains(q.Header.Get("Range"), "\t"):
			w.WriteHeader(416)
		default:
			staticRepresentation(w, q)
		}
	})
	expectRule(t, r, "R9110-4.2.3-04.01", "host-uppercase", "fail")
	expectRule(t, r, "R9110-5.1-03.01", "token-field", "fail")
	expectRule(t, r, "R9110-5.6.7-18.01", "date-rfc850-century", "fail")
	expectRule(t, r, "R9110-7.8-05.01", "unknown-upgrade", "fail")
	expectRule(t, r, "R9110-7.8-14.01", "legacy-upgrade", "fail")
	expectRule(t, r, "R9110-13.1.5-13.01", "if-range-current", "warning")
	expectRule(t, r, "R9110-14.1.2-06.01", "range-open", "fail")
	expectRule(t, r, "R9110-14.1.1-03.01", "range-spaces", "fail")
}

func TestHeaderCasesRejectedGzip(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		switch q.Header.Get("Accept-Encoding") {
		case "GZIP", "x-gzip":
			w.WriteHeader(406)
		case "gzip":
			w.Header().Set("Content-Encoding", "gzip")
			if q.Header.Get("Range") != "" {
				w.Header().Set("Content-Range", "bytes 0-0/*")
				w.WriteHeader(206)
				writeFixture(t, w, "0")
				return
			}
			z := gzip.NewWriter(w)
			_, _ = z.Write([]byte(identity))
			_ = z.Close()
		default:
			staticRepresentation(w, q)
		}
	})
	expectRule(t, r, "R9110-14.1.2-03.01", "gzip-range", "fail")
	expectRule(t, r, "R9110-8.4.1-03.01", "gzip-upper", "fail")
	expectRule(t, r, "R9110-8.4.1.3-01.01", "gzip-alias", "warning")
}

func TestHeaderCasesRejectedPostFields(t *testing.T) {
	r := echoOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Content-Location") != "" || q.Header.Get("Content-Range") != "" {
			w.WriteHeader(400)
			return
		}
		echoBody(w, q)
	})
	expectRule(t, r, "R9110-8.7-09.01", "post-content-location", "fail")
	expectRule(t, r, "R9110-14.4-04.01", "post-content-range", "fail")
}
func TestHeaderCasesIgnoredRanges(t *testing.T) {
	r := publicOrigin(t, serveIdentity)
	expectCoverageGap(t, r, "R9110-14.1.2-13.01", "inapplicable")
	expectCoverageGap(t, r, "R9110-14.1-04.01", "inapplicable")
	expectCoverageGap(t, r, "R9110-12.5.3-12.01", "inapplicable")
}

// Responses attributable to load or limits do not identify a parser failure.
func TestHeaderCasesStatusEvidence(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		switch {
		case q.Header.Get("Prefer") != "":
			w.WriteHeader(429)
		case q.Header.Get("X-Rfc-Tests") == "1":
			w.WriteHeader(408)
		case q.Header.Get("X-Rfc-Tests") == "\x80":
			w.WriteHeader(413)
		case q.Header.Values("X-Rfc-Tests") != nil:
			w.WriteHeader(503)
		case q.Header.Get("X!#$%&'*+-.^_\x60|~1") != "":
			w.WriteHeader(500)
		default:
			serveIdentity(w, q)
		}
	})
	expectScenarioGap(t, r, "R7240-2-01.01", "unknown-preference", "unobservable")
	expectScenarioGap(t, r, "R9110-5.1-06.01", "unknown-field", "unobservable")
	expectScenarioGap(t, r, "R9110-5.5-04.01", "opaque-field", "unobservable")
	expectScenarioGap(t, r, "R9110-5.5-02.01", "empty-field", "unobservable")
	expectRule(t, r, "R9110-5.1-03.01", "token-field", "fail")
}

func TestHeaderCasesEchoStatusEvidence(t *testing.T) {
	r := echoOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		switch {
		case q.Header.Get("Content-Location") != "":
			w.WriteHeader(431)
		case q.Header.Get("Content-Range") != "":
			w.WriteHeader(429)
		case q.Header.Get("Range") != "":
			w.WriteHeader(500)
		default:
			echoBody(w, q)
		}
	})
	expectScenarioGap(t, r, "R9110-8.7-09.01", "post-content-location", "unobservable")
	expectScenarioGap(t, r, "R9110-14.4-04.01", "post-content-range", "unobservable")
	expectRule(t, r, "R9110-14.2-04.02", "post-range", "fail")
}

func TestHeaderCasesChunkStatusEvidence(t *testing.T) {
	r := echoOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		data, err := io.ReadAll(q.Body)
		if err != nil {
			w.WriteHeader(429)
			return
		}
		_, _ = w.Write(data)
	})
	expectScenarioGap(t, r, "R9110-5.6.3-01.01", "chunk-extension-bws", "unobservable")
}

func TestHeaderCasesGzipByteRange(t *testing.T) {
	for _, tc := range []struct{ name, field, want string }{
		{"missing", "", "fail"}, {"wrong offset", "bytes 1-1/*", "fail"}, {"wrong total", "bytes 0-0/10", "fail"}, {"valid", "bytes 0-0/*", "pass"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
				if q.Header.Get("Accept-Encoding") != "gzip" {
					staticRepresentation(w, q)
					return
				}
				w.Header().Set("Content-Encoding", "gzip")
				if q.Header.Get("Range") != "" {
					if tc.field != "" {
						w.Header().Set("Content-Range", tc.field)
					}
					w.WriteHeader(206)
					writeFixture(t, w, "\x1f")
					return
				}
				z := gzip.NewWriter(w)
				_, _ = z.Write([]byte(identity))
				_ = z.Close()
			})
			expectRule(t, r, "R9110-14.1.2-03.01", "gzip-range", tc.want)
		})
	}
}

func TestHeaderCasesNegotiationPrivacy(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("ETag", "\"private-plain\"")
		if q.Header.Get("Range") == "bytes=-3" {
			w.Header().Set("Content-Range", "private-range")
			w.WriteHeader(206)
			writeFixture(t, w, "789")
			return
		}
		switch q.Header.Get("Accept-Encoding") {
		case "gzip":
			w.Header().Set("Vary", "Accept-Encoding, private-vary")
			w.Header().Set("ETag", "\"private-gzip\"")
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			_, _ = z.Write([]byte(identity))
			_ = z.Close()
		case "gzip;q=0":
			w.Header().Set("Content-Encoding", "private-coding")
			serveIdentity(w, q)
		default:
			prepareFileRequest(q)
			http.ServeContent(w, q, "f.txt", time.Time{}, strings.NewReader(identity))
		}
	})
	expectRule(t, r, "R9110-12.5.5-10.01", "gzip-vary", "info")
	expectRule(t, r, "R9110-12.5.3-12.01", "gzip-empty", "info")
	expectScenarioGap(t, r, "R9110-8.4.1-03.01", "gzip-upper", "unobservable")
	expectScenarioGap(t, r, "R9110-8.4.1.3-01.01", "gzip-alias", "unobservable")
	expectRule(t, r, "R9110-8.8.3-07.01", "gzip-strong-tag", "pass")
	expectRule(t, r, "R9110-14.1.2-07.01", "range-suffix", "fail")
	for _, f := range r.Findings {
		switch f.Scenario {
		case "gzip-vary", "gzip-zero", "gzip-strong-tag", "range-suffix", "if-none-match-compact", "if-none-match-upper", "head-if-none-match":
			if strings.Contains(f.Observed+strings.Join(f.Evidence, " "), "private-") {
				t.Errorf("raw field in %s %s", f.Scenario, f.Rule)
			}
		}
	}
}

func TestHeaderCasesConditionalLimits(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		switch {
		case q.Method == "OPTIONS" && q.Header.Get("If-Match") != "":
			w.WriteHeader(429)
		case q.Method == "HEAD" && q.Header.Get("If-None-Match") != "":
			w.WriteHeader(413)
		case q.Header.Get("Range") == "bytes=-0":
			w.WriteHeader(408)
		case q.Header.Get("Accept-Encoding") == "gzip":
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			_, _ = z.Write([]byte(identity))
			_ = z.Close()
		case q.Header.Get("Accept-Encoding") != "identity":
			w.WriteHeader(503)
		default:
			staticRepresentation(w, q)
		}
	})
	expectScenarioGap(t, r, "R9110-13.2.1-02.01", "options-if-match", "unobservable")
	expectScenarioGap(t, r, "R9110-13.1.2-02.02", "head-if-none-match", "unobservable")
	expectScenarioGap(t, r, "R9110-14.2-07.01", "range-zero-suffix", "unobservable")
	expectScenarioGap(t, r, "R9110-12.5.3-12.01", "gzip-zero", "unobservable")
	expectScenarioGap(t, r, "R9110-8.4.1-03.01", "gzip-upper", "unobservable")
}

func TestSilentFieldVariant(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("X-Rfc-Tests") == "1" {
			raw(t, w, "")
			return
		}
		staticRepresentation(w, q)
	})
	expectScenarioGap(t, r, "R9110-5.1-06.01", "unknown-field", "blocked")
	if r.Complete || r.ExitCode() != 2 {
		t.Fatalf("complete=%v, exit=%d", r.Complete, r.ExitCode())
	}
}

func TestFieldVariantMetadata(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("X-Rfc-Tests") == "1" {
			raw(t, w, "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nDate: tomorrow\r\nContent-Length: 10\r\nConnection: close\r\n\r\n"+identity)
			return
		}
		staticRepresentation(w, q)
	})
	expectRule(t, r, "R9110-5.6.7-01.01", "unknown-field", "fail")
}

func TestConditionalVariantFraming(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("If-None-Match") == "\"v1\"" {
			raw(t, w, "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nContent-Length: 3\r\nConnection: close\r\n\r\nxyz")
			return
		}
		staticRepresentation(w, q)
	})
	expectRule(t, r, "R9110-15.4.5-01.02", "head-if-none-match", "fail")
	for _, finding := range r.Findings {
		if finding.Scenario == "head-if-none-match" && finding.Rule == "R9110-8.6-04.02" {
			t.Fatal("the 304 length rule for conditional GET was applied to HEAD")
		}
	}
	for _, scenario := range []string{"if-none-match-tight", "if-none-match-tabs"} {
		expectRule(t, r, "R9110-15.4.5-01.02", scenario, "fail")
		expectRule(t, r, "R9110-8.6-04.02", scenario, "fail")
	}
}

func TestSilentConditionalVariant(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "OPTIONS" {
			if q.Header.Get("If-Match") != "" {
				raw(t, w, "")
				return
			}
			w.WriteHeader(204)
			return
		}
		staticRepresentation(w, q)
	})
	expectScenarioGap(t, r, "R9110-13.2.1-02.01", "options-if-match", "blocked")
}

// RFC 9110 section 7.6.1 and RFC 9112 section 9.6. A second answer
// proves the server kept processing requests despite the close option.
func TestConnectionCloseVariants(t *testing.T) {
	r := followupOrigin(t, "HTTP/1.1 200 OK")
	for _, scenario := range []string{"close-mixed", "close-list", "close-lines", "close-empty", "connection-lower", "connection-upper"} {
		id := "R9110-7.6.1-03.01"
		if strings.HasPrefix(scenario, "connection-") {
			id = caseNameRule
		}
		expectScenarioGap(t, r, id, scenario, "unobservable")
		expectRule(t, r, requestCloseRule, scenario, "fail")
		expectRule(t, r, requestReuseRule, scenario, "fail")
	}
}

// RFC 9110 sections 9.3.2 and 15.4.5 permit GET-only metadata.
func TestConditionalHeadMetadata(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "GET" {
			w.Header().Set("Vary", "Accept-Encoding")
		}
		if q.Method == "HEAD" && q.Header.Get("If-None-Match") == "" {
			w.Header().Set("Expires", "Sun, 06 Nov 1994 08:49:37 GMT")
		}
		staticRepresentation(w, q)
	})
	for _, f := range r.Findings {
		if f.Scenario == "head-if-none-match" && f.Rule == "R9110-15.4.5-07.01" {
			t.Error("GET-only Vary influenced HEAD")
		}
	}
	expectRule(t, r, "R9110-15.4.5-09.01", "head-if-none-match", "fail")
}

// RFC 9110 section 15.5.6. Allow belongs to the actual request target.
func TestAllowOnSeparateResource(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if strings.HasSuffix(q.URL.Path, "/rfc-tests-absent") {
			w.Header().Set("Allow", "POST")
			w.WriteHeader(405)
			return
		}
		serveIdentity(w, q)
	})
	expectRule(t, r, "R9110-10.2.1-01.01", "missing-control", "pass")
}

// RFC 9112 section 4. A number in an invalid status line is not a status.
func TestAmbiguousOptionsCondition(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "OPTIONS" {
			if q.Header.Get("If-Match") != "" {
				raw(t, w, "NOTHTTP 412 Invalid\r\nContent-Length: 0\r\n\r\n")
				return
			}
			w.WriteHeader(204)
			return
		}
		staticRepresentation(w, q)
	})
	const id = "R9110-13.2.1-02.01"
	expectRule(t, r, statusLine, "options-if-match", "fail")
	expectScenarioGap(t, r, id, "options-if-match", "blocked")
	for _, f := range r.Findings {
		if f.Rule == id && f.Scenario == "options-if-match" {
			t.Fatal("invalid status decided a precondition")
		}
	}
}

func TestSilentRangeControl(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Range") == "bytes=0-0,2-2" {
			raw(t, w, "")
			return
		}
		staticRepresentation(w, q)
	})
	expectScenarioGap(t, r, "R9110-14.1.1-03.01", "range-spaces-control", "blocked")
}

func TestCloseCaseWithWorkingControl(t *testing.T) {
	r := reuseOrigin(t, "HTTP/1.1 200 OK", true)
	expectRule(t, r, requestCloseRule, "request-after-close", "pass")
	expectRule(t, r, "R9110-7.6.1-03.01", "close-mixed", "fail")
}

// RFC 9112 section 4. A number in an invalid status line cannot
// establish acceptance or rejection of an independent request variant.
func TestAmbiguousVariantStatus(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		switch {
		case q.Method == "HEAD" && q.Header.Get("If-None-Match") != "":
			raw(t, w, "NOTHTTP 304 Invalid\r\nContent-Length: 0\r\n\r\n")
		case q.Proto == "HTTP/1.2":
			raw(t, w, "NOTHTTP 505 Invalid\r\nContent-Length: 0\r\n\r\n")
		case q.Header.Values("X-Rfc-Tests") != nil:
			raw(t, w, "NOTHTTP 400 Invalid\r\nContent-Length: 0\r\n\r\n")
		default:
			staticRepresentation(w, q)
		}
	})
	for _, tc := range []struct{ id, scenario string }{
		{ifNoneMatchRule, "head-if-none-match"},
		{"R9110-5.5-02.01", "empty-field"},
		{higherMinorRule, "higher-minor"},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			expectRule(t, r, statusLine, tc.scenario, "fail")
			expectScenarioGap(t, r, tc.id, tc.scenario, "blocked")
			for _, f := range r.Findings {
				if f.Rule == tc.id && f.Scenario == tc.scenario {
					t.Errorf("unusable status produced %s", f.Outcome)
				}
			}
		})
	}
}
