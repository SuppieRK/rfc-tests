package verify

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// RFC 9110 sections 5.3, 13 and 14. Adapt the Go file fixture before
// ServeContent reads only the first line or parses a fixed-width bound.
func prepareFileRequest(q *http.Request) {
	for _, name := range []string{"If-Match", "If-None-Match"} {
		if q.Method == "OPTIONS" {
			q.Header.Del(name)
		} else if values := q.Header.Values(name); len(values) > 1 {
			q.Header.Set(name, strings.Join(values, ", "))
		}
	}
	for _, name := range []string{"If-Modified-Since", "If-Unmodified-Since"} {
		if len(q.Header.Values(name)) > 1 {
			q.Header.Del(name)
		}
	}
	// Ignore Range, as permitted by section 14.2, when decimal positions
	// could exceed the file handler's signed integer representation.
	if len(q.Header.Get("Range")) > len("bytes=0-")+18 {
		q.Header.Del("Range")
	}
	if q.Method != http.MethodGet || !strings.HasPrefix(q.Header.Get("Range"), "bytes=") {
		q.Header.Del("Range")
	}
}

func staticRepresentation(w http.ResponseWriter, q *http.Request) {
	prepareFileRequest(q)
	w.Header().Set("ETag", "\"v1\"")
	http.ServeContent(w, q, "f.txt", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), strings.NewReader(identity))
}

func TestConditionalFiles(t *testing.T) {
	for _, proto := range []string{"http1", "http2", "http3"} {
		t.Run(proto, func(t *testing.T) {
			var r Report
			switch proto {
			case "http1":
				r = publicOrigin(t, staticRepresentation)
			case "http2":
				target, opt := http2Fixture(t, proto, false, staticRepresentation)
				r = evaluate(t, target, opt)
			case "http3":
				target, opt := http3Fixture(t, proto, staticRepresentation)
				r = evaluate(t, target, opt)
			}
			expectRule(t, r, "R9110-13.1.1-01.03", "weak-if-match", "pass")
			expectRule(t, r, "R9110-13.1.2-01.03", "weak-if-none-match", "pass")
			expectRule(t, r, "R9110-5.6.1-01.01", "empty-list-element", "pass")
			expectRule(t, r, "R9110-13.1.2-02.02", "not-modified", "pass")
			expectRule(t, r, "R9110-14.2-04.01", "conditional-range", "pass")
			expectRule(t, r, "R9110-14.2-07.01", "unsatisfied-range", "pass")
			expectRule(t, r, "R9110-15.3.7.1-01.02", "single-range", "pass")
			expectRule(t, r, "R9110-15.4.5-01.02", "not-modified", "pass")
			expectRule(t, r, "R9110-13.1.3-01.01", "if-none-match-precedence", "pass")
			expectRule(t, r, "R9110-13.1.3-01.03", "invalid-if-modified-since", "pass")
			expectRule(t, r, "R9110-13.1.5-01.01", "if-range-alone", "pass")
			expectRule(t, r, "R9110-14.2-02.02", "head-range", "pass")
			expectRule(t, r, "R9110-14.2-02.03", "unknown-range-unit", "pass")
			expectRule(t, r, "R9110-13.1.3-02.04", "if-modified-since", "pass")
			expectRule(t, r, "R9110-13.2.2-06.02", "if-unmodified-since", "pass")
			for _, scenario := range []string{"date-imf", "date-rfc850", "date-asctime", "date-rfc850-equal", "date-asctime-equal"} {
				expectRule(t, r, "R9110-5.6.7-02.01", scenario, "pass")
			}
			expectRule(t, r, "R9110-13.1.4-01.01", "if-match-precedence", "pass")
			expectRule(t, r, "R9110-13.1.4-01.02", "invalid-if-unmodified-since", "pass")
			expectRule(t, r, "R9110-13.1.5-03.01", "if-range", "pass")
			expectRule(t, r, "R9110-13.1.5-03.01", "weak-if-range", "pass")
			for _, id := range []string{"R9110-15.3.7.2-01.01", "R9110-15.3.7.2-01.02", "R9110-15.3.7.2-01.03", "R9110-15.3.7.2-01.04"} {
				expectRule(t, r, id, "multi-range", "pass")
			}
			expectRule(t, r, "R9110-15.3.7.2-04.01", "single-range", "pass")
		})
	}
}

func TestIgnoredDateConditions(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Last-Modified", "Thu, 01 Jan 2026 00:00:00 GMT")
		serveIdentity(w, q)
	})
	expectRule(t, r, "R9110-13.1.3-02.04", "if-modified-since", "warning")
	expectRule(t, r, "R9110-13.2.2-06.02", "if-unmodified-since", "fail")
}

func TestIgnoredIfRange(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		q.Header.Del("If-Range")
		staticRepresentation(w, q)
	})
	expectRule(t, r, "R9110-13.1.5-03.01", "if-range", "fail")
	expectRule(t, r, "R9110-13.1.5-03.01", "weak-if-range", "fail")
}

func TestMultipartRanges(t *testing.T) {
	const validType = "multipart/byteranges; boundary=test"
	for _, tc := range []struct{ name, ctype, body, id string }{
		{"no boundary", "multipart/byteranges", "", "R9110-15.3.7.2-01.02"},
		{"truncated delimiter", validType, "--test\r\nContent-Range: bytes 0-0/10\r\n\r\n0\r\n--test", "R9110-15.3.7.2-01.01"},
		{"broken body", validType, "unknown", "R9110-15.3.7.2-01.01"},
		{"no part type", validType, "--test\r\nContent-Range: bytes 0-0/10\r\n\r\n0\r\n--test--\r\n", "R9110-15.3.7.2-02.02"},
		{"no part range", validType, "--test\r\n\r\n0\r\n--test--\r\n", "R9110-15.3.7.2-01.04"},
		{"wrong part data", validType, "--test\r\nContent-Range: bytes 9-9/10\r\n\r\n0\r\n--test--\r\n", "R9110-15.3.7.2-01.04"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
				if q.Header.Get("Range") != "bytes=0-0,9-9" {
					staticRepresentation(w, q)
					return
				}
				w.Header().Set("Content-Type", tc.ctype)
				w.Header().Set("Content-Range", "bytes 0-0/10")
				w.WriteHeader(206)
				writeFixture(t, w, tc.body)
			})
			want := "fail"
			if tc.name == "no part type" {
				want = "warning"
			}
			expectRule(t, r, tc.id, "multi-range", want)
			expectRule(t, r, "R9110-15.3.7.2-01.03", "multi-range", "fail")
		})
	}
}

func TestSingleRangeCannotUseMultipart(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Range") == "" {
			serveIdentity(w, q)
			return
		}
		w.Header().Set("Content-Type", "multipart/byteranges; boundary=test")
		w.WriteHeader(206)
	})
	expectRule(t, r, "R9110-15.3.7.2-04.01", "single-range", "fail")
}

// RFC 9110 sections 15.3.7 and 15.4.5 require fields the origin would
// have sent on its 200. Only the ordinary GET carries these six fields.
func TestConditionalMetadataOmissions(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		switch {
		case q.Header.Get("If-None-Match") != "":
			raw(t, w, "HTTP/1.1 304 Not Modified\r\nConnection: close\r\nContent-Length: 9\r\n\r\nX")
		case q.Header.Get("Range") != "":
			raw(t, w, "HTTP/1.1 206 Partial Content\r\nConnection: close\r\nContent-Range: bytes 0-0/10\r\nContent-Length: 1\r\n\r\n0")
		default:
			w.Header().Set("Cache-Control", "private")
			w.Header().Set("Vary", "Accept-Encoding")
			w.Header().Set("Content-Location", "/file")
			w.Header().Set("ETag", "\"etag\"")
			w.Header().Set("Expires", "Thu, 01 Jan 2026 00:00:00 GMT")
			serveIdentity(w, q)
		}
	})
	for _, id := range []string{"R9110-15.3.7-01.01", "R9110-15.3.7-01.02", "R9110-15.3.7-01.03", "R9110-15.3.7-01.04", "R9110-15.3.7-01.05", "R9110-15.3.7-01.06"} {
		expectRule(t, r, id, "single-range", "fail")
	}
	for _, id := range []string{"R9110-15.4.5-04.01", "R9110-15.4.5-05.01", "R9110-15.4.5-06.01", "R9110-15.4.5-07.01", "R9110-15.4.5-08.01", "R9110-15.4.5-09.01", "R9110-15.4.5-01.02", "R9110-8.6-04.02", "R9112-6.3-01.04"} {
		expectRule(t, r, id, "not-modified", "fail")
	}
	expectRule(t, r, "R9110-14.2-07.01", "unsatisfied-range", "warning")
	expectRule(t, r, "R9110-13.2.1-03.01", "if-match-control", "fail")
	expectCoverageGap(t, r, "R9110-13.1.1-01.03", "unobservable")
}

func TestConditionalResponsesIgnored(t *testing.T) {
	handler := func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("ETag", "\"v1\"")
		serveIdentity(w, q)
	}
	target, opt := http2Fixture(t, "http2", false, handler)
	r := evaluate(t, target, opt)
	expectRule(t, r, "R9110-13.1.2-01.03", "weak-if-none-match", "fail")
	expectRule(t, r, "R9110-13.1.2-02.02", "not-modified", "fail")
}

func TestContentRangeFailures(t *testing.T) {
	for _, tc := range []struct{ value, id string }{
		{"", "R9110-15.3.7.1-01.01"},
		{"bytes bad", "R9110-14.4-02.01"},
		{"bytes 2-1/10", "R9110-14.4-02.02"},
		{"bytes 0-0/0", "R9110-14.4-02.03"},
		{"bytes 1-1/10", "R9110-15.3.7.1-01.02"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
				if q.Header.Get("Range") == "" {
					serveIdentity(w, q)
					return
				}
				if tc.value != "" {
					w.Header().Set("Content-Range", tc.value)
				}
				w.WriteHeader(206)
				writeFixture(t, w, "0")
			})
			expectRule(t, r, tc.id, "single-range", "fail")
		})
	}
}

func TestPartialContentLength(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Range") == "" {
			serveIdentity(w, q)
			return
		}
		raw(t, w, "HTTP/1.1 206 Partial Content\r\nConnection: close\r\nContent-Range: bytes 0-0/10\r\nContent-Length: 2\r\n\r\n0")
	})
	expectRule(t, r, "R9110-15.3.7-03.01", "single-range", "fail")
}

func TestChangedFileEvidence(t *testing.T) {
	target, opt := http3Fixture(t, "http3", func(w http.ResponseWriter, q *http.Request) {
		switch {
		case q.Header.Get("If-Unmodified-Since") != "" || q.Header.Get("If-Modified-Since") != "" || q.Header.Get("If-Range") != "":
			w.Header().Set("ETag", "\"edited\"")
			serveIdentity(w, q)
		case strings.Contains(q.Header.Get("Range"), ","):
			w.Header().Set("Content-Type", "multipart/byteranges; boundary=example")
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(206)
		default:
			staticRepresentation(w, q)
		}
	})
	r := evaluate(t, target, opt)
	for _, id := range []string{"R9110-13.1.3-02.04", "R9110-13.2.2-06.02", "R9110-13.1.5-03.01", "R9110-15.3.7.2-01.01"} {
		expectCoverageGap(t, r, id, "blocked")
	}
}

func TestIncompleteMultipart(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if !strings.Contains(q.Header.Get("Range"), ",") {
			staticRepresentation(w, q)
			return
		}
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer closeFixture(t, c)
		writeFixture(t, c, "HTTP/1.1 206 Partial Content\r\nContent-Type: multipart/byteranges; boundary=test\r\nConnection: close\r\n\r\n--test\r\n")
		waitForClientClose(t, c)
	}))
	defer s.Close()
	r := evaluate(t, fixture(t, s, "/file"), Options{Timeout: 300 * time.Millisecond})
	expectCoverageGap(t, r, "R9110-15.3.7.2-01.01", "blocked")
}

// RFC 9110 sections 13.1.3, 13.1.4 and 15.4.5.
func TestDatePreconditionStatus(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		switch {
		case q.Header.Get("If-Unmodified-Since") != "":
			w.WriteHeader(304)
		case q.Header.Get("If-Modified-Since") != "":
			w.WriteHeader(412)
		default:
			staticRepresentation(w, q)
		}
	})
	expectRule(t, r, "R9110-13.2.2-06.02", "if-unmodified-since", "fail")
	expectRule(t, r, "R9110-13.1.3-02.04", "if-modified-since", "warning")
}

func TestDateNotModifiedMetadata(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("If-Modified-Since") != "" {
			raw(t, w, "HTTP/1.1 304 Not Modified\r\nConnection: close\r\nContent-Length: 9\r\n\r\nX")
			return
		}
		staticRepresentation(w, q)
	})
	for _, id := range []string{"R9110-15.4.5-01.02", "R9110-15.4.5-06.01", "R9110-8.6-04.02"} {
		expectRule(t, r, id, "if-modified-since", "fail")
	}
}

// RFC 9110 sections 13.2.1 and 13.1.1. This origin rejects a different
// tag but treats a weak form of the current tag as a strong match.
func TestWeakIfMatchCompared(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("If-Match") == "W/\"v1\"" {
			q.Header.Del("If-Match")
		}
		staticRepresentation(w, q)
	})
	expectRule(t, r, "R9110-13.2.1-03.01", "if-match-control", "pass")
	expectRule(t, r, "R9110-13.1.1-01.03", "weak-if-match", "fail")
}

// RFC 9110 section 8.8.2.1. Compare dates within a response.
func TestModificationAfterOrigination(t *testing.T) {
	s := httptest.NewServer(closeCoded(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Date", "Thu, 01 Jan 2026 00:00:00 GMT")
		w.Header().Set("Last-Modified", "Thu, 01 Jan 2026 00:00:01 GMT")
		serveIdentity(w, q)
	}))
	defer s.Close()
	target := fixture(t, s, "/")
	const id = "R9110-8.8.2.1-02.01"
	expectCoverageGap(t, evaluate(t, target, Options{}), id, "not-exercised")
	clock := true
	target.Suites["http1"][0].HasClock = &clock
	expectRule(t, evaluate(t, target, Options{}), id, "get", "fail")
}

// RFC 9110 section 13.1.3. A stale date cannot override the wildcard.
func TestConditionalPrecedence(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("If-Modified-Since") != "" {
			q.Header.Del("If-None-Match")
		}
		staticRepresentation(w, q)
	})
	expectRule(t, r, "R9110-13.1.3-01.01", "if-none-match-precedence", "fail")
}

// RFC 9110 section 13.1.3. An invalid date cannot select 304.
func TestInvalidModificationDate(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if value := q.Header.Get("If-Modified-Since"); value != "" {
			if _, err := http.ParseTime(value); err != nil {
				w.WriteHeader(304)
				return
			}
		}
		staticRepresentation(w, q)
	})
	expectRule(t, r, "R9110-13.1.3-01.03", "invalid-if-modified-since", "fail")
}

// RFC 9110 section 13.1.5. If-Range by itself cannot select partial content.
func TestIfRangeAlone(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("If-Range") != "" && q.Header.Get("Range") == "" {
			w.WriteHeader(206)
			return
		}
		staticRepresentation(w, q)
	})
	expectRule(t, r, "R9110-13.1.5-01.01", "if-range-alone", "fail")
}

// RFC 9110 section 14.2. An unknown range unit is not an unsatisfied byte range.
func TestUnknownRangeUnit(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if unit := q.Header.Get("Range"); unit != "" && !strings.HasPrefix(unit, "bytes=") {
			w.WriteHeader(416)
			return
		}
		staticRepresentation(w, q)
	})
	expectRule(t, r, "R9110-14.2-02.03", "unknown-range-unit", "fail")
}

// RFC 9110 section 14.2. Only GET defines range handling.
func TestRangeOnHead(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "HEAD" && q.Header.Get("Range") != "" {
			w.WriteHeader(206)
			return
		}
		staticRepresentation(w, q)
	})
	expectRule(t, r, "R9110-14.2-02.02", "head-range", "fail")
}

// RFC 9110 sections 5.6.7 and 8.8.2.1. The leap second falls strictly
// between the last regular second of December and January midnight.
func TestLeapSecondOrder(t *testing.T) {
	const leap = "Sat, 31 Dec 2016 23:59:60 GMT"
	for _, tc := range []struct{ date, modified, outcome string }{
		{"Sat, 31 Dec 2016 23:59:59 GMT", leap, "fail"},
		{leap, leap, "pass"},
		{leap, "Sun, 01 Jan 2017 00:00:00 GMT", "fail"},
		{"Sun, 01 Jan 2017 00:00:00 GMT", leap, "pass"},
	} {
		s := httptest.NewServer(closeCoded(func(w http.ResponseWriter, q *http.Request) {
			w.Header().Set("Date", tc.date)
			w.Header().Set("Last-Modified", tc.modified)
			serveIdentity(w, q)
		}))
		target := fixture(t, s, "/")
		target.Suites["http1"][0].HasClock = new(true)
		r := evaluate(t, target, Options{})
		s.Close()
		expectRule(t, r, "R9110-8.8.2.1-02.01", "get", tc.outcome)
	}
}

func TestLeapSecondPreconditions(t *testing.T) {
	const leap = "Sat, 31 Dec 2016 23:59:60 GMT"
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Last-Modified", leap)
		if q.Header.Get("If-Modified-Since") == leap {
			w.WriteHeader(304)
			return
		}
		if q.Header.Get("If-None-Match") == "*" {
			if since := q.Header.Get("If-Modified-Since"); since == "" || since == "Sat, 31 Dec 2016 23:59:59 GMT" {
				w.WriteHeader(304)
				return
			}
		}
		serveIdentity(w, q)
	})
	expectRule(t, r, "R9110-13.1.3-02.04", "if-modified-since", "pass")
	expectRule(t, r, "R9110-13.1.3-01.01", "if-none-match-precedence", "pass")
}

// RFC 9110 sections 8.6 and 15.4.5. A 304 can preserve precedence
// while violating the length and metadata rules on the same response.
func TestPrecedenceResponseMetadata(t *testing.T) {
	handler := func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("If-None-Match") != "" && q.Header.Get("If-Modified-Since") != "" {
			if q.ProtoMajor == 1 {
				raw(t, w, "HTTP/1.1 304 Not Modified\r\nContent-Length: 99\r\nConnection: close\r\n\r\n")
			} else {
				w.WriteHeader(304)
			}
			return
		}
		staticRepresentation(w, q)
	}
	h2, o2 := http2Fixture(t, "http2", false, handler)
	h3, o3 := http3Fixture(t, "http3", handler)
	const scenario = "if-none-match-precedence"
	plain := publicOrigin(t, handler)
	for _, r := range []Report{plain, evaluate(t, h2, o2), evaluate(t, h3, o3)} {
		expectRule(t, r, "R9110-13.1.3-01.01", scenario, "pass")
		expectRule(t, r, "R9110-15.4.5-06.01", scenario, "fail")
	}
	expectRule(t, plain, "R9110-8.6-04.02", scenario, "fail")
}

// RFC 9110 section 9.3.2 applies to the second HEAD as well.
func TestRangeHeadBody(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "HEAD" && q.Header.Get("Range") != "" {
			raw(t, w, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n"+identity)
			return
		}
		staticRepresentation(w, q)
	})
	expectRule(t, r, "R9110-9.3.2-01.01", "head-range", "fail")
}

// RFC 9110 section 14.2. A 200 alone does not establish that Range
// was ignored, and an error page can have a different media type.
func TestHeadRangeEvidence(t *testing.T) {
	for _, tc := range []struct {
		name  string
		code  int
		value string
	}{
		{"partial metadata", 200, "bytes 0-0/10"},
		{"error page", 416, "bytes */10"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
				if q.Method == "HEAD" && q.Header.Get("Range") != "" {
					w.Header().Set("Content-Range", tc.value)
					if tc.code == 200 {
						w.Header().Set("Content-Length", "1")
					} else {
						w.Header().Set("Content-Type", "text/html")
					}
					w.WriteHeader(tc.code)
					return
				}
				staticRepresentation(w, q)
			})
			expectRule(t, r, "R9110-14.2-02.02", "head-range", "fail")
		})
	}
}

// RFC 9110 section 8.6 limits the 304 length check to conditional GET.
func TestRangeAloneDoesNotTriggerConditionalLength(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "GET" && q.Header.Get("Range") == "bytes=0-0" {
			raw(t, w, "HTTP/1.1 304 Not Modified\r\nContent-Length: 9\r\nConnection: close\r\n\r\n")
			return
		}
		serveIdentity(w, q)
	})
	expectRule(t, r, "R9110-15.4.5-01.02", "single-range", "pass")
	for _, f := range r.Findings {
		if f.Rule == "R9110-8.6-04.02" && f.Scenario == "single-range" {
			t.Errorf("unexpected 304 length verdict %s", f.Outcome)
		}
	}
}

// RFC 9110 section 14.2. A length change alone cannot establish
// whether a Range field on HEAD influenced the response.
func TestHeadRangeLengthOnly(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "HEAD" {
			w.Header().Set("Content-Length", "10")
			if q.Header.Get("Range") != "" {
				w.Header().Set("Content-Length", "1")
			}
			return
		}
		serveIdentity(w, q)
	})
	expectScenarioGap(t, r, "R9110-14.2-02.02", "head-range", "unobservable")
	for _, f := range r.Findings {
		if f.Rule == "R9110-14.2-02.02" && f.Scenario == "head-range" {
			t.Errorf("unexpected HEAD range verdict %s", f.Outcome)
		}
	}
}

// RFC 9110 section 13.1.4. The control file is newer than the stale date.
func TestUnmodifiedSinceIgnored(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("If-Unmodified-Since") != "" {
			w.WriteHeader(412)
			return
		}
		staticRepresentation(w, q)
	})
	expectRule(t, r, "R9110-13.1.4-01.01", "if-match-precedence", "fail")
	expectRule(t, r, "R9110-13.1.4-01.02", "invalid-if-unmodified-since", "fail")
}

func TestEmptyTagListElement(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if strings.Contains(q.Header.Get("If-None-Match"), ", ,") {
			q.Header.Del("If-None-Match")
		}
		staticRepresentation(w, q)
	})
	expectRule(t, r, "R9110-5.6.1-01.01", "empty-list-element", "fail")
}

func TestObsoleteDatesIgnored(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		date := q.Header.Get("If-Unmodified-Since")
		if strings.Contains(date, "Dec-25") || strings.HasPrefix(date, "Wed Dec") {
			q.Header.Del("If-Unmodified-Since")
		}
		staticRepresentation(w, q)
	})
	for _, scenario := range []string{"date-rfc850", "date-asctime"} {
		expectRule(t, r, "R9110-5.6.7-02.01", scenario, "fail")
	}
}

// RFC 9110 section 13.1.4. A wildcard rejection alone cannot implicate the date.
func TestWildcardRejectedIndependently(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		q.Header.Del("If-Unmodified-Since")
		if q.Header.Get("If-Match") == "*" {
			w.WriteHeader(412)
			return
		}
		staticRepresentation(w, q)
	})
	expectScenarioGap(t, r, "R9110-13.1.4-01.01", "if-match-precedence", "unobservable")
}

// RFC 9110 section 5.6.7. A two-digit year can refer to a different century.
func TestAmbiguousRFC850Year(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		prepareFileRequest(q)
		http.ServeContent(w, q, "f.txt", time.Date(1901, 2, 1, 0, 0, 0, 0, time.UTC), strings.NewReader(identity))
	})
	expectRule(t, r, "R9110-5.6.7-02.01", "date-asctime", "pass")
	expectScenarioGap(t, r, "R9110-5.6.7-02.01", "date-rfc850", "unobservable")
}

// RFC 9110 sections 5.6.7 and 13.1.3. Use both sides of the modification time.
func TestDateFormatsWithModifiedSinceOnly(t *testing.T) {
	for _, tc := range []struct {
		ignoreOld bool
		outcome   string
	}{{false, "pass"}, {true, "fail"}} {
		r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
			q.Header.Del("If-Unmodified-Since")
			date := q.Header.Get("If-Modified-Since")
			if tc.ignoreOld && (strings.Contains(date, "Jan-26") || strings.HasPrefix(date, "Thu Jan")) {
				q.Header.Del("If-Modified-Since")
			}
			staticRepresentation(w, q)
		})
		const id = "R9110-5.6.7-02.01"
		expectRule(t, r, id, "date-imf", "pass")
		for _, scenario := range []string{"date-rfc850", "date-asctime"} {
			expectRule(t, r, id, scenario, "pass")
			expectRule(t, r, id, scenario+"-equal", tc.outcome)
		}
	}
}

// RFC 9112 section 4. A non-HTTP reply cannot establish which precondition won.
func TestInvalidPreconditionStatus(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("If-Match") == "*" && q.Header.Get("If-Unmodified-Since") != "" {
			raw(t, w, "NOTHTTP 412 Bad\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		staticRepresentation(w, q)
	})
	expectRule(t, r, "R9112-4-01.01", "if-match-precedence", "fail")
	expectScenarioGap(t, r, "R9110-13.1.4-01.01", "if-match-precedence", "blocked")
}

// RFC 9110 section 5.6.7 applies to recipients that parse timestamps.
// Exact string equality alone cannot establish that prerequisite.
func TestDateStringEqualityOnly(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		q.Header.Del("If-Unmodified-Since")
		if q.Header.Get("If-Modified-Since") != "Thu, 01 Jan 2026 00:00:00 GMT" {
			q.Header.Del("If-Modified-Since")
		}
		staticRepresentation(w, q)
	})
	const id = "R9110-5.6.7-02.01"
	expectScenarioGap(t, r, id, "date-imf", "unobservable")
	for _, f := range r.Findings {
		if f.Rule == id {
			t.Errorf("no evidence of date parsing, got %v", f)
		}
	}
}
