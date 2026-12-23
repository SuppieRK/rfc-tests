package verify

import (
	"net/http"
	"sync"
	"testing"
)

func TestHeaderCasesCodingProtocols(t *testing.T) {
	for _, proto := range []string{"http2", "http3"} {
		t.Run(proto, func(t *testing.T) {
			handler := func(w http.ResponseWriter, q *http.Request) {
				if q.Header.Get("TE") == "trailers" {
					w.WriteHeader(400)
					return
				}
				staticRepresentation(w, q)
			}
			if proto == "http2" {
				target, opt := http2Fixture(t, proto, false, handler)
				r := evaluate(t, target, opt)
				expectRule(t, r, "R9113-8.2.2-02.02", "te-trailers", "fail")
				expectRule(t, r, "R9113-8.3.1-02.03", "host-only", "pass")
				expectRule(t, r, "R7541-6.1-01.01", "hpack-dynamic", "pass")
				expectRule(t, r, "R9113-3.4-02.01", "hpack-dynamic", "pass")
				expectRule(t, r, "R7541-6.2.1-01.01", "hpack-incremental", "pass")
				expectRule(t, r, "R7541-6.2.2-01.01", "hpack-literal", "pass")
				expectRule(t, r, "R7541-6.2.3-01.01", "hpack-never", "pass")
				expectRule(t, r, "R7541-5.2-04.01", "hpack-huffman", "pass")
				expectRule(t, r, "R7541-6.3-02.01", "hpack-zero", "pass")
				expectRule(t, r, "R9113-6.10-02.01", "hpack-continuation", "pass")
				expectRule(t, r, "R9113-6.2-03.01", "hpack-padded-priority", "pass")
			} else {
				target, opt := http3Fixture(t, proto, handler)
				r := evaluate(t, target, opt)
				expectRule(t, r, "R9114-4.2-04.02", "te-trailers", "fail")
				expectRule(t, r, "R9114-4.3.1-04.01", "host-only", "pass")
				expectRule(t, r, "R9204-4.5.2-01.01", "qpack-static", "pass")
				expectScenarioGap(t, r, "R9204-4.5.2-01.01", "qpack-dynamic", "inapplicable")
				expectRule(t, r, "R9204-4.5.4-01.01", "qpack-name", "pass")
				expectRule(t, r, "R9204-4.5.6-01.01", "qpack-literal", "pass")
				expectRule(t, r, "R9204-4.5.6-01.01", "qpack-huffman", "pass")
			}
		})
	}
}
func TestHeaderCasesOpening(t *testing.T) {
	r := openingOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Upgrade") == "WebSocket" || q.Header.Get("Connection") == "upgrade" {
			w.WriteHeader(400)
			return
		}
		raw(t, w, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: "+acceptValue(q.Header.Get(webSocketKey))+"\r\n\r\n")
	})
	expectRule(t, r, "R6455-4.2.1-03.01", "opening-upgrade-case", "fail")
	expectRule(t, r, "R6455-4.2.1-04.01", "opening-connection-list", "pass")
	expectRule(t, r, "R6455-4.2.1-04.01", "opening-connection-lower", "fail")
	expectRule(t, r, "R6455-4.2.1-01.01", "opening-no-upgrade", "fail")
	expectRule(t, r, "R6455-4.2.1-01.01", "opening-no-connection", "fail")
}

// A faulty origin honors the first matching GET and loses the
// condition on subsequent requests for the same representation.
func TestHeaderCasesLostTag(t *testing.T) {
	for _, proto := range []string{"http2", "http3"} {
		t.Run(proto, func(t *testing.T) {
			handler := losesRepeatedCondition()
			if proto == "http2" {
				target, opt := http2Fixture(t, proto, false, handler)
				r := evaluate(t, target, opt)
				expectRule(t, r, "R7541-6.2.1-01.01", "hpack-incremental", "fail")
				expectRule(t, r, "R7541-6.2.2-01.01", "hpack-literal", "fail")
				expectRule(t, r, "R7541-6.2.3-01.01", "hpack-never", "fail")
				expectRule(t, r, "R7541-5.2-04.01", "hpack-huffman", "fail")
				expectRule(t, r, "R7541-6.3-02.01", "hpack-zero", "fail")
				expectRule(t, r, "R9113-6.10-02.01", "hpack-continuation", "fail")
				expectRule(t, r, "R9113-6.2-03.01", "hpack-padded-priority", "fail")
			} else {
				target, opt := http3Fixture(t, proto, handler)
				r := evaluate(t, target, opt)
				expectRule(t, r, "R9114-4.3.1-04.01", "host-only", "fail")
				expectRule(t, r, "R9204-4.5.2-01.01", "qpack-static", "fail")
				expectRule(t, r, "R9204-4.5.4-01.01", "qpack-name", "fail")
				expectRule(t, r, "R9204-4.5.6-01.01", "qpack-literal", "fail")
			}
		})
	}
}

func TestHeaderCasesLostDynamicEntry(t *testing.T) {
	var seen sync.Map
	target, opt := http2Fixture(t, "http2", false, func(w http.ResponseWriter, q *http.Request) {
		if _, repeated := seen.LoadOrStore(q.RemoteAddr, true); repeated {
			q.Header.Del("If-None-Match")
		}
		staticRepresentation(w, q)
	})
	expectRule(t, evaluate(t, target, opt), "R7541-6.1-01.01", "hpack-dynamic", "fail")
}

func losesRepeatedCondition() http.HandlerFunc {
	var seen sync.Map
	return func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Host") != "" {
			w.WriteHeader(400)
			return
		}
		if q.Method == "GET" && q.Header.Get("If-None-Match") == "\"v1\"" {
			if _, cached := seen.LoadOrStore(q.URL.Path, true); cached {
				q.Header.Del("If-None-Match")
			}
		}
		staticRepresentation(w, q)
	}
}

func TestHeaderCasesStreamStatusEvidence(t *testing.T) {
	target, opt := http2Fixture(t, "http2", false, func(w http.ResponseWriter, q *http.Request) {
		switch {
		case q.Header.Get("TE") == "trailers":
			w.WriteHeader(429)
		case q.Header.Get("Range") == "Bytes=0-0":
			w.WriteHeader(422)
		case q.Header.Get("If-None-Match") == "\"rfc-tests-previous\",\"v1\"":
			w.WriteHeader(415)
		default:
			staticRepresentation(w, q)
		}
	})
	r := evaluate(t, target, opt)
	expectScenarioGap(t, r, "R9113-8.2.2-02.02", "te-trailers", "unobservable")
	expectRule(t, r, "R9110-14.1-04.01", "range-unit-case", "fail")
	expectRule(t, r, "R9110-13.1.2-01.03", "if-none-match-compact", "fail")
}

func TestHeaderCasesOpeningStatusEvidence(t *testing.T) {
	r := openingOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Upgrade") == "WebSocket" {
			w.WriteHeader(429)
			return
		}
		raw(t, w, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: "+acceptValue(q.Header.Get(webSocketKey))+"\r\n\r\n")
	})
	expectScenarioGap(t, r, "R6455-4.2.1-03.01", "opening-upgrade-case", "unobservable")
}

// The client stops a framed response at its capture limit. The prefix
// cannot establish whether the complete coding decodes successfully.
func TestHeaderCasesGzipCaptureLimit(t *testing.T) {
	target, opt := http2Fixture(t, "http2", false, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Accept-Encoding") == "gzip" {
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(make([]byte, 300<<10))
			return
		}
		serveIdentity(w, q)
	})
	r := evaluate(t, target, opt)
	for _, f := range r.Findings {
		if f.Rule == "R9110-8.4-05.01" && f.Scenario == "gzip-vary" {
			t.Fatal("truncated capture produced a coding verdict")
		}
	}
	expectCoverageGap(t, r, "R9110-12.5.3-12.01", "unobservable")
}
