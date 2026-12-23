package verify

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/qpack"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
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
				expectRule(t, r, ifNoneMatchRule, "hpack-incremental-control", "fail")
				expectScenarioGap(t, r, "R7541-6.2.1-01.01", "hpack-incremental", "unobservable")
				expectScenarioGap(t, r, "R7541-6.2.2-01.01", "hpack-literal", "unobservable")
				expectScenarioGap(t, r, "R7541-6.2.3-01.01", "hpack-never", "unobservable")
				expectScenarioGap(t, r, "R7541-5.2-04.01", "hpack-huffman", "unobservable")
				expectScenarioGap(t, r, "R7541-6.3-02.01", "hpack-zero", "unobservable")
				expectScenarioGap(t, r, "R9113-6.10-02.01", "hpack-continuation", "unobservable")
				expectScenarioGap(t, r, "R9113-6.2-03.01", "hpack-padded-priority", "unobservable")
			} else {
				target, opt := http3Fixture(t, proto, handler)
				r := evaluate(t, target, opt)
				expectRule(t, r, "R9114-4.3.1-04.01", "host-only", "fail")
				expectRule(t, r, ifNoneMatchRule, "qpack-static-control", "fail")
				expectScenarioGap(t, r, "R9204-4.5.2-01.01", "qpack-static", "unobservable")
				expectScenarioGap(t, r, "R9204-4.5.4-01.01", "qpack-name", "unobservable")
				expectScenarioGap(t, r, "R9204-4.5.6-01.01", "qpack-literal", "unobservable")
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
	expectScenarioGap(t, evaluate(t, target, opt), "R7541-6.1-01.01", "hpack-dynamic", "unobservable")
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

// The origin accepts ordinary indexed pseudo-fields but rejects the
// alternate literal encoding. The application still handles repeated tags.
func TestLiteralHPACKRejection(t *testing.T) {
	r := codingOrigin2(t, false)
	expectScenarioGap(t, r, "R7541-6.2.1-01.01", "hpack-incremental", "unobservable")
	expectRule(t, r, "R7541-6.2.2-01.01", "hpack-literal", "fail")
	expectScenarioGap(t, r, "R7541-6.2.3-01.01", "hpack-never", "unobservable")
	expectScenarioGap(t, r, "R7541-5.2-04.01", "hpack-huffman", "unobservable")
	expectScenarioGap(t, r, "R7541-6.3-02.01", "hpack-zero", "unobservable")
	expectScenarioGap(t, r, "R9113-6.10-02.01", "hpack-continuation", "unobservable")
	expectScenarioGap(t, r, "R9113-6.2-03.01", "hpack-padded-priority", "unobservable")
}

func TestIndexedHPACKRejection(t *testing.T) {
	expectRule(t, codingOrigin2(t, true), "R7541-6.1-01.01", "hpack-dynamic", "fail")
}

func codingOrigin2(t *testing.T, indexed bool) Report {
	t.Helper()
	server := wireServer(t, func(f *http2.Framer, _ net.Conn) error {
		block, err := fixtureBlock2(f)
		if err != nil {
			return nil
		}
		if err = f.WriteSettings(); err != nil {
			return nil
		}
		return conditionalReply2(f, block, indexed)
	})
	defer server.Close()
	return evaluate(t, protocolTarget(t, server, "http2", "HTTP/2"), Options{Timeout: 500 * time.Millisecond})
}

// On the next stream reject index 62 but accept a repeated literal.
func indexedReply2(f *http2.Framer) error {
	for {
		frame, err := f.ReadFrame()
		if err != nil {
			return nil
		}
		if h, ok := frame.(*http2.HeadersFrame); ok {
			if bytes.HasSuffix(h.HeaderBlockFragment(), []byte{0xbe}) {
				return codingReply2(f, 3, 400)
			}
			return codingReply2(f, 3, 304)
		}
	}
}

func codingReply2(f *http2.Framer, id uint32, status int) error {
	// RFC 7541 Appendix A. Static status indexes and a literal ETag.
	code := map[int]byte{200: 0x88, 304: 0x8b, 400: 0x8c}[status]
	block := append([]byte{code, 0x0f, 19, 4}, "\"v1\""...)
	if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: id, EndHeaders: true, EndStream: status != 200, BlockFragment: block}); err != nil {
		return err
	}
	if status == 200 {
		return f.WriteData(id, true, []byte(identity))
	}
	return nil
}

func TestLiteralQPACKRejection(t *testing.T) {
	r := qpackOrigin(t, false)
	expectScenarioGap(t, r, "R9204-4.5.2-01.01", "qpack-static", "unobservable")
	expectScenarioGap(t, r, "R9204-4.5.4-01.01", "qpack-name", "unobservable")
	expectRule(t, r, "R9204-4.5.6-01.01", "qpack-literal", "fail")
}

func TestQPACKVariantRejection(t *testing.T) {
	r := qpackOrigin(t, true)
	expectRule(t, r, "R9204-4.5.6-01.01", "qpack-literal", "pass")
	expectRule(t, r, "R9204-4.5.2-01.01", "qpack-static", "fail")
	expectRule(t, r, "R9204-4.5.4-01.01", "qpack-name", "fail")
}

func qpackOrigin(t *testing.T, acceptLiteral bool) Report {
	t.Helper()
	target, opt := rawHTTP3Fixture(t, "http3", func(t *testing.T, c *quic.Conn) {
		s, err := c.AcceptStream(t.Context())
		if err != nil {
			return
		}
		defer closeFixture(t, s)
		data, err := io.ReadAll(s)
		if err != nil {
			return
		}
		status := codingStatus3(data, acceptLiteral)
		if writeFields3(s, []hpack.HeaderField{{Name: ":status", Value: status}, {Name: "etag", Value: "\"v1\""}}) == nil && status == "200" {
			_, _ = io.WriteString(s, "\x00\x0a"+identity)
		}
	})
	opt.Timeout = 500 * time.Millisecond
	return evaluate(t, target, opt)
}

func codingStatus3(data []byte, acceptLiteral bool) string {
	plain := bytes.Contains(data, []byte(":method")) && bytes.Contains(data, []byte("if-none-match"))
	if bytes.Contains(data, []byte(":scheme")) && (!acceptLiteral || !plain) {
		return "400"
	}
	r := bytes.NewReader(data)
	kind, err := quicvarint.Read(r)
	if err != nil || kind != 1 {
		return "400"
	}
	n, err := quicvarint.Read(r)
	if err != nil || n > uint64(r.Len()) {
		return "400"
	}
	decode := qpack.NewDecoder().Decode(data[len(data)-r.Len():][:n])
	for {
		h, err := decode()
		if err != nil {
			return "200"
		}
		if h.Name == "if-none-match" && h.Value == "\"v1\"" {
			return "304"
		}
	}
}

func conditionalReply2(f *http2.Framer, block []byte, indexed bool) error {
	reject := !indexed && bytes.Contains(block, []byte(":method"))
	fields, err := hpack.NewDecoder(4096, nil).DecodeFull(block)
	if err != nil {
		return nil
	}
	for _, h := range fields {
		if h.Name == "if-none-match" && h.Value == "\"v1\"" {
			if reject {
				return codingReply2(f, 1, 400)
			}
			if err = codingReply2(f, 1, 304); err != nil || !indexed {
				return nil
			}
			return indexedReply2(f)
		}
	}
	return codingReply2(f, 1, 200)
}

// RFC 9110 section 15.4.5. Both streams are conditional GETs, so both
// responses must carry the ETag sent with the corresponding 200.
func TestFirstHPACKResponse(t *testing.T) {
	r := hpackInsertionOrigin(t, func(f *http2.Framer) error {
		if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, EndStream: true, BlockFragment: []byte{0x8b}}); err != nil {
			return nil
		}
		return validSecondResponse(f)
	})
	expectRule(t, r, "R9110-15.4.5-06.01", "hpack-dynamic-first", "fail")
	expectRule(t, r, "R9110-15.4.5-06.01", dynamicHPACK, "pass")
}

func validSecondResponse(f *http2.Framer) error {
	for {
		frame, err := f.ReadFrame()
		if err != nil {
			return nil
		}
		if h, ok := frame.(*http2.HeadersFrame); ok && h.StreamID == 3 {
			return codingReply2(f, 3, 304)
		}
	}
}

func TestSilentCodingVariant(t *testing.T) {
	server := wireServer(t, func(f *http2.Framer, _ net.Conn) error {
		block, err := fixtureBlock2(f)
		if err != nil {
			return nil
		}
		if err = f.WriteSettings(); err != nil {
			return err
		}
		if bytes.Contains(block, []byte("\x10\x0dif-none-match")) {
			for {
				if _, err := f.ReadFrame(); err != nil {
					return nil
				}
			}
		}
		return conditionalReply2(f, block, true)
	})
	defer server.Close()
	r := evaluate(t, protocolTarget(t, server, "http2", "HTTP/2"), Options{Timeout: 500 * time.Millisecond})
	expectScenarioGap(t, r, "R7541-6.2.3-01.01", "hpack-never", "blocked")
}

// The origin accepts the plain literal control. Only the changes to the
// conditional field representation or frame layout trigger rejection.
func TestHPACKVariantRejection(t *testing.T) {
	server := wireOrigin(t, func(f *http2.Framer, _ net.Conn, in *bufio.Reader) error {
		header, err := in.Peek(5)
		if err != nil || header[3] != byte(http2.FrameHeaders) {
			return nil
		}
		flags := http2.Flags(header[4])
		block, err := fixtureBlock2(f)
		if err != nil || len(block) == 0 {
			return nil
		}
		if err = f.WriteSettings(); err != nil {
			return err
		}
		plain := flags.Has(http2.FlagHeadersEndHeaders) && !flags.Has(http2.FlagHeadersPadded) &&
			block[0] == 0 && bytes.Contains(block, []byte("\x00\x0dif-none-match"))
		return conditionalReply2(f, block, plain)
	})
	defer server.Close()
	r := evaluate(t, protocolTarget(t, server, "http2", "HTTP/2"), Options{Timeout: 500 * time.Millisecond})
	expectRule(t, r, "R7541-6.2.2-01.01", "hpack-literal", "pass")
	expectRule(t, r, "R7541-6.2.1-01.01", "hpack-incremental", "fail")
	expectRule(t, r, "R7541-6.2.3-01.01", "hpack-never", "fail")
	expectRule(t, r, "R7541-5.2-04.01", "hpack-huffman", "fail")
	expectRule(t, r, "R7541-6.3-02.01", "hpack-zero", "fail")
	expectRule(t, r, "R9113-6.10-02.01", "hpack-continuation", "fail")
	expectRule(t, r, "R9113-6.2-03.01", "hpack-padded-priority", "fail")
}

// RFC 9110 section 10.2.1. Stream 1 targets the file that accepted GET.
func TestFirstHPACKAllow(t *testing.T) {
	r := hpackInsertionOrigin(t, func(f *http2.Framer) error {
		h, err := requestHeaders2([]wireField{{":status", "405"}, {"allow", "POST"}}, false)
		if err != nil {
			return err
		}
		return f.WriteHeaders(h)
	})
	expectRule(t, r, "R9110-10.2.1-01.01", "hpack-dynamic-first", "fail")
}

func hpackInsertionOrigin(t *testing.T, reply func(*http2.Framer) error) Report {
	t.Helper()
	server := wireServer(t, func(f *http2.Framer, _ net.Conn) error {
		block, err := fixtureBlock2(f)
		if err != nil {
			return nil
		}
		if err = f.WriteSettings(); err != nil {
			return err
		}
		if bytes.Contains(block, []byte("\x40\x0dif-none-match")) {
			return reply(f)
		}
		return conditionalReply2(f, block, true)
	})
	defer server.Close()
	return evaluate(t, protocolTarget(t, server, "http2", "HTTP/2"), Options{Timeout: 500 * time.Millisecond})
}

// RFC 7541 section 4.2. A completed control that cannot establish
// a reusable index leaves the comparison inconclusive.
func TestDynamicHPACKControlAnswered(t *testing.T) {
	var insertions atomic.Int32
	r := hpackInsertionOrigin(t, func(f *http2.Framer) error {
		if insertions.Add(1) == 1 {
			if err := codingReply2(f, 1, 304); err != nil {
				return err
			}
			return indexedReply2(f)
		}
		return codingReply2(f, 1, 200)
	})
	expectScenarioGap(t, r, "R7541-6.1-01.01", "hpack-dynamic-control", "unobservable")
}
