package verify

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"github.com/quic-go/qpack"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/SuppieRK/rfc-tests/contracts"
)

func protocolTarget(t *testing.T, server *httptest.Server, category, protocol string) contracts.Target {
	t.Helper()
	target := fixture(t, server, "/file")
	target.Endpoints[0].Protocol = protocol
	f := target.Suites["http1"][0]
	switch category {
	case "sse":
		f.Sample = "finite"
		f.Path = "/events"
	case "websocket":
		f.Mode = "upgrade"
		f.Path = "/websocket"
	}
	target.Suites = map[string][]contracts.Fixture{category: {f}}
	return target
}

func TestEventStream(t *testing.T) {
	for _, tc := range []struct {
		name, ctype, body, rule string
		exit                    int
	}{
		{"valid", "Text/Event-Stream; charset=utf-8", "\uFEFFdata: ok\r\n\r\n", "SSE-06", 0},
		{"invalid encoding", "text/event-stream", "data: \xff\n\n", "SSE-04", 1},
		{"unfinished", "text/event-stream", "data: x\n", "SSE-06", 1},
		{"charset", "text/event-stream; charset=iso-8859-1", "data: hi\n\n", "SSE-03", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
				if q.URL.Path != "/events" || q.Header.Get("Accept") != "text/event-stream" {
					t.Error("wrong request")
				}
				w.Header().Set("Content-Type", tc.ctype)
				writeFixture(t, w, tc.body)
			}))
			defer s.Close()
			r := evaluate(t, protocolTarget(t, s, "sse", "HTTP/1.1"), Options{})
			if r.ExitCode() != tc.exit || r.Violations["RFC"] != 0 || r.Violations["WHATWG-HTML"] != tc.exit {
				t.Fatal(r.ExitCode(), r.Scopes, r.Gaps)
			}
			expectEventRule(t, r, tc.rule, tc.exit)
		})
	}
}

func expectEventRule(t *testing.T, r Report, rule string, exit int) {
	t.Helper()
	for _, f := range r.Findings {
		if f.Standard != "WHATWG-HTML" {
			t.Fatal(f)
		}
		if f.Rule == rule && ((exit == 1) == (f.Outcome == "fail")) {
			return
		}
	}
	t.Fatalf("no %s result", rule)
}

func TestStreamFixtures(t *testing.T) {
	var vectors struct {
		Cases []struct {
			ID, End, Expected string
			ReadsHex          []string
		}
	}
	src, err := os.ReadFile("../../testdata/sse-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(src, &vectors); err != nil || len(vectors.Cases) != 18 {
		t.Fatal(err)
	}
	for _, v := range vectors.Cases {
		t.Run(v.ID, func(t *testing.T) {
			chunks := decodeChunks(t, v.ReadsHex)
			raw := bytes.Join(chunks, nil)
			check := func(parts [][]byte) {
				t.Helper()
				if got := runStreamFixture(t, parts, len(raw), v.End); got != v.Expected {
					t.Fatalf("got %s, want %s", got, v.Expected)
				}
			}
			check(chunks)
			for i := 0; i <= len(raw); i++ {
				check([][]byte{raw[:i], raw[i:]})
			}
		})
	}
}

func decodeChunks(t *testing.T, reads []string) [][]byte {
	t.Helper()
	var chunks [][]byte
	for _, h := range reads {
		b, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		chunks = append(chunks, b)
	}
	return chunks
}

func runStreamFixture(t *testing.T, parts [][]byte, size int, end string) string {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		if end != "clean" {
			w.Header().Set("Content-Length", strconv.Itoa(size+1))
		}
		w.WriteHeader(200)
		for _, b := range parts {
			if _, err := w.Write(b); err != nil {
				t.Error(err)
				return
			}
			w.(http.Flusher).Flush()
		}
	}))
	defer s.Close()
	r := evaluate(t, protocolTarget(t, s, "sse", "HTTP/1.1"), Options{})
	return eventOutcome(r)
}

func eventOutcome(r Report) string {
	got := ""
	if r.ExitCode() == 2 {
		got = "inconclusive"
	}
	for _, f := range r.Findings {
		if f.Outcome == "fail" {
			got = f.Rule
			break
		}
		if f.Rule == "SSE-06" && f.Outcome == "pass" {
			got = "valid"
		}
	}
	return got
}

func trustServer(t *testing.T, s *httptest.Server, b *contracts.Binding, alpn string) Options {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "local.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	b.ServerName, b.Trust, b.ALPN = "example.com", "local", alpn
	b.Transport = "tls/tcp"
	return Options{CADir: dir}
}

func http2Fixture(t *testing.T, category string, secure bool, handler http.HandlerFunc) (contracts.Target, Options) {
	t.Helper()
	s := httptest.NewUnstartedServer(strictStreamFields(handler))
	if secure {
		s.EnableHTTP2 = true
		s.StartTLS()
	} else {
		s.Config.Protocols = new(http.Protocols)
		s.Config.Protocols.SetUnencryptedHTTP2(true)
		s.Start()
	}
	t.Cleanup(s.Close)
	target := protocolTarget(t, s, category, "HTTP/2")
	var opt Options
	if secure {
		opt = trustServer(t, s, &target.Endpoints[0], "h2")
	}
	return target, opt
}

func TestHTTP2EventStream(t *testing.T) {
	for _, secure := range []bool{false, true} {
		target, opt := http2Fixture(t, "sse", secure, func(w http.ResponseWriter, q *http.Request) {
			if q.ProtoMajor != 2 || (q.TLS != nil) != secure || q.Header.Get("Accept") != "text/event-stream" {
				t.Errorf("unexpected event stream request over %s, TLS %t", q.Proto, q.TLS != nil)
			}
			w.Header().Set("Content-Type", "text/event-stream")
			writeFixture(t, w, "data: ok\n\n")
		})
		r := evaluate(t, target, opt)
		if r.ExitCode() != 0 {
			t.Fatal(secure, r.Scopes, r.Gaps)
		}
		expectRule(t, r, "SSE-06", "event-stream", "pass")
	}
}

func TestHTTP2(t *testing.T) {
	for _, secure := range []bool{false, true} {
		var calls atomic.Int32
		target, opt := http2Fixture(t, "http2", secure, func(w http.ResponseWriter, q *http.Request) {
			serveHTTP2File(t, w, q, &calls)
		})
		r := evaluate(t, target, opt)
		// GETs for the window and stream-state checks can reach the
		// handler before the peer processes the rest of the exchange.
		if r.ExitCode() != 1 || calls.Load() < 4 {
			t.Fatal(secure, r.ExitCode(), calls.Load(), r.Scopes)
		}
		expectRule(t, r, headLength, "head", "fail")
		expectRule(t, r, noBody, "head", "pass")
		expectRule(t, r, requiredPseudoRule2, "authority-space", "fail")
		expectRule(t, r, "R9113-3.4-02.01", "head", "pass")
		expectRule(t, r, "R9113-6.7-02.01", "ping", "pass")
	}
}

func serveHTTP2File(t *testing.T, w http.ResponseWriter, q *http.Request, calls *atomic.Int32) {
	t.Helper()
	if q.Header.Get("If-None-Match") == "" && q.Header.Get("Range") == "" &&
		q.Header.Get("If-Range") == "" && q.Header.Get("If-Modified-Since") == "" && q.Header.Get("If-Unmodified-Since") == "" && q.ContentLength == 0 {
		calls.Add(1)
	}
	if q.UserAgent() != "rfc-tests" {
		t.Error("inconsistent selection", q.Method, q.UserAgent())
	}
	if q.ProtoMajor != 2 || (!strings.EqualFold(q.Host, "app.example.test") && q.Host != "bad host") {
		t.Error(q.Proto, q.Host)
	}
	if q.Header.Get("If-None-Match") == "*" {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if q.Method == "HEAD" {
		w.Header().Set("Content-Length", "9")
		return
	}
	writeFixture(t, w, identity)
}

// RFC 9113 section 6.7. A peer PING is not an acknowledgement.
func TestHTTP2PingReply(t *testing.T) {
	for _, mode := range []string{"wrong-ping", "no-ping", "peer-ping", "after-end"} {
		t.Run(mode, func(t *testing.T) {
			server := wireRuleServer(t, mode)
			defer server.Close()
			report := evaluate(t, protocolTarget(t, server, "http2", "HTTP/2"), Options{})
			switch mode {
			case "wrong-ping":
				expectRule(t, report, "R9113-6.7-02.01", "ping", "fail")
			case "no-ping":
				expectCoverageGap(t, report, "R9113-6.7-02.01", "blocked")
			case "after-end":
				expectRule(t, report, "R9113-5.1-04.01", "head", "fail")
				expectRule(t, report, "R9113-6.7-02.01", "ping", "pass")
			case "peer-ping":
				expectRule(t, report, "R9113-3.4-02.02", "head", "pass")
				expectRule(t, report, "R9113-6.7-02.01", "ping", "pass")
			}
		})
	}
}

func TestNoH2Fallback(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { calls.Add(1); serveIdentity(w, q) }))
	defer s.Close()
	target := protocolTarget(t, s, "http2", "HTTP/2")
	opt := trustServer(t, s, &target.Endpoints[0], "h2")
	r := evaluate(t, target, opt)
	if len(r.Gaps) == 0 || calls.Load() != 0 || len(r.Findings) != 0 || r.ExitCode() != 2 {
		t.Fatal(calls.Load(), r.Scopes)
	}
}

func TestHTTP1ReplyToH2C(t *testing.T) {
	var replied atomic.Bool
	s := wireServer(t, func(f *http2.Framer, c net.Conn) error {
		if _, err := f.ReadFrame(); err != nil {
			return err
		}
		replied.Store(true)
		_, err := io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n"+identity)
		return err
	})
	defer s.Close()
	r := evaluate(t, protocolTarget(t, s, "http2", "HTTP/2"), Options{})
	if !replied.Load() || r.Scopes[0].Gate != "blocked" || len(r.Findings) != 0 || r.ExitCode() != 2 {
		t.Fatal(r.Scopes, r.Findings)
	}
}

func TestHTTP2WaitForIdentity(t *testing.T) {
	for _, ready := range []bool{true, false} {
		var calls atomic.Int32
		target, opt := http2Fixture(t, "http2", false, identityAfterRetry(t, &calls, ready))
		opt.Wait = 200 * time.Millisecond
		r := evaluate(t, target, opt)
		if r.Complete != ready || calls.Load() < 2 || len(r.Findings) == 0 {
			t.Fatalf("ready %t, calls %d, scopes %+v", ready, calls.Load(), r.Scopes)
		}
		if !strings.Contains(strings.Join(r.Scopes[0].Evidence, " "), "503") {
			t.Error("startup response missing from readiness evidence")
		}
		if ready {
			expectRule(t, r, noBody, "head", "pass")
		} else if !strings.Contains(r.Scopes[0].Evidence[0], "404") {
			t.Fatal("lost the final response", r.Scopes)
		}
	}
}

func identityAfterRetry(t *testing.T, calls *atomic.Int32, ready bool) http.HandlerFunc {
	return func(w http.ResponseWriter, q *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(503)
		} else if !ready {
			w.WriteHeader(404)
		} else {
			w.Header().Set("Content-Length", "10")
			if q.Method == "GET" {
				writeFixture(t, w, identity)
			}
		}
	}
}

func http3Fixture(t *testing.T, category string, handler http.HandlerFunc) (contracts.Target, Options) {
	t.Helper()
	cert := httptest.NewTLSServer(http.HandlerFunc(serveIdentity))
	t.Cleanup(cert.Close)
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeFixture(t, socket) })
	server := http3.Server{TLSConfig: cert.TLS.Clone(), Handler: strictStreamFields(handler)}
	server.TLSConfig.NextProtos = []string{"h3"}
	done := make(chan error, 1)
	go func() { done <- server.Serve(socket) }()
	t.Cleanup(func() {
		closeFixture(t, &server)
		if err := <-done; err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	})
	target := protocolTarget(t, cert, category, "HTTP/3")
	b := &target.Endpoints[0]
	opt := trustServer(t, cert, b, "h3")
	b.Transport, b.Destination = "quic/udp", socket.LocalAddr().String()
	return target, opt
}

func TestHTTP3AndSSE(t *testing.T) {
	var streams, attempts atomic.Int32
	target, opt := http3Fixture(t, "http3", func(w http.ResponseWriter, q *http.Request) {
		if q.ProtoMajor != 3 || !strings.EqualFold(q.Host, "app.example.test") {
			t.Error(q.Proto, q.Host)
		}
		if q.URL.Path == "/events" {
			streams.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			writeFixture(t, w, "data: ok\n\n")
			return
		}
		if attempts.Add(1) == 1 {
			w.WriteHeader(503)
			return
		}
		if q.Header.Get("If-None-Match") == "*" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if q.Method == "OPTIONS" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Length", "10")
		if q.Method == "GET" {
			writeFixture(t, w, identity)
		}
	})
	b := &target.Endpoints[0]
	target.Suites["sse"] = []contracts.Fixture{{Endpoint: b.ID, Path: "/events", Sample: "finite"}}
	opt.Wait = 2 * time.Second
	r := evaluate(t, target, opt)
	expectSampleHTTP3Failures(t, r)
	if r.ExitCode() != 1 || streams.Load() != 1 || len(r.Scopes) != 2 {
		t.Fatal(r.Scopes, r.Gaps)
	}
	expectRule(t, r, "R9114-3.2-01.02", "get", "pass")
	expectRule(t, r, "R9114-6.2.1-01.02", "control-stream", "pass")
	expectRule(t, r, "R9114-7.2.4-03.01", "control-stream", "pass")
	expectRule(t, r, headLength, "head", "pass")
	expectRule(t, r, noBody, "head", "pass")
	expectRule(t, r, "SSE-06", "event-stream", "pass")
}

// RFC 9114 sections 4.3.1, 7.2.3, 7.2.5 and 7.2.7. The pinned sample
// accepts two invalid paths and three push frames on the request stream.
func expectSampleHTTP3Failures(t *testing.T, r Report) {
	t.Helper()
	expectRule(t, r, "R9114-7.2.5-01.01", "client-push-promise", "fail")
	expectRule(t, r, "R9114-7.2.7-01.01", "request-max-push-id", "fail")
	expectRule(t, r, "R9114-7.2.3-01.01", "request-cancel-push", "fail")

	expectRule(t, r, requiredPseudoRule3, "path-fragment", "fail")
	expectRule(t, r, requiredPseudoRule3, "path-space", "fail")
	// RFC 9204 section 3.1 requires a connection error, even if the request stream was reset.
	expectRule(t, r, "R9204-3.1-01.01", "invalid-static-index", "fail")
	expectRule(t, r, "R9204-2.2.3-01.01", "dynamic-index-at-count", "fail")
	if !r.Complete || r.Violations["RFC"] != 6 {
		t.Fatalf("complete %v, violations %v, gaps %v", r.Complete, r.Violations, r.Gaps)
	}
}

func echoMessages(rw io.ReadWriter) {
	for {
		data, op, err := wsutil.ReadClientData(rw)
		if err != nil {
			if errors.Is(err, wsutil.ErrInvalidUTF8) {
				// A peer that has already gone away cannot receive the close frame.
				_ = ws.WriteFrame(rw, ws.NewCloseFrame(ws.NewCloseFrameBody(ws.StatusInvalidFramePayloadData, "")))
			}
			return
		}
		if wsutil.WriteServerMessage(rw, op, data) != nil {
			return
		}
	}
}
func expectLocalWebSocket(t *testing.T, r Report) {
	t.Helper()
	if r.ExitCode() != 2 {
		t.Fatal("missing upstream client must be reported", r.ExitCode(), r.Gaps)
	}
	found := false
	for _, g := range r.Gaps {
		if g.Rule == "Autobahn" && g.State == "blocked" {
			found = true
		}
		if g.State == "blocked" && !strings.Contains(g.Reason, "Autobahn") {
			t.Fatal(g)
		}
	}
	if !found {
		t.Fatal("missing tool gap", r.Gaps)
	}
}
func TestWebSocket(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path != "/websocket" || q.Host != "app.example.test" {
			t.Error("wrong route")
		}
		c := upgradeEchoFixture(w, q)
		if c == nil {
			return
		}
		defer closeFixture(t, c)
		echoMessages(c)
		if tcp, ok := c.(*net.TCPConn); ok {
			// The client can finish the close handshake before this half-close.
			if err := tcp.CloseWrite(); err != nil {
				if !errors.Is(err, syscall.ENOTCONN) && !connectionReset(err) {
					t.Error(err)
				}
				return
			}
			waitForClientClose(t, tcp)
		}
	}))
	defer s.Close()
	r := evaluate(t, protocolTarget(t, s, "websocket", "HTTP/1.1"), Options{})
	expectLocalWebSocket(t, r)
	expectRule(t, r, "R6455-5.5.3-01.01", "ping", "pass")
	expectInvalidFramesRejected(t, r)
	expectRule(t, r, "R6455-5.5-01.02", "ping", "pass")
	expectRule(t, r, "R6455-5.2-02.01", "6.2.3", "pass")
	expectRule(t, r, "R6455-5.5.1-05.01", "6.2.3", "pass")
	expectRule(t, r, "R6455-4.2.2-09.04", "upgrade", "pass")
	expectRule(t, r, "R6455-5.4-01.02", "6.2.3", "pass")
	expectRule(t, r, "R6455-8.1-01.01", "6.3.1", "pass")
	expectRule(t, r, "R6455-8.1-01.01", "6.3.2", "pass")
}

type echoStream struct {
	io.Reader
	http.ResponseWriter
}

func (s echoStream) Write(b []byte) (int, error) {
	n, err := s.ResponseWriter.Write(b)
	s.ResponseWriter.(http.Flusher).Flush()
	return n, err
}

func extendedEcho(w http.ResponseWriter, q *http.Request) {
	if q.Method != "CONNECT" || q.Header.Get("Sec-WebSocket-Version") != "13" || (q.Proto != "websocket" && q.Header.Get(":protocol") != "websocket") {
		w.WriteHeader(400)
		return
	}
	w.WriteHeader(200)
	w.(http.Flusher).Flush()
	echoMessages(echoStream{q.Body, w})
}

func TestWebSocketHTTP3(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	target, opt := http3Fixture(t, "websocket", extendedEcho)
	target.Suites["websocket"][0].Mode = "extended-connect"
	r := evaluate(t, target, opt)
	expectLocalWebSocket(t, r)
	expectRule(t, r, "R6455-5.4-03.01", "ping-between-fragments", "pass")
	expectInvalidFramesRejected(t, r)
	expectRule(t, r, "R8441-5-02.01", "ping", "pass")
	expectRule(t, r, "R8441-5-04.01", "extended-connect", "pass")
	expectRule(t, r, "R6455-5.4-01.02", "6.2.3", "pass")
}

// RFC 8441 section 5, mapped to HTTP/3 by RFC 9220 section 3.
func TestWebSocketHTTP3OpeningFields(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, tc := range []struct{ name, id string }{
		{"connection", "R8441-5-02.01"},
		{"upgrade", "R8441-5-02.01"},
		{"sec-websocket-accept", "R8441-5-02.03"},
		{"sec-websocket-protocol", "R6455-4.2.2-06.02"},
		{"sec-websocket-extensions", "R6455-4.2.2-07.02"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, opt := rawHTTP3Fixture(t, "websocket", func(t *testing.T, conn *quic.Conn) {
				serveConnect3(t, conn, tc.name, nil)
			})
			target.Suites["websocket"][0].Mode = "extended-connect"
			r := evaluate(t, target, opt)
			expectRule(t, r, tc.id, "ping", "fail")
		})
	}
}

func TestWebSocketHTTP3Readiness(t *testing.T) {
	t.Run("disabled", func(t *testing.T) {
		target, opt := rawHTTP3Fixture(t, "websocket", func(t *testing.T, c *quic.Conn) {
			control, err := c.OpenUniStreamSync(t.Context())
			if err != nil {
				return
			}
			// An empty SETTINGS frame does not enable extended CONNECT.
			if _, err = control.Write([]byte{0, 4, 0}); err != nil {
				t.Error(err)
			}
		})
		expectConnectBlocked(t, target, opt, "not enabled")
	})
	t.Run("refused", func(t *testing.T) {
		target, opt := http3Fixture(t, "websocket", http.NotFound)
		expectConnectBlocked(t, target, opt, "404")
	})
}

func expectConnectBlocked(t *testing.T, target contracts.Target, opt Options, reason string) {
	t.Helper()
	target.Suites["websocket"][0].Mode = "extended-connect"
	r := evaluate(t, target, opt)
	if r.Scopes[0].Gate != "blocked" || !strings.Contains(r.Scopes[0].Reason, reason) || len(r.Findings) != 0 {
		t.Fatalf("unexpected CONNECT readiness: %+v", r.Scopes[0])
	}
}

func TestWebSocketHTTP2(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if !strings.Contains(os.Getenv("GODEBUG"), "http2xconnect=1") {
		t.Skip("Go test server requires GODEBUG=http2xconnect=1")
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(extendedEcho))
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	target := protocolTarget(t, s, "websocket", "HTTP/2")
	target.Suites["websocket"][0].Mode = "extended-connect"
	opt := trustServer(t, s, &target.Endpoints[0], "h2")
	r := evaluate(t, target, opt)
	expectLocalWebSocket(t, r)
	expectInvalidFramesRejected(t, r)
	expectRule(t, r, "R8441-5-02.01", "connect-fields", "pass")
	expectRule(t, r, "R8441-5-04.01", "extended-connect", "pass")
	expectRule(t, r, "R6455-5.4-01.02", "6.2.3", "pass")
}

func TestEventEvidence(t *testing.T) {
	for _, tc := range []struct{ sample, media, marker, rule, state string }{
		{"finite", "text/event-stream; charset=utf-8; charset=ascii", "", "SSE-03", "blocked"},
		{"capacity", "text/plain", "", "SSE-07", "unobservable"},
		{"capacity", "text/plain", "exhausted", "SSE-07", "warning"},
		{"prefix", "text/event-stream", "", "SSE-06", "unobservable"},
	} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			w.Header().Set("Content-Type", tc.media)
			if tc.marker != "" {
				w.Header().Set("X-Example-Capacity", tc.marker)
			}
			writeFixture(t, w, "data: a")
			if tc.sample == "prefix" {
				w.(http.Flusher).Flush()
				<-q.Context().Done()
			}
		}))
		target := protocolTarget(t, s, "sse", "HTTP/1.1")
		target.Suites["sse"][0].Sample = tc.sample
		r := evaluate(t, target, Options{})
		s.Close()
		if tc.state == "warning" {
			expectRule(t, r, tc.rule, "event-stream", "warning")
			continue
		}
		expectCoverageGap(t, r, tc.rule, tc.state)
	}
}
func TestWebSocketMaskedReply(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		c, _, _, err := ws.UpgradeHTTP(q, w)
		if err != nil {
			return
		}
		defer closeFixture(t, c)
		data, op, err := wsutil.ReadClientData(c)
		if err == nil {
			if err := wsutil.WriteClientMessage(c, op, data); err != nil {
				t.Error(err)
			}
		}
	}))
	defer s.Close()
	r := evaluate(t, protocolTarget(t, s, "websocket", "HTTP/1.1"), Options{})
	expectRule(t, r, "R6455-5.1-02.01", "6.2.3", "fail")
}

func TestMissingEventStreamBlocksReadiness(t *testing.T) {
	for _, status := range []int{200, 404, 500} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			if status == 200 {
				w.Header().Set("Content-Type", "text/plain")
			} else {
				w.Header().Set("Content-Type", "text/event-stream")
			}
			w.WriteHeader(status)
			writeFixture(t, w, "ordinary")
		}))
		target := protocolTarget(t, s, "sse", "HTTP/1.1")
		for _, sample := range []string{"finite", "prefix"} {
			target.Suites["sse"][0].Sample = sample
			r := evaluate(t, target, Options{})
			if r.ExitCode() != 2 || r.Scopes[0].Gate != "blocked" || len(r.Findings) != 0 {
				t.Errorf("%s returned %d for %d", sample, r.ExitCode(), status)
			}
		}
		s.Close()
	}
}

func TestWebSocketBadAccept(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		raw(t, w, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: wrong\r\n\r\n")
	}))
	defer s.Close()
	r := evaluate(t, protocolTarget(t, s, "websocket", "HTTP/1.1"), Options{})
	if r.ExitCode() != 1 {
		t.Fatal(r.Scopes, r.ExitCode())
	}
	expectRule(t, r, "R6455-4.2.2-09.04", "upgrade", "fail")
}

// An HTTP/2 fixture writes its own response so no server library can
// discard a forbidden field or rewrite its name before it reaches Run.
func TestFramedStatusRules(t *testing.T) {
	for _, tc := range []struct{ name, id string }{
		{"103", "R9110-8.6-08.01"},
		{"204", "R9110-8.6-09.01"},
		{"204", "R9110-15.3.5-01.02"},
		{"205", "R9110-15.3.6-01.02"},
		{"600", "R9110-15-01.01"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			s := wireRuleServer(t, tc.name)
			defer s.Close()
			expectRule(t, evaluate(t, protocolTarget(t, s, "http2", "HTTP/2"), Options{}), tc.id, "get", "fail")
			target, opt := rawHTTP3Fixture(t, "http3", func(t *testing.T, c *quic.Conn) { serveWireFields3(t, c, tc.name) })
			expectRule(t, evaluate(t, target, opt), tc.id, "get", "fail")
		})
	}
}

func TestHTTP2WireRules(t *testing.T) {
	for _, tc := range []struct{ name, id string }{
		{"connection", "R9113-8.2.2-01.01"},
		{"uppercase", "R9113-8.2-01.01"},
		{"101", "R9113-8.6-01.01"},
		{"invalid-name", "R9113-8.2.1-04.01"},
		{"nul-value", "R9113-8.2.1-04.01"},
		{"leading-tab", "R9113-8.2.1-04.01"},
		{"unknown", "R9113-8.3-01.01"},
		{"request", "R9113-8.3-01.02"},
		{"trailer", "R9113-8.3-01.03"},
		{"order", "R9113-8.3-01.04"},
		{"status", "R9113-8.3.2-01.01"},
		{"preface", "R9113-3.4-02.01"},
		{"size", "R9113-4.1-02.01"},
		{"first-size", "R9113-4.1-02.01"},
		{"continuation", "R9113-4.1-02.01"},
		{"wrong-file", "R9113-8.2.2-01.01"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := wireRuleServer(t, tc.name)
			defer s.Close()
			var opt Options
			if tc.name == "connection" {
				opt.Wait = time.Second
			}
			r := evaluate(t, protocolTarget(t, s, "http2", "HTTP/2"), opt)
			if tc.name == "connection" && !strings.Contains(strings.Join(r.Scopes[0].Evidence, " "), "no initial SETTINGS") {
				t.Error("lost protocol diagnostics from the first attempt")
			}
			if r.ExitCode() != 1 {
				t.Fatal(r.ExitCode(), r.Scopes)
			}
			expectRule(t, r, tc.id, "get", "fail")
		})
	}
}

func wireRuleServer(t *testing.T, name string) *httptest.Server {
	t.Helper()
	var attempts atomic.Int32
	return wireServer(t, func(f *http2.Framer, _ net.Conn) error {
		if _, err := fixtureBlock2(f); err != nil {
			return err
		}
		if name == "first-size" {
			return f.WriteRawFrame(http2.FrameSettings, 0, 0, make([]byte, 16386))
		}
		if name == "preface" || name == "connection" && attempts.Add(1) == 1 {
			return f.WritePing(false, [8]byte{})
		}
		if err := writeWireResponse(f, name); err != nil {
			return err
		}
		// A second HEADERS frame ends a request with trailers before SETTINGS ACK.
		next, _ := f.ReadFrame()
		if _, ok := next.(*http2.HeadersFrame); ok {
			_, _ = f.ReadFrame()
		}
		if name == "wrong-ping" || name == "peer-ping" || name == "after-end" {
			return replyToPing(f, name)
		}
		return nil
	})
}

func replyToPing(f *http2.Framer, mode string) error {
	frame, err := f.ReadFrame()
	if err != nil {
		return nil
	} // GET ends without a PING.
	ping, ok := frame.(*http2.PingFrame)
	if !ok || ping.IsAck() {
		return errors.New("expected client PING")
	}
	data := ping.Data
	switch mode {
	case "after-end":
		if err := f.WriteData(1, true, []byte("extra")); err != nil {
			return err
		}
	case "wrong-ping":
		data[0] ^= 1
	default:
		if err = f.WriteSettingsAck(); err != nil {
			return err
		}
		if err = f.WritePing(false, data); err != nil {
			return err
		}
		ack, err := f.ReadFrame()
		if err != nil {
			return err
		}
		reply, ok := ack.(*http2.PingFrame)
		if !ok || !reply.IsAck() || reply.Data != data {
			return errors.New("expected peer PING acknowledgement")
		}
	}
	return f.WritePing(true, data)
}

func wireServer(t *testing.T, reply func(*http2.Framer, net.Conn) error) *httptest.Server {
	t.Helper()
	return wireServer2(t, reply, nil)
}

func wireServer2(t *testing.T, reply func(*http2.Framer, net.Conn) error, frames func(*http2.Framer, io.Reader) error) *httptest.Server {
	t.Helper()
	return wireOrigin(t, func(f *http2.Framer, c net.Conn, b *bufio.Reader) error {
		// Request fixtures start with HEADERS. Frame checks first synchronize
		// with a PING and use a separate connection for each case.
		h, err := b.Peek(4)
		if err != nil {
			return nil
		}
		if h[3] != byte(http2.FramePing) {
			return reply(f, c)
		}
		if frames == nil {
			return nil
		}
		return frames(f, b)
	})
}

func wireOrigin(t *testing.T, serve func(*http2.Framer, net.Conn, *bufio.Reader) error) *httptest.Server {
	t.Helper()
	return prefaceOrigin(t, serve, false)
}

func prefaceOrigin(t *testing.T, serve func(*http2.Framer, net.Conn, *bufio.Reader) error, accept bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		c, b, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer closeFixture(t, c)
		// net/http has consumed the request line and empty header section.
		if _, err = b.Discard(6); err != nil {
			return
		}
		f := http2.NewFramer(c, b.Reader)
		first, err := f.ReadFrame()
		if err != nil {
			return
		}
		if p, ok := first.(*http2.PingFrame); ok {
			if accept {
				_ = f.WriteSettings()
				_ = f.WritePing(true, p.Data)
			}
			return
		}
		// The verifier hangs up once it has a verdict, even mid-reply.
		err = serve(f, c, b.Reader)
		if err != nil && !peerStoppedReading(err) {
			t.Error(err)
		}
	}))
}

func writeWireResponse(f *http2.Framer, name string) error {
	if err := f.WriteSettings(); err != nil {
		return err
	}
	if name != "peer-ping" {
		if err := f.WriteSettingsAck(); err != nil {
			return err
		}
	}
	switch name {
	case "continuation":
		if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1}); err != nil {
			return err
		}
		return f.WriteContinuation(1, true, make([]byte, 16385))
	case "size":
		return f.WriteData(1, true, make([]byte, 16385))
	}
	return writeWireBody(f, name)
}

func writeWireBody(f *http2.Framer, name string) error {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	for _, field := range wireResponseFields(name) {
		if err := enc.WriteField(field); err != nil {
			return err
		}
	}
	if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, BlockFragment: buf.Bytes()}); err != nil {
		return err
	}
	if name == "101" {
		if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, BlockFragment: []byte{0x88}}); err != nil {
			return err
		}
	}
	if name == "trailer" {
		return f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, EndStream: true, BlockFragment: []byte{0x88}})
	}
	if name == "wrong-file" {
		return f.WriteData(1, true, []byte("other"))
	}
	return f.WriteData(1, true, []byte(identity))
}

func wireResponseFields(name string) []hpack.HeaderField {
	switch name {
	case "bad-digest":
		return []hpack.HeaderField{{Name: ":status", Value: "400"}, {Name: "content-digest", Value: "sha-256=:AAAA:"}}
	case "short-rejection":
		return []hpack.HeaderField{{Name: ":status", Value: "400"}, {Name: "content-length", Value: "12"}}
	case "bad-rejection":
		return []hpack.HeaderField{{Name: ":status", Value: "400"}, {Name: "x-bad", Value: "a\x00b"}}
	case "103", "204":
		return []hpack.HeaderField{{Name: ":status", Value: name}, {Name: "content-length", Value: "0"}}
	case "101", "205", "600":
		return []hpack.HeaderField{{Name: ":status", Value: name}}
	}
	return wireOKFields(name)
}

func wireOKFields(name string) []hpack.HeaderField {
	var fields []hpack.HeaderField
	if name == "order" {
		fields = append(fields, hpack.HeaderField{Name: "x-before", Value: "1"})
	}
	fields = append(fields, hpack.HeaderField{Name: ":status", Value: "200"})
	switch name {
	case "unknown":
		fields = append(fields, hpack.HeaderField{Name: ":unknown", Value: "1"})
	case "request":
		fields = append(fields, hpack.HeaderField{Name: ":method", Value: "GET"})
	case "status":
		fields = append(fields, hpack.HeaderField{Name: ":status", Value: "200"})
	case "connection", "wrong-file":
		fields = append(fields, hpack.HeaderField{Name: "connection", Value: "close"})
	case "invalid-name":
		fields = append(fields, hpack.HeaderField{Name: "bad name", Value: "ok"})
	case "nul-value":
		fields = append(fields, hpack.HeaderField{Name: "x-example", Value: "a\x00b"})
	case "mixed-invalid":
		fields = append(fields, hpack.HeaderField{Name: "x-bad", Value: "a\x00b"})
		fallthrough
	case "leading-tab":
		fields = append(fields, hpack.HeaderField{Name: "x-example", Value: "\tdata"})
	case "uppercase":
		fields = append(fields, hpack.HeaderField{Name: "X-Test", Value: "ok"})
	}
	return fields
}

func rawHTTP3Fixture(t *testing.T, category string, serve func(*testing.T, *quic.Conn)) (contracts.Target, Options) {
	t.Helper()
	return configuredHTTP3Fixture(t, category, nil, serve)
}
func configuredHTTP3Fixture(t *testing.T, category string, config *quic.Config, serve func(*testing.T, *quic.Conn)) (contracts.Target, Options) {
	t.Helper()
	cert := httptest.NewTLSServer(http.HandlerFunc(serveIdentity))
	t.Cleanup(cert.Close)
	cfg := cert.TLS.Clone()
	cfg.NextProtos = []string{"h3"}
	listener, err := quic.ListenAddr("127.0.0.1:0", cfg, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeFixture(t, listener) })
	go func() {
		for {
			conn, err := listener.Accept(t.Context())
			if err != nil {
				return
			}
			go serve(t, conn)
		}
	}()
	target := protocolTarget(t, cert, category, "HTTP/3")
	b := &target.Endpoints[0]
	opt := trustServer(t, cert, b, "h3")
	b.Transport, b.Destination = "quic/udp", listener.Addr().String()
	return target, opt
}

// The HTTP/3 server library strips these fields. Send the actual QPACK
// response on the selected request stream so the validator can observe them.
func serveConnect3(t *testing.T, conn *quic.Conn, name string, tail []byte) {
	control, err := conn.OpenUniStreamSync(t.Context())
	if err != nil {
		return
	}
	// RFC 9220 section 3. Control stream, SETTINGS, ENABLE_CONNECT_PROTOCOL=1.
	if _, err = control.Write([]byte{0, 4, 2, 8, 1}); err != nil {
		return
	}
	s, err := conn.AcceptStream(t.Context())
	if err != nil {
		return
	}
	defer closeFixture(t, s)
	reader := bufio.NewReader(s)
	kind, err := quicvarint.Read(reader)
	if err != nil || kind != 1 {
		return
	}
	size, err := quicvarint.Read(reader)
	if err != nil || size > 64<<10 {
		return
	}
	if _, err = io.CopyN(io.Discard, reader, int64(size)); err != nil {
		return
	}
	if err = writeHeaders3(s, name, "websocket"); err != nil {
		t.Error(err)
		return
	}
	if len(tail) > 0 {
		// The client may have disconnected after reading the response headers.
		_, _ = s.Write(tail)
	}
}

func TestWebSocketHTTP3TruncatedFrame(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, tc := range []struct {
		name string
		tail []byte
	}{
		{"type", []byte{0x40}}, {"length", []byte{0}}, {"content", []byte{0, 1}}, {"reserved", []byte{2, 0}}, {"partial extension", []byte{0x21, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, opt := rawHTTP3Fixture(t, "websocket", func(t *testing.T, c *quic.Conn) {
				serveConnect3(t, c, "x-test", tc.tail)
			})
			target.Suites["websocket"][0].Mode = "extended-connect"
			r := evaluate(t, target, opt)
			expectCoverageGap(t, r, "R6455-8.1-01.01", "blocked")
			for _, f := range r.Findings {
				if f.Rule == "R6455-8.1-01.01" && f.Outcome == "pass" {
					t.Errorf("incomplete evidence counted as clean termination: %v", f)
				}
			}
		})
	}
}

// RFC 9114 sections 6.2.1 and 7.2.4. The fixture writes the server's
// SETTINGS directly, before a library can turn the list into a map.
func TestHTTP3ControlStream(t *testing.T) {
	for _, tc := range []struct {
		name          string
		frames        []byte
		first, unique string
	}{
		{"empty", []byte{4, 0}, "pass", "pass"},
		{"distinct", []byte{4, 4, 1, 0, 7, 0}, "pass", "pass"},
		{"duplicate", []byte{4, 6, 1, 0, 7, 0, 1, 0}, "pass", "fail"},
		// The same unknown identifier can have more than one QUIC varint encoding.
		{"unknown duplicate", []byte{4, 5, 0x21, 0, 0x40, 0x21, 1}, "pass", "fail"},
		{"truncated frame", []byte{4, 2, 1}, "blocked", "blocked"},
		{"wrong first", []byte{0x21, 0}, "fail", "not-exercised"},
		{"incomplete", []byte{4, 1, 1}, "pass", "blocked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, opt := rawHTTP3Fixture(t, "http3", func(t *testing.T, c *quic.Conn) {
				// RFC 9114 section 6.2. Unused streams may close before their type.
				if unused := writeUni3(t, c, nil); unused != nil {
					closeFixture(t, unused)
				}
				// QPACK may start before the control stream.
				writeUni3(t, c, []byte{2})
				control := writeUni3(t, c, append([]byte{0}, tc.frames...))
				if tc.first == "blocked" && control != nil {
					closeFixture(t, control)
				}
				serveHTTP3HeadData(t, c)
			})
			r := evaluate(t, target, opt)
			expectControlResult(t, r, "R9114-6.2.1-01.02", tc.first)
			expectControlResult(t, r, "R9114-7.2.4-03.01", tc.unique)
		})
	}
}

func expectControlResult(t *testing.T, r Report, id, want string) {
	t.Helper()
	if want == "pass" || want == "fail" {
		expectRule(t, r, id, "control-stream", want)
	} else {
		expectCoverageGap(t, r, id, want)
	}
}

func writeUni3(t *testing.T, c *quic.Conn, data []byte) *quic.SendStream {
	t.Helper()
	stream, err := c.OpenUniStreamSync(t.Context())
	if err != nil {
		t.Error(err)
		return nil
	}
	if _, err = stream.Write(data); err != nil {
		t.Error(err)
	}
	return stream
}

func TestHTTP3HeadData(t *testing.T) {
	target, opt := rawHTTP3Fixture(t, "http3", serveHTTP3HeadData)
	opt.Timeout = 500 * time.Millisecond
	r := evaluate(t, target, opt)
	// Missing control stream evidence cannot erase observed HEAD violations.
	expectCoverageGap(t, r, "R9114-6.2.1-01.02", "blocked")
	expectCoverageGap(t, r, "R9114-7.2.4-03.01", "blocked")
	expectRule(t, r, noBody, "head", "fail")
	expectRule(t, r, "R9114-4.2-02.01", "head", "fail")
}

func serveHTTP3HeadData(t *testing.T, conn *quic.Conn) {
	stream, err := conn.AcceptStream(t.Context())
	if err != nil {
		return
	}
	defer closeFixture(t, stream)
	if _, err = io.Copy(io.Discard, stream); err != nil {
		return
	}
	if err := writeHeaders3(stream, "keep-alive", "timeout=1"); err != nil {
		t.Error(err)
		return
	}
	if _, err = stream.Write(append([]byte{0, 10}, identity...)); err != nil {
		t.Error(err)
	}
}

func writeHeaders3(stream io.Writer, name, value string) error {
	return writeFields3(stream, []hpack.HeaderField{{Name: ":status", Value: "200"}, {Name: name, Value: value}})
}

func writeFields3(stream io.Writer, fields []hpack.HeaderField) error {
	var buf bytes.Buffer
	enc := qpack.NewEncoder(&buf)
	for _, field := range fields {
		if err := enc.WriteField(qpack.HeaderField{Name: field.Name, Value: field.Value}); err != nil {
			return err
		}
	}
	if err := enc.Close(); err != nil {
		return err
	}
	_, err := stream.Write(append(quicvarint.Append([]byte{1}, uint64(buf.Len())), buf.Bytes()...))
	return err
}

func TestWebSocketHTTP3PeerCancel(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	target, opt := http3Fixture(t, "websocket", func(w http.ResponseWriter, q *http.Request) {
		w.WriteHeader(200)
		stream := w.(http3.HTTPStreamer).HTTPStream()
		w.(http.Flusher).Flush()
		// A canceled write side cannot send a final FIN.
		defer func() { _ = stream.Close() }()
		data, op, err := wsutil.ReadClientData(stream)
		if errors.Is(err, wsutil.ErrInvalidUTF8) {
			stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
			return
		}
		if err == nil {
			if err := wsutil.WriteServerMessage(stream, op, data); err != nil {
				return
			}
			// Wait for the peer's close frame or disconnect.
			_, _, _ = wsutil.ReadClientData(stream)
		}
	})
	target.Suites["websocket"][0].Mode = "extended-connect"
	r := evaluate(t, target, opt)
	expectRule(t, r, "R9220-3-04.02", "6.3.1", "pass")
	expectRule(t, r, "R6455-8.1-01.01", "6.3.1", "pass")
}

// RFC 6455 sections 5.2, 5.5 and 7.4.1. Script only server replies.
func TestWebSocketFrameRules(t *testing.T) {
	for _, tc := range []struct {
		id    string
		frame ws.Frame
	}{
		{"R6455-5.2-03.02", ws.NewFrame(3, true, nil)},
		{"R6455-5.2-02.01", ws.Frame{Header: ws.Header{Fin: true, OpCode: ws.OpPong, Rsv: 1}}},
		{"R6455-5.5-01.01", ws.NewFrame(ws.OpPong, true, make([]byte, 126))},
		{"R6455-5.5-01.02", ws.NewFrame(ws.OpPong, false, nil)},
		{"R6455-5.5.1-01.02", ws.NewCloseFrame([]byte{3})},
		{"R6455-5.5.1-01.03", ws.NewCloseFrame([]byte{3, 232, 0xff})},
		{"R6455-7.4.2-01.01", ws.NewCloseFrame([]byte{3, 231})}, // 999
		{"R6455-7.4.1-03.02", ws.NewCloseFrame([]byte{3, 237})}, // 1005
		{"R6455-7.4.1-03.03", ws.NewCloseFrame([]byte{3, 238})}, // 1006
		{"R6455-7.4.1-03.04", ws.NewCloseFrame([]byte{3, 247})}, // 1015
	} {
		t.Run(tc.id, func(t *testing.T) {
			r := websocketReply(t, func(c net.Conn) {
				if h, err := ws.ReadHeader(c); err == nil && h.OpCode == ws.OpPing {
					if _, err = io.CopyN(io.Discard, c, h.Length); err == nil {
						_ = ws.WriteFrame(c, tc.frame)
					}
				}
			})
			expectRule(t, r, tc.id, "ping", "fail")
		})
	}
}

// RFC 6455 sections 5.5.1 and 5.6. Decoding the echo precedes closure.
func TestWebSocketEchoAndClose(t *testing.T) {
	r := websocketReply(t, func(c net.Conn) {
		text, fragmented := readFixtureMessage(c)
		if string(text) != validText {
			return
		}
		if fragmented {
			_ = wsutil.WriteServerText(c, []byte{0xff})
			return
		}
		_ = wsutil.WriteServerText(c, text)
		_, _ = readFixtureMessage(c) // Deliberately omit the server's closing reply.
	})
	expectRule(t, r, "R6455-5.6-01.01", "6.2.3", "fail")
	expectRule(t, r, "R6455-5.5.1-03.01", "unfragmented", "fail")
}

// RFC 6455 section 8.1. Only the matching echo is attributable to this case.
func TestWebSocketEchoInsteadOfRejection(t *testing.T) {
	r := websocketReply(t, func(c net.Conn) {
		if data, _ := readFixtureMessage(c); len(data) > 0 {
			_ = wsutil.WriteServerText(c, data)
		}
	})
	expectRule(t, r, "R6455-8.1-01.01", "6.3.1", "fail")
}

func expectCoverageGap(t *testing.T, r Report, id, state string) {
	t.Helper()
	for _, g := range r.Gaps {
		if g.Rule == id && g.State == state {
			return
		}
	}
	t.Errorf("no %s gap for %s", state, id)
}

func TestWebSocketMissingUpgrade(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		raw(t, w, "HTTP/1.1 101 Switching Protocols\r\n\r\n")
	}))
	defer s.Close()
	r := evaluate(t, protocolTarget(t, s, "websocket", "HTTP/1.1"), Options{})
	expectRule(t, r, "R6455-4.2.2-08.02", "upgrade", "fail")
	expectRule(t, r, "R6455-4.2.2-08.03", "upgrade", "fail")
}

// RFC 8441 section 5. The 2xx opening and the end of its specific stream
// are independent observations. A reset elsewhere cannot establish closure.
func TestWebSocketHTTP2StreamEnd(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, streamID := range []uint32{0, 1, 3} {
		t.Run(fmt.Sprintf("reset-%d", streamID), func(t *testing.T) {
			s := wireOrigin(t, func(f *http2.Framer, c net.Conn, _ *bufio.Reader) error {
				return endConnectStream(f, c, streamID)
			})
			defer s.Close()
			target := protocolTarget(t, s, "websocket", "HTTP/2")
			target.Suites["websocket"][0].Mode = "extended-connect"
			r := evaluate(t, target, Options{})
			expectStreamEnd(t, r, streamID)
		})
	}
}

func expectStreamEnd(t *testing.T, r Report, streamID uint32) {
	t.Helper()
	if r.Scopes[0].Gate != "ready" {
		t.Fatal(r.Scopes[0].Reason)
	}
	if streamID == 1 {
		expectRule(t, r, "R8441-5-05.02", "6.3.1", "pass")
	} else {
		for _, f := range r.Findings {
			if f.Rule == "R8441-5-05.02" {
				t.Fatal("unattributed reset", f)
			}
		}
	}
}

func endConnectStream(f *http2.Framer, c net.Conn, streamID uint32) error {
	if err := f.WriteSettings(http2.Setting{ID: http2.SettingEnableConnectProtocol, Val: 1}); err != nil {
		return err
	}
	if err := f.WriteSettingsAck(); err != nil {
		return err
	}
	for {
		frame, err := f.ReadFrame()
		if err != nil {
			return err
		}
		if _, ok := frame.(*http2.HeadersFrame); ok {
			break
		}
	}
	// HPACK static table index 8 is :status 200.
	err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, EndStream: streamID == 0, BlockFragment: []byte{0x88}})
	if err != nil || streamID == 0 {
		return err
	}
	if _, err := f.ReadFrame(); err != nil {
		return nil
	}
	if err := f.WriteRSTStream(streamID, http2.ErrCodeCancel); err != nil {
		return err
	}
	// Avoid a TCP reset while the verifier reads the stream reset.
	_, _ = io.Copy(io.Discard, c)
	return nil
}

// RFC 6455 sections 5.4 and 7.3. Only a protocol rejection after the
// identical single-frame control distinguishes a fragmentation failure.
func TestFragmentedMessageRejection(t *testing.T) {
	for _, tc := range []struct {
		status        ws.StatusCode
		control, fail bool
	}{
		{ws.StatusProtocolError, true, true},
		{ws.StatusInvalidFramePayloadData, true, true},
		{ws.StatusNormalClosure, true, false},
		{ws.StatusProtocolError, false, false},
	} {
		t.Run(fmt.Sprintf("%d-control-%t", tc.status, tc.control), func(t *testing.T) {
			r := websocketReply(t, func(c net.Conn) {
				text, fragmented := readFixtureMessage(c)
				if string(text) != validText {
					return
				}
				if !fragmented && tc.control {
					_ = wsutil.WriteServerText(c, text)
					echoMessages(c)
					return
				}
				_ = ws.WriteFrame(c, ws.NewCloseFrame(ws.NewCloseFrameBody(tc.status, "")))
			})
			const id = "R6455-5.4-01.02"
			if tc.fail {
				expectRule(t, r, id, "6.2.3", "fail")
			} else {
				expectCoverageGap(t, r, id, "blocked")
				expectFragmentGap(t, r, tc.control)
			}
		})
	}
}

func expectFragmentGap(t *testing.T, r Report, matched bool) {
	t.Helper()
	for _, g := range r.Gaps {
		if g.Rule == "R6455-5.4-01.02" && !strings.Contains(g.Reason, fmt.Sprintf("single-frame echo matched %t", matched)) {
			t.Fatalf("missing control result: %v", g)
		}
	}
}

func websocketReply(t *testing.T, reply func(net.Conn)) Report {
	t.Helper()
	t.Setenv("PATH", t.TempDir())
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		c, _, _, err := ws.UpgradeHTTP(q, w)
		if err != nil {
			return
		}
		defer closeFixture(t, c)
		reply(c)
	}))
	defer s.Close()
	return evaluate(t, protocolTarget(t, s, "websocket", "HTTP/1.1"), Options{})
}

func readFixtureFrame(c io.Reader) (ws.Frame, bool) {
	h, err := ws.ReadHeader(c)
	if err != nil || h.Length < 0 || h.Length > 64 {
		return ws.Frame{}, false
	}
	buf := make([]byte, h.Length)
	if _, err = io.ReadFull(c, buf); err != nil {
		return ws.Frame{}, false
	}
	ws.Cipher(buf, h.Mask, 0)
	return ws.Frame{Header: h, Payload: buf}, true
}

func readFixtureMessage(c io.Reader) ([]byte, bool) {
	var data []byte
	for range 64 {
		f, ok := readFixtureFrame(c)
		if !ok {
			return nil, false
		}
		data = append(data, f.Payload...)
		if f.Header.Fin {
			return data, f.Header.OpCode == ws.OpContinuation
		}
	}
	return nil, false
}

// RFC 9114 sections 4.2 and 4.3. Use the same ordered field lists as
// the HTTP/2 tests, encoded directly with QPACK.
// RFC 9114 section 10.3 refers to RFC 9110 section 5.5 without an explicit position ban.
func TestHTTP3ResponseWhitespace(t *testing.T) {
	for _, value := range []string{" text/plain", "text/plain ", "\ttext/plain", "text/plain\t"} {
		target, opt := rawHTTP3Fixture(t, "http3", func(t *testing.T, c *quic.Conn) {
			s, err := c.AcceptStream(t.Context())
			if err != nil {
				return
			}
			defer closeFixture(t, s)
			if _, err = io.Copy(io.Discard, s); err != nil {
				return
			}
			if err = writeFields3(s, []hpack.HeaderField{{Name: ":status", Value: "200"}, {Name: "content-type", Value: value}}); err != nil {
				t.Error(err)
			}
		})
		r := evaluate(t, target, opt)
		expectRule(t, r, "R9114-10.3-02.01", "get", "warning")
		expectRule(t, r, "R9110-8.3-02.01", "get", "pass")
	}
}

func TestHTTP3WireRules(t *testing.T) {
	for _, tc := range []struct{ name, id string }{
		{"uppercase", "R9114-4.2-01.01"},
		{"101", "R9114-4.5-01.01"},
		{"invalid-name", "R9114-10.3-02.01"},
		{"nul-value", "R9114-10.3-02.01"},
		{"mixed-invalid", "R9114-10.3-02.01"},
		{"unknown", "R9114-4.3-01.01"},
		{"request", "R9114-4.3-01.02"},
		{"trailer", "R9114-4.3-01.03"},
		{"order", "R9114-4.3-02.01"},
		{"status", "R9114-4.3.2-01.01"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, opt := rawHTTP3Fixture(t, "http3", func(t *testing.T, c *quic.Conn) {
				serveWireFields3(t, c, tc.name)
			})
			expectRule(t, evaluate(t, target, opt), tc.id, "get", "fail")
		})
	}
}

func serveWireFields3(t *testing.T, c *quic.Conn, name string) {
	t.Helper()
	s, err := c.AcceptStream(t.Context())
	if err != nil {
		return
	}
	defer closeFixture(t, s)
	if _, err = io.Copy(io.Discard, s); err != nil {
		return
	}
	fields := wireResponseFields(name)
	if err = writeFields3(s, fields); err != nil {
		t.Error(err)
		return
	}
	if name == "101" {
		if err = writeFields3(s, wireResponseFields("valid")); err != nil {
			t.Error(err)
		}
	}
	if name == "204" || name == "205" {
		writeFixture(t, s, "\x00\x01x")
	}
	if name == "trailer" {
		if err = writeFields3(s, fields); err != nil {
			t.Error(err)
		}
	}
}

// RFC 6455 sections 5.4 and 7.4.1. The peer may signal a protocol error
// on the first fragment before the rest of the text has arrived.
func TestEarlyFragmentClose(t *testing.T) {
	r := websocketReply(t, func(c net.Conn) {
		f, ok := readFixtureFrame(c)
		if !ok || f.Header.OpCode != ws.OpText {
			return
		}
		if len(f.Payload) == 0 || f.Payload[0] != validText[0] {
			return
		}
		if f.Header.Fin {
			_ = wsutil.WriteServerText(c, f.Payload)
			echoMessages(c)
			return
		}
		_ = ws.WriteFrame(c, ws.NewCloseFrame(ws.NewCloseFrameBody(ws.StatusProtocolError, "")))
		_, _ = io.Copy(io.Discard, c)
	})
	expectRule(t, r, "R6455-5.4-01.02", "6.2.3", "fail")
}

// The same application greeting can arrive more than once. Each frame
// has distinct evidence and the full report must still satisfy its schema.
func TestRepeatedWebSocketGreetings(t *testing.T) {
	r := websocketReply(t, func(c net.Conn) {
		for range 2 {
			if wsutil.WriteServerText(c, []byte("welcome")) != nil {
				return
			}
		}
		echoMessages(c)
	})
	var frames []string
	for _, f := range r.Findings {
		if f.Rule == "R6455-5.1-02.01" && f.Scenario == "ping" {
			frames = append(frames, f.Evidence[0])
		}
	}
	if len(frames) != 3 || !strings.Contains(frames[1], "frame 2 opcode 1") || !strings.Contains(frames[2], "frame 3 opcode 10") {
		t.Errorf("expected two greetings then the matching Pong, got %v", frames)
	}
	expectRule(t, r, "R6455-5.5.3-01.01", "ping", "pass")
	expectRule(t, r, "R6455-5.4-01.02", "6.2.3", "pass")
	expectRule(t, r, "R6455-8.1-01.01", "6.3.1", "pass")
}

// RFC 6455 sections 5.5.3 and 8.1. A peer can process control
// frames before it finishes decoding a text message.
func TestWebSocketPongBetweenGreetingFragments(t *testing.T) {
	r := websocketReply(t, func(c net.Conn) {
		if wsutil.WriteServerText(c, []byte("welcome")) != nil {
			return
		}
		if data, _ := readFixtureMessage(c); string(data) != invalidText {
			return
		}
		if frame, ok := readFixtureFrame(c); ok && frame.Header.OpCode == ws.OpPing {
			var reply bytes.Buffer
			_ = ws.WriteFrame(&reply, ws.NewFrame(ws.OpText, false, []byte("wel")))
			_ = ws.WriteFrame(&reply, ws.NewPongFrame(frame.Payload))
			_ = ws.WriteFrame(&reply, ws.NewFrame(ws.OpContinuation, true, []byte("come")))
			_ = ws.WriteFrame(&reply, ws.NewCloseFrame(ws.NewCloseFrameBody(1007, "")))
			_, _ = c.Write(reply.Bytes())
			_, _ = readFixtureFrame(c)
		}
	})
	for _, scenario := range []string{"6.3.1", "6.3.2"} {
		expectRule(t, r, "R6455-8.1-01.01", scenario, "pass")
		expectRule(t, r, "R6455-5.5.1-01.02", scenario, "pass")
	}
}

func TestWebSocketPongWithoutTextVerdict(t *testing.T) {
	r := websocketReply(t, func(c net.Conn) {
		if data, _ := readFixtureMessage(c); string(data) != invalidText {
			return
		}
		if frame, ok := readFixtureFrame(c); ok && frame.Header.OpCode == ws.OpPing {
			_ = ws.WriteFrame(c, ws.NewPongFrame(frame.Payload))
			waitForClientClose(t, c)
		}
	})
	for _, scenario := range []string{"6.3.1", "6.3.2"} {
		expectScenarioGap(t, r, "R6455-8.1-01.01", scenario, "unobservable")
	}
	for _, f := range r.Findings {
		if f.Rule == "R6455-8.1-01.01" {
			t.Errorf("unexpected verdict after Pong alone: %s", f.Outcome)
		}
	}
}

// RFC 6455 section 5.5.1. Application data can already be in flight
// when the client initiates the closing handshake.
func TestCloseAfterQueuedMessage(t *testing.T) {
	r := websocketReply(t, func(c net.Conn) {
		data, _ := readFixtureMessage(c)
		if string(data) != validText {
			return
		}
		var reply bytes.Buffer
		_ = wsutil.WriteServerText(&reply, data)
		_ = wsutil.WriteServerText(&reply, []byte("saved"))
		_, _ = c.Write(reply.Bytes())
		if frame, ok := readFixtureFrame(c); ok && frame.Header.OpCode == ws.OpClose {
			_ = ws.WriteFrame(c, ws.NewCloseFrame(frame.Payload))
		}
	})
	for _, scenario := range []string{"unfragmented", "6.2.3"} {
		expectRule(t, r, "R6455-5.5.1-03.01", scenario, "pass")
	}
}

func TestChangedEchoDiagnostic(t *testing.T) {
	r := websocketReply(t, func(c net.Conn) {
		data, _ := readFixtureMessage(c)
		if string(data) != validText {
			return
		}
		_ = wsutil.WriteServerText(c, []byte("welcome"))
		_ = wsutil.WriteServerText(c, []byte("you said\n"+strings.Repeat("x", 400)))
		waitForClientClose(t, c)
	})
	for _, g := range r.Gaps {
		if g.Rule == "R6455-5.4-01.02" && g.State == "blocked" && strings.Contains(g.Reason, "last unmatched text") &&
			strings.Contains(g.Reason, "you said\\n") && !strings.Contains(g.Reason, "welcome") && len(g.Reason) < 300 {
			return
		}
	}
	t.Fatal("expected a bounded preview of the last unmatched text")
}

func expectScenarioGap(t *testing.T, r Report, rule, scenario, state string) string {
	t.Helper()
	for _, g := range r.Gaps {
		if g.Rule == rule && g.State == state && strings.HasPrefix(g.Reason, scenario+" - ") {
			return g.Reason
		}
	}
	t.Fatalf("no %s gap for %s on %s", state, rule, scenario)
	return ""
}

// RFC 6455 section 8.1. Silence cannot establish rejection or acceptance.
func TestSilentExtendedConnect(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	handler := func(w http.ResponseWriter, q *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		rw := echoStream{q.Body, w}
		data, op, err := wsutil.ReadClientData(rw)
		if errors.Is(err, wsutil.ErrInvalidUTF8) {
			_, _ = io.Copy(io.Discard, q.Body)
		} else if err == nil {
			_ = wsutil.WriteServerMessage(rw, op, data)
		}
	}
	for _, protocol := range []string{"HTTP/2", "HTTP/3"} {
		t.Run(protocol, func(t *testing.T) {
			var target contracts.Target
			var opt Options
			if protocol == "HTTP/2" {
				target, opt = http2Fixture(t, "websocket", true, handler)
			} else {
				target, opt = http3Fixture(t, "websocket", handler)
			}
			target.Suites["websocket"][0].Mode = "extended-connect"
			opt.Timeout = 400 * time.Millisecond
			r := evaluate(t, target, opt)
			for _, scenario := range []string{"6.3.1", "6.3.2"} {
				expectScenarioGap(t, r, "R6455-8.1-01.01", scenario, "unobservable")
			}
		})
	}
}

// RFC 6455 sections 7.1.7 and 8.1. EOF is evidence even on the last allowed read.
func TestWebSocketEOFAtFrameLimit(t *testing.T) {
	r := websocketReply(t, func(c net.Conn) {
		if data, _ := readFixtureMessage(c); string(data) != invalidText {
			return
		}
		_, _ = readFixtureFrame(c)
		for range 127 {
			if wsutil.WriteServerText(c, []byte("hi")) != nil {
				return
			}
		}
	})
	for _, scenario := range []string{"6.3.1", "6.3.2"} {
		expectRule(t, r, "R6455-8.1-01.01", scenario, "pass")
	}
}

func TestUnmatchedTextReason(t *testing.T) {
	for _, tc := range []struct {
		end      string
		messages int
		want     string
	}{
		{"EOF", 1, "EOF"},
		{"Close", 1, "inconclusive Close 1000"},
		{"limit", 128, "frame limit"},
	} {
		t.Run(tc.end, func(t *testing.T) {
			r := websocketReply(t, unmatchedText(tc.messages, tc.end == "Close"))
			reason := expectScenarioGap(t, r, "R6455-5.4-01.02", "6.2.3", "blocked")
			if !strings.Contains(reason, tc.want) || !strings.Contains(reason, `last unmatched text "welcome"`) || strings.Contains(reason, "echo content changed") {
				t.Errorf("unexpected diagnostic %q", reason)
			}
		})
	}
}

func unmatchedText(messages int, closeNormally bool) func(net.Conn) {
	return func(c net.Conn) {
		data, fragmented := readFixtureMessage(c)
		if !fragmented || string(data) != validText {
			return
		}
		for range messages {
			_ = wsutil.WriteServerText(c, []byte("welcome"))
		}
		if closeNormally {
			_ = ws.WriteFrame(c, ws.NewCloseFrame(ws.NewCloseFrameBody(1000, "")))
			_, _ = readFixtureFrame(c)
		}
	}
}

// RFC 6455 sections 7.1.7 and 8.1. Once observation has stopped,
// an EOF caused by local shutdown cannot show rejection of the text.
func TestWebSocketTLSCancellation(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		c, _, _, err := ws.UpgradeHTTP(q, w)
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		if data, _ := readFixtureMessage(c); string(data) == invalidText {
			_, _ = readFixtureFrame(c)
			cancel()
		}
	}))
	defer s.Close()
	target := protocolTarget(t, s, "websocket", "HTTP/1.1")
	opt := trustServer(t, s, &target.Endpoints[0], "http/1.1")
	opt.Timeout = 2 * time.Second
	jobs, err := target.Select(nil)
	if err != nil {
		t.Fatal(err)
	}
	r := Run(ctx, target, jobs, opt)
	expectScenarioGap(t, r, "R6455-8.1-01.01", "6.3.1", "unobservable")
	for _, f := range r.Findings {
		if f.Rule == "R6455-8.1-01.01" && f.Scenario == "6.3.1" {
			t.Errorf("unexpected verdict after cancellation: %s", f.Outcome)
		}
	}
}

// RFC 6455 sections 5.5.2 and 8.1. The peer sends Ping and Close
// together in the final HTTP/2 DATA frame, ending its stream.
func TestCloseQueuedBehindPing(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	target, opt := http2Fixture(t, "websocket", true, func(w http.ResponseWriter, q *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		if data, _ := readFixtureMessage(q.Body); string(data) != invalidText {
			return
		}
		_, _ = readFixtureFrame(q.Body)
		var frames bytes.Buffer
		_ = ws.WriteFrame(&frames, ws.NewPingFrame([]byte("ready")))
		_ = ws.WriteFrame(&frames, ws.NewCloseFrame(ws.NewCloseFrameBody(1007, "")))
		_, _ = w.Write(frames.Bytes())
	})
	target.Suites["websocket"][0].Mode = "extended-connect"
	r := evaluate(t, target, opt)
	for _, scenario := range []string{"6.3.1", "6.3.2"} {
		expectRule(t, r, "R6455-8.1-01.01", scenario, "pass")
		expectRule(t, r, "R6455-5.5.1-01.02", scenario, "pass")
	}
}

// RFC 6455 section 5.6 applies even to messages unrelated to the requested echo.
func TestInvalidGreeting(t *testing.T) {
	r := websocketReply(t, func(c net.Conn) {
		_ = wsutil.WriteServerText(c, []byte{0xff})
		echoMessages(c)
	})
	for _, scenario := range []string{"ping", "6.2.3", "6.3.1", "6.3.2"} {
		expectRule(t, r, "R6455-5.6-01.01", scenario, "fail")
	}
	expectRule(t, r, "R6455-5.4-01.02", "6.2.3", "pass")
	expectRule(t, r, "R6455-8.1-01.01", "6.3.1", "pass")
}

// RFC 6455 section 5.2. The decoded length alone loses the encoding width.
func TestWebSocketNonMinimalLength(t *testing.T) {
	for _, wire := range [][]byte{{0x81, 126, 0, 1, 'g'}, {0x81, 127, 0, 0, 0, 0, 0, 0, 0, 1, 'g'}} {
		r := websocketReply(t, func(c net.Conn) {
			_, _ = c.Write(wire)
			echoMessages(c)
		})
		expectRule(t, r, "R6455-5.2-04.01", "ping", "fail")
	}
}

// Both Go transports delegate boundary whitespace validation to the handler.
func strictStreamFields(handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, q *http.Request) {
		for _, values := range q.Header {
			for _, v := range values {
				if strings.Trim(v, " \t") != v {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
			}
		}
		handler(w, q)
	}
}

// RFC 9114 section 5.2. Server GOAWAY IDs may stay equal or decrease.
func TestGoAwayOrder(t *testing.T) {
	for _, tc := range []struct {
		last    byte
		outcome string
	}{{0, "pass"}, {8, "fail"}} {
		target, opt := rawHTTP3Fixture(t, "http3", func(t *testing.T, c *quic.Conn) {
			writeUni3(t, c, []byte{0, 4, 0, 7, 1, 4, 7, 1, tc.last})
			serveHTTP3HeadData(t, c)
		})
		r := evaluate(t, target, opt)
		expectRule(t, r, "R9114-5.2-06.02", "control-stream", tc.outcome)
	}
}

// RFC 9113 section 4.3. All CONTINUATION frames belong to the same
// field block. The framer owns the fragment bytes until the next read.
func fixtureBlock2(f *http2.Framer) ([]byte, error) {
	var block []byte
	for {
		fr, err := f.ReadFrame()
		if err != nil {
			return nil, err
		}
		part, ok := fr.(interface {
			HeaderBlockFragment() []byte
			HeadersEnded() bool
		})
		if !ok {
			return nil, fmt.Errorf("expected a header block, got %T", fr)
		}
		block = append(block, part.HeaderBlockFragment()...)
		if part.HeadersEnded() {
			return block, nil
		}
	}
}

// RFC 9110 sections 8.8.3, 15.3.5 and 15.4.5.
func TestBodylessTrailers(t *testing.T) {
	for _, tc := range []struct{ status, rule string }{
		{"204", "R9110-15.3.5-01.02"}, {"304", "R9110-15.4.5-01.02"},
	} {
		t.Run(tc.status, func(t *testing.T) {
			target, opt := rawHTTP3Fixture(t, "http3", func(t *testing.T, c *quic.Conn) {
				serveTrailer3(t, c, tc.status)
			})
			target.Suites["http3"][0].SamplePaths = []string{"/sample"}
			r := evaluate(t, target, opt)
			expectRule(t, r, tc.rule, "sample", "fail")
			expectRule(t, r, "R9110-8.8.3-01.01", "sample", "fail")
		})
	}
}

func serveTrailer3(t *testing.T, c *quic.Conn, status string) {
	t.Helper()
	writeUni3(t, c, []byte{0, 4, 0})
	s, err := c.AcceptStream(t.Context())
	if err != nil {
		return
	}
	defer closeFixture(t, s)
	if _, err = io.Copy(io.Discard, s); err != nil {
		return
	}
	if err = writeFields3(s, []hpack.HeaderField{{Name: ":status", Value: status}, {Name: "trailer", Value: "etag"}}); err != nil {
		t.Error(err)
	}
	if err = writeFields3(s, []hpack.HeaderField{{Name: "etag", Value: "unquoted"}}); err != nil {
		t.Error(err)
	}
}
