package verify

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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
				io.WriteString(w, tc.body)
			}))
			defer s.Close()
			r := evaluate(t, protocolTarget(t, s, "sse", "HTTP/1.1"), Options{})
			if r.ExitCode() != tc.exit || r.Violations["RFC"] != 0 || r.Violations["WHATWG-HTML"] != tc.exit {
				t.Fatal(r.ExitCode(), r.Scopes, r.Gaps)
			}
			for _, f := range r.Findings {
				if f.Standard != "WHATWG-HTML" {
					t.Fatal(f)
				}
				if f.Rule == tc.rule && ((tc.exit == 1) == (f.Outcome == "fail")) {
					return
				}
			}
			t.Fatalf("no %s result", tc.rule)
		})
	}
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
			var chunks [][]byte
			for _, h := range v.ReadsHex {
				b, err := hex.DecodeString(h)
				if err != nil {
					t.Fatal(err)
				}
				chunks = append(chunks, b)
			}
			raw := bytes.Join(chunks, nil)
			check := func(parts [][]byte) {
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
					w.Header().Set("Content-Type", "text/event-stream")
					if v.End != "clean" {
						w.Header().Set("Content-Length", fmt.Sprint(len(raw)+1))
					}
					w.WriteHeader(200)
					for _, b := range parts {
						w.Write(b)
						w.(http.Flusher).Flush()
					}
				}))
				defer s.Close()
				r := evaluate(t, protocolTarget(t, s, "sse", "HTTP/1.1"), Options{})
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
				if got != v.Expected {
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
func TestHTTP2(t *testing.T) {
	for _, secure := range []bool{false, true} {
		var calls atomic.Int32
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			calls.Add(1)
			if q.UserAgent() != "rfc-tests" {
				t.Error("inconsistent selection", q.Method, q.UserAgent())
			}
			if q.ProtoMajor != 2 || q.Host != "app.example.test" {
				t.Error(q.Proto, q.Host)
			}
			if q.Method == "HEAD" {
				w.Header().Set("Content-Length", "9")
				return
			}
			io.WriteString(w, identity)
		}))
		if secure {
			s.EnableHTTP2 = true
			s.StartTLS()
		} else {
			s.Config.Protocols = new(http.Protocols)
			s.Config.Protocols.SetUnencryptedHTTP2(true)
			s.Start()
		}
		target := protocolTarget(t, s, "http2", "HTTP/2")
		var opt Options
		if secure {
			opt = trustServer(t, s, &target.Endpoints[0], "h2")
		}
		r := evaluate(t, target, opt)
		s.Close()
		if r.ExitCode() != 1 || calls.Load() != 3 {
			t.Fatal(secure, r.Scopes, r.Gaps)
		}
		expectRule(t, r, headLength, "head", "fail")
		expectRule(t, r, noBody, "head", "pass")
		expectRule(t, r, "R9113-3.4-02.01", "head", "pass")
		expectCoverageGap(t, r, "R9113-6.7-02.01", "unimplemented")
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

func TestHTTP2WaitForIdentity(t *testing.T) {
	for _, ready := range []bool{true, false} {
		var calls atomic.Int32
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			if calls.Add(1) == 1 {
				w.WriteHeader(503)
			} else if !ready {
				w.WriteHeader(404)
			} else {
				w.Header().Set("Content-Length", "10")
				if q.Method == "GET" {
					io.WriteString(w, identity)
				}
			}
		}))
		defer s.Close()
		s.Config.Protocols = new(http.Protocols)
		s.Config.Protocols.SetUnencryptedHTTP2(true)
		s.Start()
		target := protocolTarget(t, s, "http2", "HTTP/2")
		r := evaluate(t, target, Options{Wait: 200 * time.Millisecond})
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

func TestHTTP3AndSSE(t *testing.T) {
	cert := httptest.NewTLSServer(http.HandlerFunc(serveIdentity))
	defer cert.Close()
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	var streams, attempts atomic.Int32
	server := http3.Server{TLSConfig: cert.TLS.Clone(), Handler: http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.ProtoMajor != 3 || q.Host != "app.example.test" {
			t.Error(q.Proto, q.Host)
		}
		if q.URL.Path == "/events" {
			streams.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "data: ok\n\n")
			return
		}
		if attempts.Add(1) == 1 {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("Content-Length", "10")
		if q.Method == "GET" {
			io.WriteString(w, identity)
		}
	})}
	server.TLSConfig.NextProtos = []string{"h3"}
	go server.Serve(socket)
	defer server.Close()
	target := protocolTarget(t, cert, "http3", "HTTP/3")
	b := &target.Endpoints[0]
	opt := trustServer(t, cert, b, "h3")
	b.Destination = socket.LocalAddr().String()
	b.Transport = "quic/udp"
	target.Suites["sse"] = []contracts.Fixture{{Endpoint: b.ID, Path: "/events", Sample: "finite"}}
	opt.Wait = 2 * time.Second
	r := evaluate(t, target, opt)
	if r.ExitCode() != 0 || streams.Load() != 1 || len(r.Scopes) != 2 {
		t.Fatal(r.Scopes, r.Gaps)
	}
	expectRule(t, r, "R9114-3.2-01.02", "get", "pass")
	expectCoverageGap(t, r, "R9114-6.2.1-01.02", "unimplemented")
	expectRule(t, r, headLength, "head", "pass")
	expectRule(t, r, noBody, "head", "pass")
	expectRule(t, r, "SSE-06", "event-stream", "pass")
}

func echoMessages(rw io.ReadWriter) {
	for {
		data, op, err := wsutil.ReadClientData(rw)
		if err != nil {
			if err == wsutil.ErrInvalidUTF8 {
				ws.WriteFrame(rw, ws.NewCloseFrame(ws.NewCloseFrameBody(ws.StatusInvalidFramePayloadData, "")))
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
		c, _, _, err := ws.UpgradeHTTP(q, w)
		if err != nil {
			return
		}
		defer c.Close()
		echoMessages(c)
		if tcp, ok := c.(*net.TCPConn); ok {
			tcp.CloseWrite()
			io.Copy(io.Discard, tcp)
		}
	}))
	defer s.Close()
	r := evaluate(t, protocolTarget(t, s, "websocket", "HTTP/1.1"), Options{})
	expectLocalWebSocket(t, r)
	expectRule(t, r, "R6455-5.5.3-01.01", "ping", "pass")
	expectCoverageGap(t, r, "R6455-5.1-01.01", "unimplemented")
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
	cert := httptest.NewTLSServer(http.HandlerFunc(serveIdentity))
	defer cert.Close()
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	server := http3.Server{TLSConfig: cert.TLS.Clone(), Handler: http.HandlerFunc(extendedEcho)}
	server.TLSConfig.NextProtos = []string{"h3"}
	go server.Serve(socket)
	defer server.Close()
	target := protocolTarget(t, cert, "websocket", "HTTP/3")
	b := &target.Endpoints[0]
	opt := trustServer(t, cert, b, "h3")
	b.Destination = socket.LocalAddr().String()
	b.Transport = "quic/udp"
	target.Suites["websocket"][0].Mode = "extended-connect"
	r := evaluate(t, target, opt)
	expectLocalWebSocket(t, r)
	expectRule(t, r, "R8441-5-04.01", "extended-connect", "pass")
	expectRule(t, r, "R6455-5.4-01.02", "6.2.3", "pass")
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
			io.WriteString(w, "data: a")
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
		found := false
		for _, g := range r.Gaps {
			if g.Rule == tc.rule && g.State == tc.state {
				found = true
			}
		}
		if !found {
			t.Error(tc, r.Gaps)
		}
	}
}
func TestWebSocketMaskedReply(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		c, _, _, err := ws.UpgradeHTTP(q, w)
		if err != nil {
			return
		}
		defer c.Close()
		data, op, err := wsutil.ReadClientData(c)
		if err == nil {
			wsutil.WriteClientMessage(c, op, data)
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
			io.WriteString(w, "ordinary")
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
		raw(w, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: wrong\r\n\r\n")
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
func TestHTTP2WireRules(t *testing.T) {
	for _, tc := range []struct{ name, id string }{
		{"connection", "R9113-8.2.2-01.01"}, {"uppercase", "R9113-8.2-01.01"}, {"order", "R9113-8.3-01.04"}, {"preface", "R9113-3.4-02.01"}, {"size", "R9113-4.1-02.01"}, {"first-size", "R9113-4.1-02.01"}, {"continuation", "R9113-4.1-02.01"}, {"wrong-file", "R9113-8.2.2-01.01"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var attempts atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
				c, b, err := w.(http.Hijacker).Hijack()
				if err != nil {
					return
				}
				defer c.Close()
				if _, err = b.Discard(6); err != nil {
					return
				}
				f := http2.NewFramer(c, b.Reader)
				if _, err = f.ReadFrame(); err != nil {
					return
				}
				if _, err = f.ReadFrame(); err != nil {
					return
				}
				if tc.name == "first-size" {
					f.WriteRawFrame(http2.FrameSettings, 0, 0, make([]byte, 16386))
					return
				}
				if tc.name == "preface" || tc.name == "connection" && attempts.Add(1) == 1 {
					f.WritePing(false, [8]byte{})
					return
				}
				f.WriteSettings()
				f.WriteSettingsAck()
				if tc.name == "continuation" {
					f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1})
					f.WriteContinuation(1, true, make([]byte, 16385))
					f.ReadFrame()
					return
				}
				if tc.name == "size" {
					f.WriteData(1, true, make([]byte, 16385))
					f.ReadFrame()
					return
				}
				var buf bytes.Buffer
				enc := hpack.NewEncoder(&buf)
				if tc.name == "order" {
					enc.WriteField(hpack.HeaderField{Name: "x-before", Value: "1"})
				}
				enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
				if tc.name == "connection" || tc.name == "wrong-file" {
					enc.WriteField(hpack.HeaderField{Name: "connection", Value: "close"})
				}
				if tc.name == "uppercase" {
					enc.WriteField(hpack.HeaderField{Name: "X-Test", Value: "ok"})
				}
				f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, BlockFragment: buf.Bytes()})
				if tc.name == "wrong-file" {
					f.WriteData(1, true, []byte("other"))
				} else {
					f.WriteData(1, true, []byte(identity))
				}
				f.ReadFrame()
			}))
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

func TestHTTP3HeadData(t *testing.T) {
	cert := httptest.NewTLSServer(http.HandlerFunc(serveIdentity))
	defer cert.Close()
	cfg := cert.TLS.Clone()
	cfg.NextProtos = []string{"h3"}
	listener, err := quic.ListenAddr("127.0.0.1:0", cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept(t.Context())
			if err != nil {
				return
			}
			go func() {
				stream, err := conn.AcceptStream(t.Context())
				if err != nil {
					return
				}
				defer stream.Close()
				if _, err = io.Copy(io.Discard, stream); err != nil {
					return
				}
				var buf bytes.Buffer
				enc := qpack.NewEncoder(&buf)
				enc.WriteField(qpack.HeaderField{Name: ":status", Value: "200"})
				enc.WriteField(qpack.HeaderField{Name: "keep-alive", Value: "timeout=1"})
				enc.Close()
				stream.Write(append(quicvarint.Append([]byte{1}, uint64(buf.Len())), buf.Bytes()...))
				stream.Write(append([]byte{0, 10}, identity...))
			}()
		}
	}()
	target := protocolTarget(t, cert, "http3", "HTTP/3")
	b := &target.Endpoints[0]
	opt := trustServer(t, cert, b, "h3")
	b.Transport, b.Destination = "quic/udp", listener.Addr().String()
	r := evaluate(t, target, opt)
	expectRule(t, r, noBody, "head", "fail")
	expectRule(t, r, "R9114-4.2-02.01", "head", "fail")
}

func TestWebSocketHTTP3PeerCancel(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	cert := httptest.NewTLSServer(http.HandlerFunc(serveIdentity))
	defer cert.Close()
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	server := http3.Server{TLSConfig: cert.TLS.Clone(), Handler: http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		w.WriteHeader(200)
		stream := w.(http3.HTTPStreamer).HTTPStream()
		w.(http.Flusher).Flush()
		defer stream.Close()
		data, op, err := wsutil.ReadClientData(stream)
		if err == wsutil.ErrInvalidUTF8 {
			stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
			return
		}
		if err == nil {
			wsutil.WriteServerMessage(stream, op, data)
			wsutil.ReadClientData(stream)
		}
	})}
	server.TLSConfig.NextProtos = []string{"h3"}
	go server.Serve(packet)
	defer server.Close()
	target := protocolTarget(t, cert, "websocket", "HTTP/3")
	b := &target.Endpoints[0]
	opt := trustServer(t, cert, b, "h3")
	b.Transport, b.Destination = "quic/udp", packet.LocalAddr().String()
	target.Suites["websocket"][0].Mode = "extended-connect"
	r := evaluate(t, target, opt)
	expectRule(t, r, "R9220-3-04.02", "6.3.1", "pass")
	expectRule(t, r, "R6455-8.1-01.01", "6.3.1", "pass")
}

func TestForbiddenCloseCode(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		c, _, _, err := ws.UpgradeHTTP(q, w)
		if err != nil {
			return
		}
		defer c.Close()
		if _, err := ws.ReadFrame(c); err == nil {
			ws.WriteFrame(c, ws.NewCloseFrame([]byte{3, 237}))
		}
	}))
	defer s.Close()
	r := evaluate(t, protocolTarget(t, s, "websocket", "HTTP/1.1"), Options{})
	expectRule(t, r, "R6455-7.4.1-03.02", "ping", "fail")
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
		raw(w, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\r\n")
	}))
	defer s.Close()
	r := evaluate(t, protocolTarget(t, s, "websocket", "HTTP/1.1"), Options{})
	expectRule(t, r, "R6455-4.2.2-08.02", "upgrade", "fail")
}

// RFC 8441 section 5. The 2xx opening and the end of its specific stream
// are independent observations. A reset elsewhere cannot establish closure.
func TestWebSocketHTTP2StreamEnd(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, streamID := range []uint32{0, 1, 3} {
		t.Run(fmt.Sprintf("reset-%d", streamID), func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				c, b, err := w.(http.Hijacker).Hijack()
				if err != nil {
					return
				}
				defer c.Close()
				if _, err = b.Discard(6); err != nil {
					return
				}
				f := http2.NewFramer(c, b.Reader)
				if _, err = f.ReadFrame(); err != nil {
					return
				}
				f.WriteSettings(http2.Setting{ID: http2.SettingEnableConnectProtocol, Val: 1})
				f.WriteSettingsAck()
				for {
					frame, err := f.ReadFrame()
					if err != nil {
						return
					}
					if _, ok := frame.(*http2.HeadersFrame); ok {
						break
					}
				}
				// HPACK static table index 8 is :status 200.
				f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, EndStream: streamID == 0, BlockFragment: []byte{0x88}})
				if streamID == 0 {
					return
				}
				if _, err = f.ReadFrame(); err == nil {
					f.WriteRSTStream(streamID, http2.ErrCodeCancel)
					io.Copy(io.Discard, c)
				}
			}))
			defer s.Close()
			target := protocolTarget(t, s, "websocket", "HTTP/2")
			target.Suites["websocket"][0].Mode = "extended-connect"
			r := evaluate(t, target, Options{})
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
		})
	}
}
