package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
)

func TestOriginRoutes(t *testing.T) {
	handler := routes()
	for _, tc := range []struct {
		method, path, body string
		status             int
		want               string
	}{
		{"POST", "/echo", "hello", 200, "hello"},
		{"OPTIONS", "/echo", "test", 200, "test"},
		{"POST", "/echo", strings.Repeat("x", 4097), 400, ""},
		{"POST", "/message", "HTTP/1.1 204 No Content\r\nX-Example: inside\r\n\r\n", 200, "inside"},
		{"POST", "/message", "incomplete", 400, ""},
		{"GET", "/self?q=1", "", 200, "http://app.example.test:8080/self?q=1"},
		{"GET", "/field", "", 200, "outside"},
		{"GET", "/busy", "", 503, ""},
		{"GET", "/events", "", 200, "data: hello\n\n"},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			r.Host = "app.example.test:8080"
			r.Header.Set("X-Example", "outside")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tc.status || w.Body.String() != tc.want {
				t.Fatalf("got %d %q, want %d %q", w.Code, w.Body, tc.status, tc.want)
			}
		})
	}
}

// RFC 9112 section 6.1. Announce closure only where framing can be ambiguous.
func TestCloseAfterCodedRequest(t *testing.T) {
	handler := closeCoded(routes())
	for _, tc := range []struct {
		name         string
		major, minor int
		coding       []string
		want         string
	}{
		{"fixed", 1, 1, nil, ""},
		{"chunked", 1, 1, []string{"chunked"}, "close"},
		{"legacy", 1, 0, nil, "close"},
		{"stream", 2, 0, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/echo", strings.NewReader("hello"))
			r.ProtoMajor, r.ProtoMinor, r.TransferEncoding = tc.major, tc.minor, tc.coding
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if got := w.Header().Get("Connection"); got != tc.want {
				t.Fatalf("Connection %q, want %q", got, tc.want)
			}
		})
	}
}

func TestOriginWebSocket(t *testing.T) {
	s := httptest.NewServer(routes())
	defer s.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, buffered, _, err := ws.Dial(ctx, "ws"+strings.TrimPrefix(s.URL, "http")+"/websocket")
	if err != nil {
		t.Fatal(err)
	}
	defer closeFixture(c)
	deadline, _ := ctx.Deadline()
	if err := c.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	// The upgrade reader can contain all or part of the unsolicited Pong.
	var in io.Reader = c
	if buffered != nil {
		defer ws.PutReader(buffered)
		in = buffered
	}
	expectServerFrame(t, in, ws.OpPong, "ready")
	if err := wsutil.WriteClientText(c, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	expectServerFrame(t, in, ws.OpText, "hello")
	if err := wsutil.WriteClientMessage(c, ws.OpClose, nil); err != nil {
		t.Fatal(err)
	}
	reply, err := ws.ReadHeader(in)
	if err != nil || reply.OpCode != ws.OpClose {
		t.Fatalf("close frame %v, error %v", reply, err)
	}
}

func expectServerFrame(t *testing.T, in io.Reader, op ws.OpCode, want string) {
	t.Helper()
	header, err := ws.ReadHeader(in)
	if err != nil || header.OpCode != op || header.Length != int64(len(want)) {
		t.Fatalf("expected opcode %v and length %d, got %v, error %v", op, len(want), header, err)
	}
	payload := make([]byte, len(want))
	if _, err := io.ReadFull(in, payload); err != nil || string(payload) != want {
		t.Fatalf("expected %q, got %q, error %v", want, payload, err)
	}
}

func TestOriginWebSocketRequiresConnect(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/websocket", nil)
	r.ProtoMajor = 2
	w := httptest.NewRecorder()
	routes().ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("GET on HTTP/2 returned %d", w.Code)
	}
}

// RFC 9110 section 14.2. The sample supports byte ranges only on GET.
func TestFileRangeSelection(t *testing.T) {
	t.Chdir("..")
	handler := routes()
	for _, tc := range []struct {
		method, value string
		want          int
	}{
		{"GET", "bytes=0-0", 206},
		{"GET", "Bytes=0-0", 206},
		{"GET", "bytes=0-99999999999999999999", 206},
		{"HEAD", "bytes=0-0", 200},
		{"GET", "example=0-0", 200},
	} {
		q := httptest.NewRequest(tc.method, "/static/file", nil)
		q.Header.Set("Range", tc.value)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, q)
		if w.Code != tc.want {
			t.Errorf("%s %s got %d, want %d", tc.method, tc.value, w.Code, tc.want)
		}
	}
}

// RFC 9110 section 15.5.22 and RFC 6455 section 4.2.2.
func TestUnsupportedWebSocketVersion(t *testing.T) {
	s := httptest.NewServer(routes())
	defer s.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.URL+"/websocket", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "99")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	res, err := s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != 426 || res.Header.Get("Upgrade") != "websocket" || res.Header.Get("Sec-WebSocket-Version") != "13" {
		t.Fatalf("unexpected upgrade response %d %v", res.StatusCode, res.Header)
	}
}

func TestHeaderExamples(t *testing.T) {
	handler := routes()
	for _, tc := range []struct {
		path, key string
		code      int
	}{
		{"/login", "WWW-Authenticate", 401}, {"/moved", "Location", 302}, {"/down", "Retry-After", 503}, {"/headers", "Link", 200}, {"/cookie", "", 200},
	} {
		w := httptest.NewRecorder()
		q := httptest.NewRequest("GET", tc.path, nil)
		q.Header.Set("Cookie", "a=1; b=2")
		handler.ServeHTTP(w, q)
		if w.Code != tc.code || tc.key != "" && w.Header().Get(tc.key) == "" || tc.path == "/cookie" && w.Body.String() != "a=1; b=2" {
			t.Error(tc, w)
		}
	}
}
func TestUploadBoundary(t *testing.T) {
	handler := routes()
	for _, params := range []string{";; boundary=a-b", " ; x=\";boundary=z\" ; BoUnDaRy=\"a\\-b\""} {
		w := httptest.NewRecorder()
		body := "--a-b\r\nContent-Disposition: form-data; name=file\r\n\r\n0123456789\r\n--a-b--\r\n"
		q := httptest.NewRequest("POST", "/upload", strings.NewReader(body))
		q.Header.Set("Content-Type", "Multipart/Form-Data"+params)
		handler.ServeHTTP(w, q)
		if w.Code != 200 || w.Body.String() != "0123456789" {
			t.Error(params, w)
		}
	}
}

func TestRepeatedFileFields(t *testing.T) {
	t.Chdir("..")
	for _, tc := range []struct {
		name, first, second string
		status              int
	}{
		{"If-None-Match", `"other"`, `"demo-1"`, 304},
		{"If-Match", `"other"`, `"demo-1"`, 200},
		{"If-Modified-Since", "Sat, 01 Jan 2050 00:00:00 GMT", "Thu, 01 Jan 1970 00:00:00 GMT", 200},
		{"If-Unmodified-Since", "Thu, 01 Jan 1970 00:00:00 GMT", "Sat, 01 Jan 2050 00:00:00 GMT", 200},
	} {
		q := httptest.NewRequest("GET", "/static/file", nil)
		q.Header.Add(tc.name, tc.first)
		q.Header.Add(tc.name, tc.second)
		w := httptest.NewRecorder()
		routes().ServeHTTP(w, q)
		if w.Code != tc.status {
			t.Error(tc.name, w.Code)
		}
	}
}
