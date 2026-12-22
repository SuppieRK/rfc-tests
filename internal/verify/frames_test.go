package verify

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gobwas/ws"
)

func expectInvalidFramesRejected(t *testing.T, r Report) {
	t.Helper()
	for _, tc := range invalidFrames {
		expectRule(t, r, tc.id, tc.name, "pass")
	}
}

// RFC 6455 sections 5.1 and 5.2. A tolerant peer discards each frame that it
// does not understand and continues to answer Ping.
func TestToleratedInvalidFrames(t *testing.T) {
	r := frameOrigin(t, func(rw io.ReadWriter, f ws.Frame) bool {
		if f.Header.OpCode == ws.OpPing {
			return ws.WriteFrame(rw, ws.NewPongFrame(f.Payload)) == nil
		}
		return f.Header.OpCode != ws.OpClose
	})
	for _, tc := range invalidFrames {
		expectRule(t, r, tc.id, tc.name, "fail")
	}
}

// An echo of the invalid frame does not replace the later Pong as evidence.
func TestInvalidFrameEchoWithoutPong(t *testing.T) {
	r := frameOrigin(t, func(rw io.ReadWriter, f ws.Frame) bool {
		if f.Header.OpCode == ws.OpPing {
			return false
		}
		return ws.WriteFrame(rw, ws.NewTextFrame(f.Payload)) == nil
	})
	expectRule(t, r, "R6455-5.1-01.01", "unmasked-frame", "pass")
}

// A Close frame without further replies fails the connection as required.
func TestInvalidFrameClose(t *testing.T) {
	r := frameOrigin(t, func(rw io.ReadWriter, f ws.Frame) bool {
		_ = ws.WriteFrame(rw, ws.NewCloseFrame(ws.NewCloseFrameBody(ws.StatusProtocolError, "")))
		return false
	})
	expectInvalidFramesRejected(t, r)
}

// Read frames without the header checks of the server library.
func frameOrigin(t *testing.T, reply func(io.ReadWriter, ws.Frame) bool) Report {
	t.Helper()
	t.Setenv("PATH", t.TempDir())
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		c, _, _, err := ws.UpgradeHTTP(q, w)
		if err != nil {
			return
		}
		defer closeFixture(t, c)
		for {
			frame, err := ws.ReadFrame(c)
			if err != nil {
				return
			}
			if frame.Header.Masked {
				frame = ws.UnmaskFrameInPlace(frame)
			}
			if !reply(c, frame) {
				return
			}
		}
	}))
	defer s.Close()
	return evaluate(t, protocolTarget(t, s, "websocket", "HTTP/1.1"), Options{Timeout: 500 * time.Millisecond})
}
