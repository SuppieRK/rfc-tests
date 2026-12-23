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
	for _, name := range []string{"reserved-bit", "reserved-bit-2", "reserved-bit-3"} {
		expectRule(t, r, "R6455-5.2-02.02", name, "fail")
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
			frame, err := readClientFrame(c)
			if err != nil || !reply(c, frame) {
				return
			}
		}
	}))
	defer s.Close()
	return evaluate(t, protocolTarget(t, s, "websocket", "HTTP/1.1"), Options{Timeout: 500 * time.Millisecond})
}

func readClientFrame(r io.Reader) (ws.Frame, error) {
	h, err := ws.ReadHeader(r)
	if err != nil {
		return ws.Frame{}, err
	}
	// The client sends only short frames.
	if h.Length > 125 {
		return ws.Frame{}, io.ErrShortBuffer
	}
	frame := ws.Frame{Header: h, Payload: make([]byte, h.Length)}
	if _, err = io.ReadFull(r, frame.Payload); err == nil && h.Masked {
		frame = ws.UnmaskFrameInPlace(frame)
	}
	return frame, err
}

// Only an actual server frame can violate the reserved-code or reason rules.
func TestCloseEcho(t *testing.T) {
	r := frameOrigin(t, func(rw io.ReadWriter, f ws.Frame) bool {
		if f.Header.OpCode == ws.OpClose {
			_ = ws.WriteFrame(rw, ws.NewCloseFrame(f.Payload))
			return false
		}
		return false
	})
	expectRule(t, r, "R6455-7.4.1-03.02", "close-1005", "fail")
	expectRule(t, r, "R6455-5.5.1-01.03", "close-invalid-reason", "fail")
	expectRule(t, r, "R6455-8.1-01.01", "close-invalid-reason", "fail")
}

// RFC 6455 section 5.4. No extension allows interleaved data messages here.
func TestServerFragmentSequence(t *testing.T) {
	for _, wire := range []string{"\x80\x00", "\x01\x00\x82\x00"} {
		r := frameOrigin(t, func(rw io.ReadWriter, _ ws.Frame) bool {
			_, _ = io.WriteString(rw, wire)
			return false
		})
		expectRule(t, r, "R6455-5.4-02.01", "ping", "fail")
	}
}

// RFC 6455 section 5.2. The length itself is malformed even without any payload.
func TestServerLengthHighBit(t *testing.T) {
	r := frameOrigin(t, func(rw io.ReadWriter, _ ws.Frame) bool {
		_, _ = io.WriteString(rw, "\x81\x7f\x80\x00\x00\x00\x00\x00\x00\x00")
		return false
	})
	expectRule(t, r, "R6455-5.2-04.02", "ping", "fail")
}

// RFC 6455 section 7.4.1 reserves 1004 without an explicit MUST NOT.
func TestReservedClose1004(t *testing.T) {
	r := frameOrigin(t, func(rw io.ReadWriter, _ ws.Frame) bool {
		_ = ws.WriteFrame(rw, ws.NewCloseFrame(ws.NewCloseFrameBody(1004, "")))
		return false
	})
	expectRule(t, r, "R6455-7.4.1-03.01", "ping", "warning")
}

func TestEmptyCloseAfter1005(t *testing.T) {
	r := frameOrigin(t, func(rw io.ReadWriter, _ ws.Frame) bool {
		_ = ws.WriteFrame(rw, ws.NewCloseFrame(nil))
		return false
	})
	expectRule(t, r, "R6455-7.4.1-03.02", "close-1005", "pass")
}

// RFC 6455 sections 7.4.1 and 8.1. Code 1007 signals invalid payload data.
func TestCloseReasonRejected(t *testing.T) {
	r := frameOrigin(t, func(rw io.ReadWriter, _ ws.Frame) bool {
		_ = ws.WriteFrame(rw, ws.NewCloseFrame(ws.NewCloseFrameBody(1007, "invalid text")))
		return false
	})
	expectRule(t, r, "R6455-8.1-01.01", "close-invalid-reason", "pass")
}

// RFC 6455 section 5.4. This peer accepts complete messages but treats
// a Ping during a data message as a protocol error.
func TestPingBetweenFragments(t *testing.T) {
	r := frameOrigin(t, func(rw io.ReadWriter, f ws.Frame) bool {
		if f.Header.OpCode == ws.OpText && !f.Header.Fin {
			next, err := readClientFrame(rw)
			if err == nil && next.Header.OpCode == ws.OpPing {
				_ = ws.WriteFrame(rw, ws.NewCloseFrame(ws.NewCloseFrameBody(ws.StatusProtocolError, "")))
			}
			return false
		}
		if f.Header.OpCode == ws.OpPing {
			return ws.WriteFrame(rw, ws.NewPongFrame(f.Payload)) == nil
		}
		return ws.WriteFrame(rw, f) == nil && f.Header.OpCode != ws.OpClose
	})
	expectRule(t, r, "R6455-5.4-03.01", "ping-between-fragments", "fail")
}

// RFC 6455 section 5.4. The server may echo each fragment as it arrives.
func TestStreamingPingBetweenFragments(t *testing.T) {
	r := frameOrigin(t, func(rw io.ReadWriter, f ws.Frame) bool {
		if f.Header.OpCode == ws.OpPing {
			return ws.WriteFrame(rw, ws.NewPongFrame(f.Payload)) == nil
		}
		return ws.WriteFrame(rw, f) == nil && f.Header.OpCode != ws.OpClose
	})
	expectRule(t, r, "R6455-5.4-02.01", "ping-between-fragments", "pass")
	expectRule(t, r, "R6455-5.4-03.01", "ping-between-fragments", "pass")
}
