package verify

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Respond normally to a request with an initial HEADERS frame. On an
// unexpected control or request frame, send a controlled connection error.
func frameOrigin3(t *testing.T, code http3.ErrCode) Report {
	t.Helper()
	return frameOriginControl3(t, code, []byte{0, 4, 0})
}

func frameOriginControl3(t *testing.T, code http3.ErrCode, control []byte) Report {
	t.Helper()
	return frameOriginTail3(t, code, control, nil)
}
func frameOriginTail3(t *testing.T, code http3.ErrCode, control, tail []byte) Report {
	t.Helper()
	target, opt := rawHTTP3Fixture(t, "http3", func(t *testing.T, c *quic.Conn) {
		writeUni3(t, c, control)
		reject := func() { _ = c.CloseWithError(quic.ApplicationErrorCode(code), "fixture") }
		go readControls3(c, reject)
		s, err := c.AcceptStream(t.Context())
		if err != nil {
			return
		}
		data, err := io.ReadAll(s)
		if err != nil || len(data) == 0 {
			return
		}
		if bytes.HasSuffix(data, []byte{1, 2, 0, 0, 0, 0}) || bytes.HasSuffix(data, []byte{1, 2, 0, 0, 1, 2, 0, 0}) || data[0] != 1 || bytes.Equal(data, []byte{1, 4, 0, 0, 0xd1}) || bytes.Equal(data, []byte{1, 4, 0, 0, 0xff, 36}) {
			reject()
			return
		}
		// A concurrent control-stream rejection can interrupt this GET.
		if writeHeaders3(s, "content-length", "10") == nil {
			_, _ = s.Write(append([]byte("\x00\x0a"+identity), tail...))
		}
		_ = s.Close()
	})
	return evaluate(t, target, opt)
}

func readControls3(c *quic.Conn, reject func()) {
	stream, err := c.AcceptUniStream(c.Context())
	if err != nil {
		return
	}
	var head [3]byte
	if _, err = io.ReadFull(stream, head[:]); err != nil || head != [3]byte{0, 4, 0} {
		reject()
		return
	}
	go readExtra3(c, reject)
	if n, err := stream.Read(head[:]); n > 0 || errors.Is(err, io.EOF) {
		reject()
	}
}

func readExtra3(c *quic.Conn, reject func()) {
	s, err := c.AcceptUniStream(c.Context())
	if err != nil {
		return
	}
	data := make([]byte, 1)
	if _, err = io.ReadFull(s, data); err != nil {
		return
	}
	if data[0] == 2 || data[0] == 3 {
		go func() {
			if _, e := s.Read(data); e == nil {
				reject()
			}
		}()
		if _, err = c.AcceptUniStream(c.Context()); err != nil {
			return
		}
	}
	reject()
}

// RFC 9114 sections 7.2.1, 7.2.2 and 7.2.4.
func TestControlFrameErrors3(t *testing.T) {
	r := frameOrigin3(t, http3.ErrCodeFrameUnexpected)
	expectRule(t, r, "R9114-7.2.4-04.01", "second-settings", "pass")
	expectRule(t, r, "R9114-7.2.1-01.01", "control-data", "pass")
	expectRule(t, r, "R9114-7.2.2-01.01", "control-headers", "pass")
}

// RFC 9114 sections 4, 6 and 7, RFC 9204 section 3.1.
func TestControlStreams3(t *testing.T) {
	r := frameOrigin3(t, http3.ErrCodeGeneralProtocolError)
	expectRule(t, r, "R9114-6.2.1-03.01", "duplicate-control", "pass")
	expectRule(t, r, "R9114-6.2.2-01.01", "client-push-stream", "pass")
	expectRule(t, r, "R9114-6.2.1-04.01", "closed-control", "pass")
	expectRule(t, r, "R9114-6.2.1-04.02", "missing-settings", "pass")
}

// RFC 9114 sections 4, 6 and 7, RFC 9204 section 3.1.
func TestControlValues3(t *testing.T) {
	r := frameOrigin3(t, http3.ErrCodeGeneralProtocolError)
	expectRule(t, r, "R9114-7.1-02.01", "extra-payload", "pass")
	expectRule(t, r, "R9114-7.1-02.01", "missing-payload", "pass")
	for _, scenario := range []string{"reserved-setting-3", "reserved-setting-4", "reserved-setting-5"} {
		expectRule(t, r, "R9114-7.2.4.1-01.01", scenario, "pass")
	}
	expectRule(t, r, "R9114-7.2.4.1-01.01", "reserved-setting", "pass")
	expectRule(t, r, "R9114-7.2.8-01.01", "reserved-frame-2", "pass")
	expectRule(t, r, "R9114-7.2.8-01.01", "reserved-frame-6", "pass")
	expectRule(t, r, "R9114-7.2.8-01.01", "reserved-frame-8", "pass")
	expectRule(t, r, "R9114-7.2.8-01.01", "reserved-frame-9", "pass")
	expectRule(t, r, "R9114-7.2.7-01.02", "decreasing-push-id", "pass")
	expectRule(t, r, "R9114-7.2.3-01.02", "cancel-above-limit", "pass")
	expectRule(t, r, "R9114-7.2.3-01.03", "cancel-unpromised", "pass")
}

// RFC 9114 sections 4, 6 and 7, RFC 9204 section 3.1.
func TestRequestFrames3(t *testing.T) {
	r := frameOrigin3(t, http3.ErrCodeGeneralProtocolError)
	expectRule(t, r, "R9114-7.2.4-04.02", "request-settings", "pass")
	expectRule(t, r, "R9114-7.2.5-01.01", "client-push-promise", "pass")
	expectRule(t, r, "R9114-7.2.7-01.01", "request-max-push-id", "pass")
	expectRule(t, r, "R9114-7.2.3-01.01", "request-cancel-push", "pass")
	expectRule(t, r, "R9114-4.1-01.01", "data-before-headers", "pass")
	expectRule(t, r, "R9204-3.1-01.01", "invalid-static-index", "pass")
}

// RFC 9114 section 8.1. INTERNAL_ERROR is distinct from GENERAL_PROTOCOL_ERROR.
func TestFrameInternalError3(t *testing.T) {
	r := frameOrigin3(t, http3.ErrCodeInternalError)
	expectRule(t, r, "R9114-6.2.1-03.01", "duplicate-control", "fail")
	expectRule(t, r, "R9114-6.2.2-01.01", "client-push-stream", "fail")
	expectRule(t, r, "R9114-6.2.1-04.01", "closed-control", "fail")
	expectRule(t, r, "R9114-6.2.1-04.02", "missing-settings", "fail")
	expectRule(t, r, "R9114-7.1-02.01", "extra-payload", "fail")
	expectRule(t, r, "R9114-7.2.4.1-01.01", "reserved-setting", "fail")
	expectRule(t, r, "R9114-7.2.8-01.01", "reserved-frame-9", "fail")
	expectRule(t, r, "R9114-7.2.7-01.02", "decreasing-push-id", "fail")
	expectRule(t, r, "R9114-7.2.3-01.02", "cancel-above-limit", "fail")
	expectRule(t, r, "R9114-7.2.3-01.03", "cancel-unpromised", "fail")
	expectRule(t, r, "R9114-7.2.4-04.02", "request-settings", "fail")
	expectRule(t, r, "R9114-7.2.5-01.01", "client-push-promise", "fail")
	expectRule(t, r, "R9114-7.2.7-01.01", "request-max-push-id", "fail")
	expectRule(t, r, "R9114-7.2.3-01.01", "request-cancel-push", "fail")
	expectRule(t, r, "R9114-4.1-01.01", "data-before-headers", "fail")
	expectRule(t, r, "R9204-3.1-01.01", "invalid-static-index", "fail")
	expectRule(t, r, "R9114-7.2.4-04.01", "second-settings", "fail")
	expectRule(t, r, "R9114-7.2.1-01.01", "control-data", "fail")
	expectRule(t, r, "R9114-7.2.2-01.01", "control-headers", "fail")
}

// RFC 9114 section 8. Unknown application codes convey no error type.
func TestFrameUnknownError3(t *testing.T) {
	r := frameOrigin3(t, 0xface)
	expectScenarioGap(t, r, "R9114-6.2.1-03.01", "duplicate-control", "unobservable")
}

// RFC 9114 sections 6.2 and 8.1. The single stream credit is used by
// the legal control stream. A close cannot reject an unsent second stream.
func TestUnsentStream3(t *testing.T) {
	target, opt := configuredHTTP3Fixture(t, "http3", &quic.Config{MaxIncomingUniStreams: 1}, func(t *testing.T, c *quic.Conn) {
		writeUni3(t, c, []byte{0, 4, 0})
		ctx, cancel := context.WithTimeout(c.Context(), 100*time.Millisecond)
		defer cancel()
		s, err := c.AcceptStream(ctx)
		if err != nil {
			_ = c.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeGeneralProtocolError), "unrelated")
			return
		}
		if _, err = io.Copy(io.Discard, s); err == nil {
			writeLengthResponse3(t, s, "10")
			closeFixture(t, s)
		}
	})
	r := evaluate(t, target, opt)
	expectScenarioGap(t, r, "R9114-6.2.1-03.01", "duplicate-control", "blocked")
	expectScenarioGap(t, r, "R9114-6.2.2-01.01", "client-push-stream", "blocked")
}

// RFC 9114 section 6.2.1. The HEAD control stream does not govern fresh connections.
func TestFrameChecksDespiteBadSettings3(t *testing.T) {
	r := frameOriginControl3(t, http3.ErrCodeGeneralProtocolError, []byte{0, 0x21, 0})
	expectRule(t, r, "R9114-6.2.1-01.02", "control-stream", "fail")
	expectRule(t, r, "R9114-4.1-01.01", "data-before-headers", "pass")
}

// RFC 9114 section 7.2.4.1. HTTP/2-only setting identifiers are reserved.
func TestReservedServerSettings3(t *testing.T) {
	r := frameOriginControl3(t, http3.ErrCodeGeneralProtocolError, []byte{0, 4, 8, 2, 0, 3, 0, 4, 0, 5, 0})
	expectRule(t, r, "R9114-7.2.4.1-02.01", "control-stream", "fail")
}

// RFC 9114 section 7.2.4. A server may send only one SETTINGS frame.
func TestSecondServerSettings3(t *testing.T) {
	r := frameOriginControl3(t, http3.ErrCodeGeneralProtocolError, []byte{0, 4, 0, 0x21, 0, 4, 0})
	expectRule(t, r, "R9114-7.2.4-05.01", "control-stream", "fail")
}

// RFC 9114 section 7.2.6. Even a single GOAWAY must use a request stream ID.
func TestServerGoAwayType3(t *testing.T) {
	r := frameOriginControl3(t, http3.ErrCodeGeneralProtocolError, []byte{0, 4, 0, 7, 1, 1})
	expectRule(t, r, "R9114-7.2.6-01.01", "control-stream", "fail")
	r = frameOriginControl3(t, http3.ErrCodeGeneralProtocolError, []byte{0, 4, 0, 7, 1, 4})
	expectRule(t, r, "R9114-7.2.6-01.01", "control-stream", "pass")
}

// RFC 9114 section 7.2.4. SETTINGS cannot follow response DATA.
func TestResponseSettings3(t *testing.T) {
	r := frameOriginTail3(t, http3.ErrCodeGeneralProtocolError, []byte{0, 4, 0}, []byte{4, 0})
	expectRule(t, r, "R9114-7.2.4-05.02", "get", "fail")
}

// RFC 9114 section 4.1. Unknown extensions may follow trailers.
func TestAfterTrailers3(t *testing.T) {
	for _, tc := range []struct {
		tail []byte
		want string
	}{
		{[]byte{0, 0}, "fail"}, {[]byte{1, 2, 0, 0}, "fail"}, {[]byte{0x21, 0}, "pass"},
	} {
		r := frameOriginTail3(t, http3.ErrCodeGeneralProtocolError, []byte{0, 4, 0}, append([]byte{1, 2, 0, 0}, tc.tail...))
		expectRule(t, r, "R9114-4.1-02.01", "get", tc.want)
	}
}

// RFC 9114 sections 4.1 and 7.2. Only answer once request HEADERS
// arrive. Ignore earlier frames, and ignore the control stream entirely.
func permissiveHTTP3(t *testing.T) Report {
	t.Helper()
	target, opt := rawHTTP3Fixture(t, "http3", func(t *testing.T, c *quic.Conn) {
		writeUni3(t, c, []byte{0, 4, 0})
		s, err := c.AcceptStream(c.Context())
		if err != nil {
			return
		}
		data, err := io.ReadAll(s)
		if err != nil {
			return
		}
		for len(data) >= 2 && data[0] != 1 {
			n := int(data[1]) + 2
			if len(data) < n {
				return
			}
			data = data[n:]
		}
		if len(data) < 6 {
			return
		}
		writeLengthResponse3(t, s, "10")
		closeFixture(t, s)
	})
	return evaluate(t, target, opt)
}
func TestIgnoredRequestFrames3(t *testing.T) {
	r := permissiveHTTP3(t)
	expectRule(t, r, "R9114-7.2.4-04.02", "request-settings", "fail")
	expectRule(t, r, "R9114-7.2.5-01.01", "client-push-promise", "fail")
	expectRule(t, r, "R9114-7.2.7-01.01", "request-max-push-id", "fail")
	expectRule(t, r, "R9114-7.2.3-01.01", "request-cancel-push", "fail")
	expectRule(t, r, "R9114-4.1-01.01", "data-before-headers", "fail")
	expectRule(t, r, "R9114-7.2.4-04.01", "second-settings", "warning")
}

// RFC 9114 sections 6.2.3 and 9. Extensions do not invalidate a GET.
func TestExtensions3(t *testing.T) {
	r := permissiveHTTP3(t)
	expectRule(t, r, "R9114-9-01.01", "unknown-frame", "pass")
	expectRule(t, r, "R9114-9-01.02", "unknown-setting", "pass")
	expectRule(t, r, "R9114-6.2.3-01.01", "unknown-stream", "pass")
	r = frameOrigin3(t, http3.ErrCodeGeneralProtocolError)
	expectRule(t, r, "R9114-9-01.01", "unknown-frame", "fail")
	expectRule(t, r, "R9114-9-01.02", "unknown-setting", "fail")
	expectRule(t, r, "R9114-6.2.3-01.01", "unknown-stream", "fail")
}

// RFC 9114 section 5.2 and RFC 9204 sections 3.1, 4.2 and 4.4.3.
func TestControlRejections3(t *testing.T) {
	r := frameOrigin3(t, http3.ErrCodeGeneralProtocolError)
	expectRule(t, r, "R9114-5.2-06.03", "increasing-goaway", "pass")
	expectRule(t, r, "R9204-4.2-01.01", "second-encoder", "pass")
	expectRule(t, r, "R9204-4.2-01.02", "second-decoder", "pass")
	expectRule(t, r, "R9204-3.1-01.02", "invalid-encoder-index", "pass")
	expectRule(t, r, "R9204-4.4.3-01.01", "zero-increment", "pass")
	r = frameOrigin3(t, http3.ErrCodeInternalError)
	expectRule(t, r, "R9114-5.2-06.03", "increasing-goaway", "fail")
	expectRule(t, r, "R9204-4.2-01.01", "second-encoder", "fail")
	expectRule(t, r, "R9204-4.2-01.02", "second-decoder", "fail")
	expectRule(t, r, "R9204-3.1-01.02", "invalid-encoder-index", "fail")
	expectRule(t, r, "R9204-4.4.3-01.01", "zero-increment", "fail")
	r = frameOrigin3(t, 0x201)
	expectRule(t, r, "R9204-3.1-01.02", "invalid-encoder-index", "pass")
	r = frameOrigin3(t, 0x202)
	expectRule(t, r, "R9204-4.4.3-01.01", "zero-increment", "pass")
}

// RFC 9114 section 4.1. A response can precede receipt of trailing frames.
func TestRequestAfterTrailers3(t *testing.T) {
	r := frameOrigin3(t, http3.ErrCodeFrameUnexpected)
	expectRule(t, r, "R9114-4.1-01.02", "data-after-trailers", "pass")
	expectRule(t, r, "R9114-4.1-01.03", "headers-after-trailers", "pass")
	r = permissiveHTTP3(t)
	expectRule(t, r, "R9114-4.1-01.02", "data-after-trailers", "warning")
	expectRule(t, r, "R9114-4.1-01.03", "headers-after-trailers", "warning")
}
