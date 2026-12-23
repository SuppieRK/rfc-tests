package verify

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Respond normally to a request with an initial HEADERS frame. On an
// unexpected control or request frame, send a controlled connection error.
func frameOrigin3(t *testing.T, code http3.ErrCode) Report {
	t.Helper()
	target, opt := rawHTTP3Fixture(t, "http3", func(t *testing.T, c *quic.Conn) {
		writeUni3(t, c, []byte{0, 4, 0})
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
		if data[0] != 1 || bytes.Equal(data, []byte{1, 4, 0, 0, 0xd1}) || bytes.Equal(data, []byte{1, 4, 0, 0, 0xff, 36}) {
			reject()
			return
		}
		writeLengthResponse3(t, s, "10")
		closeFixture(t, s)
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
	go func() {
		if _, err := c.AcceptUniStream(c.Context()); err == nil {
			reject()
		}
	}()
	if n, err := stream.Read(head[:]); n > 0 || errors.Is(err, io.EOF) {
		reject()
	}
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
