package verify

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// Read framing as bytes so the library cannot reject the test input for us.
func frameErrorOrigin(t *testing.T, reply func(*http2.Framer, [8]byte) error) Report {
	t.Helper()
	return frameLimitOrigin(t, 16384, reply)
}

func frameLimitOrigin(t *testing.T, limit uint32, reply func(*http2.Framer, [8]byte) error) Report {
	t.Helper()
	s := wireServer2(t, func(f *http2.Framer, _ net.Conn) error {
		if _, err := f.ReadFrame(); err != nil {
			return err
		}
		return writeWireResponse(f, "valid")
	}, func(f *http2.Framer, r io.Reader) error {
		if err := f.WriteSettings(http2.Setting{ID: http2.SettingMaxFrameSize, Val: limit}, http2.Setting{ID: http2.SettingHeaderTableSize, Val: 0}); err != nil {
			return err
		}
		first, err := f.ReadFrame()
		if err != nil {
			return err
		}
		if err := f.WritePing(true, first.(*http2.PingFrame).Data); err != nil {
			return err
		}
		return readProbe2(t, f, r, limit, reply)
	})
	defer s.Close()
	return evaluate(t, protocolTarget(t, s, "http2", "HTTP/2"), Options{})
}

func probeFrameBytes(t *testing.T, r io.Reader, limit uint32) ([9]byte, []byte, error) {
	t.Helper()
	var h [9]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return h, nil, err
	}
	payload := make([]byte, binary.BigEndian.Uint32(h[:4])>>8)
	if len(payload) >= 16384 && len(payload) != int(limit)+1 {
		t.Errorf("payload %d for advertised size %d", len(payload), limit)
	}
	_, err := io.ReadFull(r, payload)
	return h, payload, err
}

func readProbe2(t *testing.T, f *http2.Framer, r io.Reader, limit uint32, reply func(*http2.Framer, [8]byte) error) error {
	t.Helper()
	firstBlock := true
	for {
		h, payload, err := probeFrameBytes(t, r, limit)
		if errors.Is(err, io.EOF) {
			return nil
		} // An advertised limit may rule out this case.
		if err != nil {
			return err
		}
		// RFC 9113 section 4.3.1. Reject a setup field block without a
		// size update after the client acknowledges a zero table limit.
		if firstBlock && h[3] == byte(http2.FrameHeaders) && h[4]&byte(http2.FlagHeadersPadded) == 0 && h[8] != 0 {
			firstBlock = false
			if len(payload) == 0 || payload[0] != 0x20 {
				return f.WriteGoAway(0, http2.ErrCodeCompression, nil)
			}
		}
		if h[3] == byte(http2.FramePing) && binary.BigEndian.Uint32(h[5:]) == 0 && len(payload) == 8 {
			return reply(f, [8]byte(payload))
		}
	}
}

// RFC 9113 section 6.3. Continuing after PRIORITY on stream zero is invalid.
func TestIgnoredPriorityZero(t *testing.T) {
	r := frameErrorOrigin(t, func(f *http2.Framer, ping [8]byte) error { return f.WritePing(true, ping) })
	expectRule(t, r, "R9113-6.3-01.01", "priority-zero", "fail")
}

// RFC 9113 sections 5.4.1 and 6.3. A connection error can replace a
// stream error. A bare close establishes rejection without its type.
func TestFrameErrorScope(t *testing.T) {
	const id = "R9113-6.3-01.02"
	for _, tc := range []struct {
		name, outcome string
		reply         func(*http2.Framer, [8]byte) error
	}{
		{"reset", "pass", func(f *http2.Framer, _ [8]byte) error { return f.WriteRSTStream(1, http2.ErrCodeFrameSize) }},
		{"connection", "pass", func(f *http2.Framer, _ [8]byte) error { return f.WriteGoAway(1, http2.ErrCodeFrameSize, nil) }},
		{"generic", "pass", func(f *http2.Framer, _ [8]byte) error { return f.WriteGoAway(1, http2.ErrCodeProtocol, nil) }},
		{"internal", "pass", func(f *http2.Framer, _ [8]byte) error { return f.WriteRSTStream(1, http2.ErrCodeInternal) }},
		{"wrong", "fail", func(f *http2.Framer, _ [8]byte) error { return f.WriteGoAway(1, http2.ErrCodeFlowControl, nil) }},
		{"load", "", func(f *http2.Framer, _ [8]byte) error { return f.WriteGoAway(1, http2.ErrCodeEnhanceYourCalm, nil) }},
		{"fallback", "", func(f *http2.Framer, _ [8]byte) error { return f.WriteGoAway(1, http2.ErrCodeHTTP11Required, nil) }},
		{"closed", "", func(*http2.Framer, [8]byte) error { return nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := frameErrorOrigin(t, tc.reply)
			if tc.outcome == "" {
				expectScenarioGap(t, r, id, "priority-length", "unobservable")
				return
			}
			expectRule(t, r, id, "priority-length", tc.outcome)
		})
	}
}

// RFC 9113 sections 5.1 and 6.1–6.8. The required error depends on
// which part of the frame was invalid. Section 5.4 also permits a generic error.
func TestFrameProtocolAndSizeErrors(t *testing.T) {
	r := frameErrorOrigin(t, func(f *http2.Framer, _ [8]byte) error {
		return f.WriteGoAway(0, http2.ErrCodeProtocol, nil)
	})
	expectRule(t, r, "R9113-5.1-02.01", "idle-data", "pass")
	expectRule(t, r, "R9113-6.1-01.01", "data-zero", "pass")
	expectRule(t, r, "R9113-6.2-01.01", "headers-zero", "pass")
	expectRule(t, r, "R9113-6.4-02.01", "reset-zero", "pass")
	expectRule(t, r, "R9113-6.4-02.02", "reset-idle", "pass")
	expectRule(t, r, "R9113-6.7-02.02", "ping-stream", "pass")
	expectRule(t, r, "R9113-6.8-01.01", "goaway-stream", "pass")
	expectRule(t, r, "R9113-6.7-03.01", "ping-length", "pass")
	r = frameErrorOrigin(t, func(f *http2.Framer, _ [8]byte) error { return f.WriteGoAway(0, http2.ErrCodeFlowControl, nil) })
	expectRule(t, r, "R9113-6.5-01.01", "settings-stream", "fail")
	expectRule(t, r, "R9113-6.5-01.02", "settings-ack-payload", "fail")
	expectRule(t, r, "R9113-6.5-01.03", "settings-length", "fail")
	expectRule(t, r, "R9113-6.5.2-01.01", "settings-push", "fail")
	expectRule(t, r, "R9113-6.9-02.03", "window-length", "fail")
	expectRule(t, r, "R9113-6.4-02.03", "reset-length", "fail")
	expectRule(t, r, "R9113-6.7-03.01", "ping-length", "fail")
	expectRule(t, r, "R9113-6.8-01.02", "goaway-length", "fail")
}

// RFC 9113 sections 6.5.2 and 6.9.1. A window overflow is a flow
// control error. A zero increment or invalid frame limit is not.
func TestWindowAndSettingErrors(t *testing.T) {
	r := frameErrorOrigin(t, func(f *http2.Framer, _ [8]byte) error {
		return f.WriteGoAway(1, http2.ErrCodeFlowControl, nil)
	})
	expectRule(t, r, "R9113-6.5.2-01.02", "settings-window", "pass")
	expectRule(t, r, "R9113-6.9.1-01.01", "window-overflow-stream", "pass")
	expectRule(t, r, "R9113-6.9.1-01.02", "window-overflow-connection", "pass")
	expectRule(t, r, "R9113-6.9-02.01", "window-zero-stream", "fail")
	expectRule(t, r, "R9113-6.9-02.02", "window-zero-connection", "fail")
	expectRule(t, r, "R9113-6.5.2-01.03", "settings-frame-small", "fail")
	expectRule(t, r, "R9113-6.5.2-01.03", "settings-frame-large", "fail")
}

// RFC 9113 sections 4.3, 5.1.1, 6.10 and 8. Only the invalid HPACK
// index warrants COMPRESSION_ERROR.
func TestFrameSequenceErrors(t *testing.T) {
	r := frameErrorOrigin(t, func(f *http2.Framer, _ [8]byte) error {
		return f.WriteGoAway(1, http2.ErrCodeCompression, nil)
	})
	expectRule(t, r, "R9113-4.3-01.01", "hpack-index-zero", "pass")
	expectRule(t, r, "R9113-5.1.1-01.01", "decreasing-stream", "fail")
	expectRule(t, r, "R9113-6.1-02.01", "data-padding", "fail")
	expectRule(t, r, "R9113-6.2-02.01", "headers-padding", "fail")
	expectRule(t, r, "R9113-6.10-01.01", "continuation-interleaved", "fail")
	expectRule(t, r, "R9113-6.10-01.01", "continuation-stream", "fail")
	expectRule(t, r, "R9113-6.10-01.02", "continuation-alone", "fail")
	expectRule(t, r, "R9113-8.1-03.01", "trailers-without-end", "fail")
	expectRule(t, r, "R9113-8.4-01.01", "client-push", "fail")
}

// RFC 9113 section 4.2. Respect an increased limit, and skip an
// oversized test when it would exceed the observation budget.
func TestFrameSizeNegotiation(t *testing.T) {
	reply := func(f *http2.Framer, _ [8]byte) error {
		return f.WriteGoAway(0, http2.ErrCodeFrameSize, nil)
	}
	r := frameLimitOrigin(t, 32768, reply)
	expectRule(t, r, "R9113-4.2-02.01", "above-frame-limit", "pass")
	r = frameLimitOrigin(t, 1<<24-1, reply)
	expectScenarioGap(t, r, "R9113-4.2-02.01", "above-frame-limit", "unobservable")
}

// RFC 9113 section 6.7. If the control PING times out, no malformed
// frame has been tested. The report must remain incomplete.
func TestFrameControlTimeout(t *testing.T) {
	s := wireServer2(t, func(f *http2.Framer, _ net.Conn) error {
		if _, err := f.ReadFrame(); err != nil {
			return err
		}
		return writeWireResponse(f, "valid")
	}, func(f *http2.Framer, r io.Reader) error {
		if err := f.WriteSettings(); err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, r)
		return nil
	})
	defer s.Close()
	r := evaluate(t, protocolTarget(t, s, "http2", "HTTP/2"), Options{Timeout: 50 * time.Millisecond})
	expectScenarioGap(t, r, "R9113-6.7-03.01", "ping-length", "blocked")
}

func TestZeroHeaderTableSetup(t *testing.T) {
	r := frameErrorOrigin(t, func(f *http2.Framer, _ [8]byte) error { return f.WriteGoAway(0, http2.ErrCodeProtocol, nil) })
	expectRule(t, r, "R9113-6.3-01.02", "priority-length", "pass")
	expectRule(t, r, "R9113-6.10-01.01", "continuation-stream", "pass")
}
