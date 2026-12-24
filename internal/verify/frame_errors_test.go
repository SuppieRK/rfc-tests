package verify

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Read framing as bytes so the library cannot reject the test input for us.
func frameErrorOrigin(t *testing.T, reply func(*http2.Framer, [8]byte) error) Report {
	t.Helper()
	return frameLimitOrigin(t, 16384, reply)
}

func frameLimitOrigin(t *testing.T, limit uint32, reply func(*http2.Framer, [8]byte) error, settings ...http2.Setting) Report {
	t.Helper()
	s := wireServer2(t, func(f *http2.Framer, _ net.Conn) error {
		if _, err := f.ReadFrame(); err != nil {
			return err
		}
		return writeWireResponse(f, "valid")
	}, func(f *http2.Framer, r io.Reader) error {
		if err := f.WriteSettings(append(settings, http2.Setting{ID: http2.SettingMaxFrameSize, Val: limit}, http2.Setting{ID: http2.SettingHeaderTableSize, Val: 0})...); err != nil {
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
			if code := fixtureBlockError2(payload, http2.Flags(h[4])); code != http2.ErrCodeNo {
				return f.WriteGoAway(0, code, nil)
			}
		}
		if h[3] == byte(http2.FramePing) && binary.BigEndian.Uint32(h[5:]) == 0 && len(payload) == 8 {
			return reply(f, [8]byte(payload))
		}
	}
}

// RFC 9113 sections 4.3 and 6.3. A peer that rejects missing request
// pseudo-fields still has to reject every malformed HPACK block.
func TestIgnoredFrameErrors2(t *testing.T) {
	r := frameErrorOrigin(t, func(f *http2.Framer, p [8]byte) error {
		err := replyToPings(f, p)
		stayOpen(f)
		return err
	})
	expectRule(t, r, "R9113-8.4-01.01", "client-push", "fail")
	expectRule(t, r, "R9113-5.1.1-01.01", "decreasing-stream", "fail")
	expectRule(t, r, "R9113-6.3-01.01", "priority-zero", "fail")
	expectRule(t, r, "R9113-4.3-01.01", "hpack-index-zero", "fail")
	expectRule(t, r, "R7541-2.3.3-01.01", "hpack-beyond-table", "fail")
	expectRule(t, r, "R7541-5.1-01.01", "hpack-integer", "fail")
	expectRule(t, r, "R7541-5.2-01.01", "hpack-padding", "fail")
	expectRule(t, r, "R7541-5.2-02.01", "hpack-long-padding", "fail")
	expectRule(t, r, "R7541-5.2-03.01", "hpack-eos", "fail")
	expectRule(t, r, "R7541-6.3-01.01", "hpack-table-size", "fail")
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
		{"other specific code", "warning", func(f *http2.Framer, _ [8]byte) error { return f.WriteGoAway(1, http2.ErrCodeFlowControl, nil) }},
		{"load", "", func(f *http2.Framer, _ [8]byte) error { return f.WriteGoAway(1, http2.ErrCodeEnhanceYourCalm, nil) }},
		{"fallback", "", func(f *http2.Framer, _ [8]byte) error { return f.WriteGoAway(1, http2.ErrCodeHTTP11Required, nil) }},
		{"closed", "", func(*http2.Framer, [8]byte) error { return nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel() // Each case waits on its own server.
			r := frameErrorOrigin(t, tc.reply)
			if tc.outcome == "" {
				expectScenarioGap(t, r, id, "priority-length", "unobservable")
				return
			}
			expectRule(t, r, id, "priority-length", tc.outcome)
			if tc.name == "reset" {
				expectRule(t, r, "R9113-6.9.1-01.01", "window-overflow-stream", "warning")
			}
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
	expectRule(t, r, "R9113-6.5-01.01", "settings-stream", "warning")
	expectRule(t, r, "R9113-6.5-01.02", "settings-ack-payload", "warning")
	expectRule(t, r, "R9113-6.5-01.03", "settings-length", "warning")
	expectRule(t, r, "R9113-6.5.2-01.01", "settings-push", "warning")
	expectRule(t, r, "R9113-6.9-02.03", "window-length", "warning")
	expectRule(t, r, "R9113-6.4-02.03", "reset-length", "warning")
	expectRule(t, r, "R9113-6.7-03.01", "ping-length", "warning")
	expectRule(t, r, "R9113-6.8-01.02", "goaway-length", "warning")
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
	expectRule(t, r, "R9113-6.9-02.01", "window-zero-stream", "warning")
	expectRule(t, r, "R9113-6.9-02.02", "window-zero-connection", "warning")
	expectRule(t, r, "R9113-6.5.2-01.03", "settings-frame-small", "warning")
	expectRule(t, r, "R9113-6.5.2-01.03", "settings-frame-large", "warning")
}

// RFC 9113 sections 4.3, 5.1.1, 6.10 and 8. Only the invalid HPACK
// index warrants COMPRESSION_ERROR.
func TestFrameSequenceErrors(t *testing.T) {
	r := frameErrorOrigin(t, func(f *http2.Framer, _ [8]byte) error {
		return f.WriteGoAway(1, http2.ErrCodeCompression, nil)
	})
	expectRule(t, r, "R9113-4.3-01.01", "hpack-index-zero", "pass")
	expectRule(t, r, "R7541-2.3.3-01.01", "hpack-beyond-table", "pass")
	expectRule(t, r, "R7541-5.1-01.01", "hpack-integer", "pass")
	expectRule(t, r, "R7541-5.2-01.01", "hpack-padding", "pass")
	expectRule(t, r, "R7541-5.2-02.01", "hpack-long-padding", "pass")
	expectRule(t, r, "R7541-5.2-03.01", "hpack-eos", "pass")
	expectRule(t, r, "R7541-6.3-01.01", "hpack-table-size", "pass")
	expectRule(t, r, "R9113-5.1.1-01.01", "decreasing-stream", "warning")
	expectRule(t, r, "R9113-6.1-02.01", "data-padding", "warning")
	expectRule(t, r, "R9113-6.2-02.01", "headers-padding", "warning")
	expectRule(t, r, "R9113-6.10-01.01", "continuation-interleaved", "warning")
	expectRule(t, r, "R9113-6.10-01.01", "continuation-stream", "warning")
	expectRule(t, r, "R9113-6.10-01.02", "continuation-alone", "warning")
	expectRule(t, r, "R9113-8.1-03.01", "trailers-without-end", "warning")
	expectRule(t, r, "R9113-8.4-01.01", "client-push", "warning")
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

// RFC 9113 sections 5.4 and 6.7. A PING ACK may overtake an
// already scheduled stream reset.
func TestStreamResetAfterPingAck(t *testing.T) {
	r := frameErrorOrigin(t, func(f *http2.Framer, p [8]byte) error {
		if err := f.WritePing(true, p); err != nil {
			return err
		}
		if _, err := f.ReadFrame(); err != nil {
			return nil
		}
		return f.WriteRSTStream(1, http2.ErrCodeProtocol)
	})
	expectRule(t, r, "R9113-8.1-03.01", "trailers-without-end", "pass")
}

// RFC 9113 section 4.2. The peer can close immediately on reading
// the size, without receiving the rest of the payload.
func TestFrameHeaderRejection(t *testing.T) {
	s := wireServer2(t, func(f *http2.Framer, _ net.Conn) error {
		if _, err := f.ReadFrame(); err != nil {
			return err
		}
		return writeWireResponse(f, "valid")
	}, func(f *http2.Framer, r io.Reader) error {
		if err := f.WriteSettings(); err != nil {
			return err
		}
		p, err := f.ReadFrame()
		if err != nil {
			return err
		}
		if err = f.WritePing(true, p.(*http2.PingFrame).Data); err != nil {
			return err
		}
		if _, err = f.ReadFrame(); err != nil {
			return err
		}
		var h [9]byte
		if _, err = io.ReadFull(r, h[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			} // No advertised concurrency limit to test.
			return err
		}
		return f.WriteGoAway(0, http2.ErrCodeFrameSize, nil)
	})
	defer s.Close()
	r := evaluate(t, protocolTarget(t, s, "http2", "HTTP/2"), Options{})
	expectRule(t, r, "R9113-4.2-02.01", "above-frame-limit", "pass")
	expectScenarioGap(t, r, "R9113-5.1.2-01.01", "concurrent-streams", "unobservable")
}

// RFC 9113 sections 5.1, 5.1.1, 5.5 and 6.9.2.
func TestFrameStateChanges(t *testing.T) {
	r := frameErrorOrigin(t, func(f *http2.Framer, _ [8]byte) error { return f.WriteGoAway(0, http2.ErrCodeProtocol, nil) })
	expectRule(t, r, "R9113-5.1-03.01", "data-after-end", "pass")
	expectRule(t, r, "R9113-5.1-03.01", "headers-after-end", "pass")
	expectRule(t, r, "R9113-5.1.1-01.01", "even-stream", "pass")
	expectRule(t, r, "R9113-5.5-01.01", "unknown-in-block", "pass")
	expectRule(t, r, "R9113-6.9.2-01.01", "settings-overflow", "pass")
	r = frameErrorOrigin(t, func(f *http2.Framer, _ [8]byte) error { return f.WriteGoAway(0, http2.ErrCodeCompression, nil) })
	expectRule(t, r, "R9113-5.1-03.01", "data-after-end", "warning")
	expectRule(t, r, "R9113-5.5-01.01", "unknown-in-block", "warning")
	expectRule(t, r, "R9113-6.9.2-01.01", "settings-overflow", "warning")
}

// RFC 9113 sections 4.1, 5.5 and 6.5.2. Unknown extensions outside
// a field block must not stop ordinary PING processing.
func TestIgnoredExtensions(t *testing.T) {
	r := frameErrorOrigin(t, func(f *http2.Framer, p [8]byte) error { return f.WritePing(true, p) })
	expectRule(t, r, "R9113-5.5-02.01", "unknown-frame", "pass")
	expectRule(t, r, "R9113-6.5.2-02.01", "unknown-setting", "pass")
	expectRule(t, r, "R9113-4.1-03.01", "unknown-flag", "pass")
	r = frameErrorOrigin(t, func(f *http2.Framer, _ [8]byte) error { return f.WriteGoAway(0, http2.ErrCodeProtocol, nil) })
	expectRule(t, r, "R9113-5.5-02.01", "unknown-frame", "fail")
	expectRule(t, r, "R9113-6.5.2-02.01", "unknown-setting", "fail")
	expectRule(t, r, "R9113-4.1-03.01", "unknown-flag", "fail")
}

// RFC 9113 sections 4.3.1, 5.2.1 and 6.9. Only one DATA octet
// is allowed. A zero window cannot prevent a PING ACK.
func TestWindowAndHeaderLimits(t *testing.T) {
	r := limitReply2(t, "ab")
	expectRule(t, r, "R9113-5.2.1-01.01", "one-byte-window", "fail")
	expectRule(t, r, "R7541-4.2-01.01", "one-byte-window", "fail")
	r = limitReply2(t, "a")
	expectRule(t, r, "R9113-6.9-01.01", "one-byte-window", "fail")
}

func limitReply2(t *testing.T, data string) Report {
	t.Helper()
	s := wireServer2(t, func(f *http2.Framer, _ net.Conn) error {
		if _, err := f.ReadFrame(); err != nil {
			return err
		}
		return writeWireResponse(f, "valid")
	}, func(f *http2.Framer, _ io.Reader) error {
		if err := f.WriteSettings(); err != nil {
			return err
		}
		p, err := f.ReadFrame()
		if err != nil {
			return err
		}
		_ = f.WriteSettingsAck()
		_ = f.WritePing(true, p.(*http2.PingFrame).Data)
		_, _ = f.ReadFrame()
		h, err := f.ReadFrame()
		if err != nil {
			return nil
		}
		if v, ok := h.(*http2.HeadersFrame); !ok || !v.StreamEnded() {
			return nil
		}
		_ = f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, BlockFragment: []byte{0x88}})
		_ = f.WriteData(1, false, []byte(data))
		if _, err = f.ReadFrame(); err == nil {
			_ = f.WriteGoAway(1, http2.ErrCodeFlowControl, nil)
		}
		return nil
	})
	defer s.Close()
	return evaluate(t, protocolTarget(t, s, "http2", "HTTP/2"), Options{})
}

// RFC 9113 section 6.9.2 applies only if the stream is still active.
func TestWindowRetiredBeforeSettings(t *testing.T) {
	r := frameErrorOrigin(t, func(f *http2.Framer, p [8]byte) error {
		if err := f.WriteData(1, true, []byte("x")); err != nil {
			return err
		}
		if err := f.WriteRSTStream(1, http2.ErrCodeNo); err != nil {
			return err
		}
		if err := f.WriteSettingsAck(); err != nil {
			return err
		}
		return f.WritePing(true, p)
	})
	expectScenarioGap(t, r, "R9113-6.9.2-01.01", "settings-overflow", "unobservable")
}

// RFC 9113 section 6.9.2. END_STREAM retires the sending window even without a reset.
func TestWindowEndedBeforeSettings(t *testing.T) {
	for _, body := range []bool{false, true} {
		r := frameErrorOrigin(t, func(f *http2.Framer, p [8]byte) error {
			if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, EndStream: !body, BlockFragment: []byte{0x88}}); err != nil {
				return err
			}
			if body {
				if err := f.WriteData(1, true, []byte("x")); err != nil {
					return err
				}
			}
			if err := f.WriteSettingsAck(); err != nil {
				return err
			}
			return f.WritePing(true, p)
		})
		expectScenarioGap(t, r, "R9113-6.9.2-01.01", "settings-overflow", "unobservable")
	}
}

// RFC 9113 sections 5.4.1 and 6.7. Prioritized ACK may precede GOAWAY.
func TestGoAwayAfterPingAck(t *testing.T) {
	r := frameErrorOrigin(t, func(f *http2.Framer, p [8]byte) error {
		if err := f.WritePing(true, p); err != nil {
			return err
		}
		return f.WriteGoAway(0, http2.ErrCodeProtocol, nil)
	})
	expectRule(t, r, "R9113-6.3-01.01", "priority-zero", "pass")
	expectRule(t, r, "R9113-5.1.1-01.01", "even-stream", "pass")
}

// RFC 9113 sections 5.4.1 and 6.7. Both ACKs may precede GOAWAY, and a
// server may retire its open streams first. Closure alone hides the reason.
func TestGoAwayAfterBothPingAcks(t *testing.T) {
	for _, tc := range []struct {
		name, outcome string
		reset         http2.ErrCode // sent first unless zero
		answer        func(*http2.Framer, [8]byte) error
		finish        func(*http2.Framer)
	}{
		{"late GOAWAY", "pass", 0, replyToPings, lateGoAway},
		{"canceled stream", "pass", http2.ErrCodeCancel, replyToPings, lateGoAway},
		{"retired stream", "pass", 0, func(f *http2.Framer, p [8]byte) error {
			_ = f.WriteRSTStream(1, http2.ErrCodeNo)
			return replyToPings(f, p)
		}, lateGoAway},
		{"stream error first", "pass", http2.ErrCodeProtocol, replyToOnePing, lateGoAway},
		{"stream error only", "fail", http2.ErrCodeProtocol, replyToOnePing, stayOpen},
		{"ignored", "fail", 0, replyToPings, stayOpen},
		{"refused", "", http2.ErrCodeRefusedStream, replyToOnePing, stayOpen},
		{"closed", "", 0, replyToPings, func(*http2.Framer) { time.Sleep(goAwayDelay) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := goAwayPeer(t, time.Minute, func(link frameLink2, a audit, c frameCase2) {
				a.frameReply2(link, c, [8]byte{1})
			}, func(f *http2.Framer) {
				if tc.reset != 0 {
					_ = f.WriteRSTStream(1, tc.reset)
				}
				// A check that settles for the reset hangs up early.
				_ = tc.answer(f, [8]byte{1})
				tc.finish(f)
			})
			if tc.outcome == "" {
				expectScenarioGap(t, r, "R9113-8.4-01.01", "client-push", "unobservable")
				return
			}
			expectRule(t, r, "R9113-8.4-01.01", "client-push", tc.outcome)
		})
	}
}

// RFC 9113 section 5.4.1. A timeout shorter than the wait or an
// interrupted run leaves the missing GOAWAY unproven.
func TestGoAwayWaitNeedsTime(t *testing.T) {
	await := func(link frameLink2, a audit, c frameCase2) { a.awaitGoAway2(link, c, "test") }
	r := goAwayPeer(t, goAwayDelay, await, stayOpen)
	expectScenarioGap(t, r, "R9113-8.4-01.01", "client-push", "unobservable")
	r = goAwayPeer(t, time.Minute, func(link frameLink2, a audit, c frameCase2) {
		timer := time.AfterFunc(goAwayDelay, func() { _ = link.conn.SetDeadline(time.Now()) })
		defer timer.Stop()
		await(link, a, c)
	}, stayOpen)
	expectScenarioGap(t, r, "R9113-8.4-01.01", "client-push", "blocked")
	if len(r.Findings) != 0 {
		t.Errorf("unexpected verdict %+v", r.Findings)
	}
}

// RFC 9113 section 5.4.1. The default --timeout allows 250 ms.
func TestGoAwayWait(t *testing.T) {
	if got := goAwayWait2(time.Now().Add(5 * time.Second)).Round(10 * time.Millisecond); got != 250*time.Millisecond {
		t.Errorf("default wait %s", got)
	}
	if got := goAwayWait2(time.Now().Add(100 * time.Millisecond)); got != 50*time.Millisecond {
		t.Errorf("shortest wait %s", got)
	}
}

const goAwayDelay = 20 * time.Millisecond

func goAwayPeer(t *testing.T, timeout time.Duration, check func(frameLink2, audit, frameCase2), peer func(*http2.Framer)) Report {
	t.Helper()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		peer(http2.NewFramer(server, server))
		_ = server.Close()
	}()
	r := Report{}
	link := frameLink2{http2.NewFramer(client, client), client, time.Now().Add(timeout), 200 * time.Millisecond}
	check(link, audit{r: &r, scenario: "client-push"}, frameCase2{rule: "R9113-8.4-01.01", stream: 1, want: http2.ErrCodeProtocol})
	_ = client.Close()
	<-done
	return r
}

// No second PING follows once the peer has reported a stream error.
func replyToOnePing(f *http2.Framer, p [8]byte) error { return f.WritePing(true, p) }

func lateGoAway(f *http2.Framer) {
	time.Sleep(goAwayDelay)
	_ = f.WriteGoAway(1, http2.ErrCodeProtocol, nil)
}

// Keep the connection open for longer than the client waits for GOAWAY.
func stayOpen(*http2.Framer) { time.Sleep(400 * time.Millisecond) }

// RFC 9113 section 6.9.2. An ACK alone cannot establish that the
// stream was active when the change took effect.
func TestWindowEndsBeforePing(t *testing.T) {
	r := frameErrorOrigin(t, func(f *http2.Framer, p [8]byte) error {
		if err := f.WriteSettingsAck(); err != nil {
			return err
		}
		if err := f.WriteSettingsAck(); err != nil {
			return err
		}
		if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, EndStream: true, BlockFragment: []byte{0x88}}); err != nil {
			return err
		}
		return replyToPings(f, p)
	})
	expectScenarioGap(t, r, "R9113-6.9.2-01.01", "settings-overflow", "unobservable")
}

func replyToPings(f *http2.Framer, p [8]byte) error {
	if err := f.WritePing(true, p); err != nil {
		return err
	}
	fr, err := f.ReadFrame()
	if err != nil {
		return nil
	}
	if ping, ok := fr.(*http2.PingFrame); ok {
		return f.WritePing(true, ping.Data)
	}
	return nil
}

// RFC 9113 sections 5.1 and 5.4.2. The peer sends the body only after new credit.
func TestStreamContinues(t *testing.T) {
	r := frameErrorOrigin(t, func(f *http2.Framer, p [8]byte) error {
		if err := replyToPings(f, p); err != nil {
			return err
		}
		fr, _ := f.ReadFrame()
		if w, ok := fr.(*http2.WindowUpdateFrame); ok && w.StreamID == 1 {
			if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, BlockFragment: []byte{0x88}}); err != nil {
				return err
			}
			return f.WriteData(1, true, []byte("body"))
		}
		return nil
	})
	expectRule(t, r, "R9113-5.1-03.01", "data-after-end", "fail")
	expectRule(t, r, "R9113-5.1-03.01", "headers-after-end", "fail")
	expectRule(t, r, "R9113-6.9-02.01", "window-zero-stream", "fail")
	// This case used the default window. Four bytes need no new credit.
	expectScenarioGap(t, r, "R9113-6.9.1-01.01", "window-overflow-stream", "unobservable")
	expectRule(t, r, "R9113-8.1-03.01", "trailers-without-end", "fail")
}

// RFC 9113 section 3.4. No GOAWAY is required for an invalid preface.
func TestPingBeforeSettings(t *testing.T) {
	for _, accept := range []bool{false, true} {
		s := prefaceOrigin(t, func(f *http2.Framer, _ net.Conn, b *bufio.Reader) error {
			h, err := b.Peek(4)
			if err != nil || h[3] == byte(http2.FramePing) {
				return nil
			}
			if _, err = f.ReadFrame(); err != nil {
				return err
			}
			return writeWireResponse(f, "valid")
		}, accept)
		r := evaluate(t, protocolTarget(t, s, "http2", "HTTP/2"), Options{})
		s.Close()
		want := "pass"
		if accept {
			want = "fail"
		}
		expectRule(t, r, "R9113-3.4-03.01", "ping-before-settings", want)
	}
}

// RFC 9113 section 5.1.2. Stream 1 remains open while stream 3 exceeds the limit.
func TestConcurrentStreamLimit(t *testing.T) {
	for _, reject := range []bool{false, true} {
		r := frameLimitOrigin(t, 16384, func(f *http2.Framer, _ [8]byte) error {
			if reject {
				return f.WriteRSTStream(3, http2.ErrCodeRefusedStream)
			}
			return f.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, EndHeaders: true, BlockFragment: []byte{0x88}})
		}, http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 1})
		want := "fail"
		if reject {
			want = "pass"
		}
		expectRule(t, r, "R9113-5.1.2-01.01", "concurrent-streams", want)
	}
}

// RFC 9113 section 8.1.1 permits an error response before a reset.
func TestTrailersRejectedAfterResponse(t *testing.T) {
	r := frameErrorOrigin(t, func(f *http2.Framer, p [8]byte) error {
		if err := replyToPings(f, p); err != nil {
			return err
		}
		fr, _ := f.ReadFrame()
		if w, ok := fr.(*http2.WindowUpdateFrame); ok && w.StreamID == 1 {
			if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, EndStream: true, BlockFragment: []byte{0x8c}}); err != nil {
				return err
			}
			_ = f.WriteRSTStream(1, http2.ErrCodeProtocol)
		}
		return nil
	})
	expectRule(t, r, "R9113-8.1-03.01", "trailers-without-end", "pass")
}

// RFC 9113 section 6.9. Count DATA before and after WINDOW_UPDATE,
// including padding. Response headers alone consume no flow credit.
func TestStreamCreditEvidence(t *testing.T) {
	for _, sendData := range []bool{false, true} {
		t.Run(strconv.FormatBool(sendData), func(t *testing.T) {
			t.Parallel()
			r := frameErrorOrigin(t, func(f *http2.Framer, p [8]byte) error { return creditReply2(f, p, sendData) })
			if sendData {
				expectRule(t, r, "R9113-5.1-03.01", "data-after-end", "fail")
			} else {
				expectScenarioGap(t, r, "R9113-5.1-03.01", "data-after-end", "unobservable")
			}
		})
	}
}

// RFC 9113 section 8.3.2 and RFC 9110 section 15 require numeric :status.
func TestConcurrentStreamInvalidStatus(t *testing.T) {
	r := frameLimitOrigin(t, 16384, func(f *http2.Framer, _ [8]byte) error {
		return f.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, EndHeaders: true, BlockFragment: []byte{0x08, 3, '2', 'x', 'x'}})
	}, http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 1})
	expectScenarioGap(t, r, "R9113-5.1.2-01.01", "concurrent-streams", "unobservable")
}

// RFC 9113 section 8.3.1. Retain the fields decoded before a bad literal.
// Deliberately allow table sizes above the advertised zero.
func fixtureBlockError2(block []byte, flags http2.Flags) http2.ErrCode {
	if len(block) == 0 || block[0] != 0x20 {
		return http2.ErrCodeCompression
	}
	if !flags.Has(http2.FlagHeadersEndStream) {
		return http2.ErrCodeNo
	}
	fields := map[string]string{}
	dec := hpack.NewDecoder(4096, func(f hpack.HeaderField) { fields[f.Name] = f.Value })
	_, _ = dec.Write(block)
	if fields[":method"] != "GET" || fields[":scheme"] == "" || fields[":path"] == "" || fields[":authority"] == "" {
		return http2.ErrCodeProtocol
	}
	return http2.ErrCodeNo
}

func creditReply2(f *http2.Framer, p [8]byte, sendData bool) error {
	if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, BlockFragment: []byte{0x88}}); err != nil {
		return err
	}
	if sendData {
		_ = f.WriteData(1, false, []byte("a"))
	}
	if err := replyToPings(f, p); err != nil {
		return err
	}
	fr, _ := f.ReadFrame()
	if w, ok := fr.(*http2.WindowUpdateFrame); ok && w.StreamID == 1 {
		if sendData {
			return f.WriteDataPadded(1, false, nil, []byte{0})
		}
		return f.WriteData(1, true, nil)
	}
	return nil
}

// RFC 9113 section 8.1.1. Local observation limits cannot prove that
// the peer ignored bad trailers while sending its error response.
func TestTrailersLongRejection(t *testing.T) {
	r := frameErrorOrigin(t, func(f *http2.Framer, p [8]byte) error {
		if err := replyToPings(f, p); err != nil {
			return err
		}
		fr, _ := f.ReadFrame()
		if w, ok := fr.(*http2.WindowUpdateFrame); !ok || w.StreamID != 1 {
			return nil
		}
		if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, BlockFragment: []byte{0x8c}}); err != nil {
			return err
		}
		for range 127 {
			if err := f.WriteData(1, false, []byte("x")); err != nil {
				return err
			}
		}
		return f.WriteRSTStream(1, http2.ErrCodeProtocol)
	})
	expectScenarioGap(t, r, "R9113-8.1-03.01", "trailers-without-end", "unobservable")
}

// RFC 9113 sections 6.7 and 8.1.1. An ACK can overtake a reset.
func TestTrailersResetAfterAck(t *testing.T) {
	r := frameErrorOrigin(t, func(f *http2.Framer, p [8]byte) error {
		if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndStream: true, EndHeaders: true, BlockFragment: []byte{0x8c}}); err != nil {
			return err
		}
		if err := f.WritePing(true, p); err != nil {
			return err
		}
		return f.WriteRSTStream(1, http2.ErrCodeProtocol)
	})
	expectRule(t, r, "R9113-8.1-03.01", "trailers-without-end", "pass")
}

// RFC 9113 section 6.9.1. A response exceeding the default stream
// window also needs fresh connection credit.
func TestIgnoredStreamOverflow(t *testing.T) {
	r := frameErrorOrigin(t, func(f *http2.Framer, p [8]byte) error {
		if err := replyToPings(f, p); err != nil {
			return err
		}
		if !bothWindowsUpdated(f) {
			return nil
		}
		if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, BlockFragment: []byte{0x88}}); err != nil {
			return err
		}
		for i := range 4 {
			if err := f.WriteData(1, i == 3, make([]byte, 16384)); err != nil {
				return err
			}
		}
		return nil
	})
	expectRule(t, r, "R9113-6.9.1-01.01", "window-overflow-stream", "fail")
}

func bothWindowsUpdated(f *http2.Framer) bool {
	var connection, stream bool
	for range 2 {
		frame, err := f.ReadFrame()
		if err != nil {
			return false
		}
		w, ok := frame.(*http2.WindowUpdateFrame)
		if !ok {
			return false
		}
		connection = connection || w.StreamID == 0
		stream = stream || w.StreamID == 1
	}

	return connection && stream
}

// RFC 9113 sections 6.7 and 6.9. A peer can leave the connection open
// after completing the response with newly granted flow credit.
func TestResumedResponseOnOpenConnection(t *testing.T) {
	r := frameErrorOrigin(t, func(f *http2.Framer, p [8]byte) error {
		if err := replyToPings(f, p); err != nil {
			return err
		}
		if !bothWindowsUpdated(f) {
			return nil
		}
		if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, BlockFragment: []byte{0x88}}); err != nil {
			return err
		}
		if err := f.WriteData(1, true, []byte("body")); err != nil {
			return err
		}
		fr, _ := f.ReadFrame()
		if ping, ok := fr.(*http2.PingFrame); ok && !ping.IsAck() {
			if err := f.WritePing(true, ping.Data); err != nil {
				return err
			}
			_, _ = f.ReadFrame()
		}
		return nil
	})
	expectRule(t, r, "R9113-5.1-03.01", "data-after-end", "fail")
	expectRule(t, r, "R9113-8.1-03.01", "trailers-without-end", "fail")
	expectScenarioGap(t, r, "R9113-6.9.1-01.01", "window-overflow-stream", "unobservable")
}

func TestErrorResponseBeforeStreamReset2(t *testing.T) {
	for _, ackFirst := range []bool{false, true} {
		t.Run(strconv.FormatBool(ackFirst), func(t *testing.T) {
			t.Parallel()
			r := frameErrorOrigin(t, func(f *http2.Framer, p [8]byte) error {
				return writeDelayedReset2(f, p, ackFirst)
			})
			expectRule(t, r, "R9113-8.1-03.01", "trailers-without-end", "pass")
		})
	}
}

func writeDelayedReset2(f *http2.Framer, p [8]byte, ackFirst bool) error {
	if err := replyToPings(f, p); err != nil {
		return err
	}
	if !bothWindowsUpdated(f) {
		return nil
	}
	fr, _ := f.ReadFrame()
	ping, ok := fr.(*http2.PingFrame)
	if !ok {
		return nil
	}
	if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, BlockFragment: []byte{0x8c}}); err != nil {
		return err
	}
	if ackFirst {
		_ = f.WritePing(true, ping.Data)
	}
	_ = f.WriteData(1, true, []byte("no"))
	if !ackFirst {
		_ = f.WritePing(true, ping.Data)
	}
	return f.WriteRSTStream(1, http2.ErrCodeProtocol)
}
