package verify

import (
	"net"
	"testing"

	"golang.org/x/net/http2"
)

// Send a server frame on the same connection as a normal file response.
func serverFrameReport(t *testing.T, send func(*http2.Framer) error) Report {
	t.Helper()
	s := wireServer(t, func(f *http2.Framer, _ net.Conn) error {
		if _, err := f.ReadFrame(); err != nil {
			return err
		}
		if err := f.WriteSettings(); err != nil {
			return err
		}
		if err := f.WriteSettingsAck(); err != nil {
			return err
		}
		if err := send(f); err != nil {
			return err
		}
		return writeWireBody(f, "valid")
	})
	defer s.Close()
	return evaluate(t, protocolTarget(t, s, "http2", "HTTP/2"), Options{})
}

// RFC 9113 sections 6.6 and 6.5.2. The client preface disables push.
func TestServerPushDisabled2(t *testing.T) {
	r := serverFrameReport(t, func(f *http2.Framer) error {
		return f.WritePushPromise(http2.PushPromiseParam{StreamID: 1, PromiseID: 2, EndHeaders: true, BlockFragment: []byte{0x82, 0x86, 0x84, 0x01, 1, 'x'}})
	})
	expectRule(t, r, "R9113-6.6-01.01", "get", "fail")
}

// RFC 9113 sections 6.5.2 and 8.4. Check every received parameter,
// including an invalid value followed by a valid replacement.
func TestServerSettings2(t *testing.T) {
	for _, tc := range []struct {
		push, size uint32
		want       string
	}{
		{0, 16384, "pass"}, {0, 16777215, "pass"}, {1, 16383, "fail"}, {2, 16777216, "fail"},
	} {
		r := serverFrameReport(t, func(f *http2.Framer) error {
			return f.WriteSettings(
				http2.Setting{ID: http2.SettingEnablePush, Val: tc.push},
				http2.Setting{ID: http2.SettingMaxFrameSize, Val: tc.size},
				http2.Setting{ID: http2.SettingEnablePush, Val: 0},
				http2.Setting{ID: http2.SettingMaxFrameSize, Val: 16384},
			)
		})
		expectRule(t, r, "R9113-6.5.2-03.01", "get", tc.want)
		expectRule(t, r, "R9113-6.5.2-03.02", "get", tc.want)
	}
}

// A rejected frame can be sufficient evidence of a sender violation
// even when the file check itself is blocked.
func rejectedServerFrame(t *testing.T, send func(*http2.Framer) error, rule string) {
	t.Helper()
	s := wireServer(t, func(f *http2.Framer, _ net.Conn) error {
		if _, err := f.ReadFrame(); err != nil {
			return err
		}
		return send(f)
	})
	defer s.Close()
	r := evaluate(t, protocolTarget(t, s, "http2", "HTTP/2"), Options{})
	expectRule(t, r, rule, "get", "fail")
	r.FailOn = "violation"
	if r.Complete || r.ExitCode() != 1 {
		t.Fatalf("complete %t, violation exit %d", r.Complete, r.ExitCode())
	}
}

// RFC 9113 section 6.5.2. The reader can reject the initial SETTINGS
// before it exposes any decoded parameters.
func TestServerWindowSize2(t *testing.T) {
	rejectedServerFrame(t, func(f *http2.Framer) error {
		return f.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 31})
	}, "R9113-6.5.2-03.03")
}

// RFC 9113 sections 6.5, 6.7 and 6.9. Preserve the frame type and
// distinguish a zero stream increment from an ordinary connection loss.
func TestRejectedServerFrames2(t *testing.T) {
	for _, tc := range []struct {
		name, rule string
		kind       http2.FrameType
		flags      http2.Flags
		stream     uint32
		size       int
	}{
		{"settings", "R9113-6.5-02.01", http2.FrameSettings, 0, 0, 5},
		{"settings-ack", "R9113-6.5-02.01", http2.FrameSettings, http2.FlagSettingsAck, 0, 6},
		{"ping", "R9113-6.7-04.01", http2.FramePing, 0, 0, 7},
		{"connection-window", "R9113-6.9-03.01", http2.FrameWindowUpdate, 0, 0, 4},
		{"stream-window", "R9113-6.9-03.01", http2.FrameWindowUpdate, 0, 1, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rejectedServerFrame(t, func(f *http2.Framer) error {
				if tc.kind != http2.FrameSettings {
					if err := f.WriteSettings(); err != nil {
						return err
					}
				}
				return f.WriteRawFrame(tc.kind, tc.flags, tc.stream, make([]byte, tc.size))
			}, tc.rule)
		})
	}
}

// RFC 9113 sections 5.1 and 6. The client opened only stream 1.
func TestServerFrameStream2(t *testing.T) {
	for _, tc := range []struct {
		kind   http2.FrameType
		stream uint32
		data   []byte
	}{
		{http2.FramePing, 1, make([]byte, 8)},
		{http2.FrameSettings, 1, nil},
		{http2.FrameData, 0, nil},
		{http2.FrameHeaders, 0, []byte{0x88}},
		{http2.FrameData, 3, nil},
		{http2.FrameHeaders, 3, []byte{0x88}},
		{http2.FrameWindowUpdate, 3, []byte{0, 0, 0, 1}},
		{http2.FrameGoAway, 1, make([]byte, 8)},
		{http2.FrameRSTStream, 0, make([]byte, 4)},
	} {
		t.Run(tc.kind.String(), func(t *testing.T) {
			rejectedServerFrame(t, func(f *http2.Framer) error {
				if err := f.WriteSettings(); err != nil {
					return err
				}
				return f.WriteRawFrame(tc.kind, 0, tc.stream, tc.data)
			}, "R9113-5.1-04.01")
		})
	}
}

// RFC 9113 sections 4.2, 4.3 and 6. A reader rejection after SETTINGS
// can concern either a malformed payload or the next frame's order.
func TestServerFrameGrammar2(t *testing.T) {
	rejectedServerFrame(t, func(f *http2.Framer) error {
		if err := f.WriteSettings(); err != nil {
			return err
		}
		return f.WriteRawFrame(http2.FrameData, http2.FlagDataPadded, 1, []byte{2, 0})
	}, "R9113-6-01.01")
	rejectedServerFrame(t, func(f *http2.Framer) error {
		if err := f.WriteSettings(); err != nil {
			return err
		}
		if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1}); err != nil {
			return err
		}
		return f.WritePing(false, [8]byte{})
	}, "R9113-4.3-02.01")
}

func TestIncompleteServerFrame2(t *testing.T) {
	s := wireServer(t, func(f *http2.Framer, c net.Conn) error {
		if _, err := f.ReadFrame(); err != nil {
			return err
		}
		// Valid SETTINGS length, incomplete payload. No protocol error is known.
		_, err := c.Write([]byte{0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 1})
		return err
	})
	defer s.Close()
	r := evaluate(t, protocolTarget(t, s, "http2", "HTTP/2"), Options{})
	if r.Complete || r.ExitCode() != 2 {
		t.Fatalf("incomplete frame produced violations: %v", r.Violations)
	}
}
