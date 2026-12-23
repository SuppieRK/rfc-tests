package verify

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"

	"golang.org/x/net/http2"

	"github.com/SuppieRK/rfc-tests/contracts"
)

type frameMode2 uint8

const (
	connectionError frameMode2 = iota // one frame, no open request
	openStream                        // malformed frame on an open stream, connection error required
	streamError                       // a reset of the open stream also suffices
	higherStream
	unfinishedBlock
	aboveFrameLimit
	endedStream
	settingsOverflow
	evenStream
	extension
)

type frameCase2 struct {
	name, rule string
	kind       http2.FrameType
	stream     uint32
	flags      http2.Flags
	payload    []byte
	want       http2.ErrCode
	mode       frameMode2
}

// Each entry changes one property on a new connection.
var frameCases2 = []frameCase2{
	// RFC 9113 sections 4.1, 5.5 and 6.5.2.
	{"unknown-frame", "R9113-5.5-02.01", http2.FrameType(0xee), 0, 0, nil, 0, extension},
	{"unknown-setting", "R9113-6.5.2-02.01", http2.FrameSettings, 0, 0, settingBytes(0xf0f0, 1), 0, extension},
	{"unknown-flag", "R9113-4.1-03.01", http2.FramePing, 0, 0x80, nil, 0, extension},
	// RFC 9113 sections 5.1, 5.1.1 and 5.5.
	{"data-after-end", "R9113-5.1-03.01", http2.FrameData, 1, 0, []byte{1}, http2.ErrCodeStreamClosed, endedStream},
	{"headers-after-end", "R9113-5.1-03.01", http2.FrameHeaders, 1, http2.FlagHeadersEndHeaders | http2.FlagHeadersEndStream, nil, http2.ErrCodeStreamClosed, endedStream},
	{"even-stream", "R9113-5.1.1-01.01", http2.FrameHeaders, 2, http2.FlagHeadersEndHeaders | http2.FlagHeadersEndStream, nil, http2.ErrCodeProtocol, evenStream},
	{"unknown-in-block", "R9113-5.5-01.01", http2.FrameType(0xee), 0, 0, nil, http2.ErrCodeProtocol, unfinishedBlock},
	// RFC 9113 section 6.9.2.
	{"settings-overflow", "R9113-6.9.2-01.01", http2.FrameSettings, 0, 0, settingBytes(http2.SettingInitialWindowSize, 1<<30+65536), http2.ErrCodeFlowControl, settingsOverflow},
	// RFC 9113 section 6.3.
	{"priority-zero", "R9113-6.3-01.01", http2.FramePriority, 0, 0, make([]byte, 5), http2.ErrCodeProtocol, connectionError},
	{"priority-length", "R9113-6.3-01.02", http2.FramePriority, 1, 0, make([]byte, 4), http2.ErrCodeFrameSize, streamError},
	// RFC 9113 sections 5.1, 6.1 and 6.2.
	{"idle-data", "R9113-5.1-02.01", http2.FrameData, 1, 0, nil, http2.ErrCodeProtocol, connectionError},
	{"data-zero", "R9113-6.1-01.01", http2.FrameData, 0, 0, nil, http2.ErrCodeProtocol, connectionError},
	{"headers-zero", "R9113-6.2-01.01", http2.FrameHeaders, 0, http2.FlagHeadersEndHeaders, []byte{0x20, 0x82, 0x86, 0x84}, http2.ErrCodeProtocol, connectionError},
	// RFC 9113 sections 6.4, 6.7 and 6.8.
	{"reset-zero", "R9113-6.4-02.01", http2.FrameRSTStream, 0, 0, make([]byte, 4), http2.ErrCodeProtocol, connectionError},
	{"reset-idle", "R9113-6.4-02.02", http2.FrameRSTStream, 1, 0, make([]byte, 4), http2.ErrCodeProtocol, connectionError},
	{"reset-length", "R9113-6.4-02.03", http2.FrameRSTStream, 1, 0, make([]byte, 3), http2.ErrCodeFrameSize, openStream},
	{"ping-stream", "R9113-6.7-02.02", http2.FramePing, 1, 0, make([]byte, 8), http2.ErrCodeProtocol, connectionError},
	{"ping-length", "R9113-6.7-03.01", http2.FramePing, 0, 0, make([]byte, 7), http2.ErrCodeFrameSize, connectionError},
	{"goaway-stream", "R9113-6.8-01.01", http2.FrameGoAway, 1, 0, make([]byte, 8), http2.ErrCodeProtocol, connectionError},
	{"goaway-length", "R9113-6.8-01.02", http2.FrameGoAway, 0, 0, make([]byte, 7), http2.ErrCodeFrameSize, connectionError},
	// RFC 9113 sections 6.5 and 6.5.2. Setting identifiers are 16 bits.
	{"settings-stream", "R9113-6.5-01.01", http2.FrameSettings, 1, 0, nil, http2.ErrCodeProtocol, connectionError},
	{"settings-ack-payload", "R9113-6.5-01.02", http2.FrameSettings, 0, http2.FlagSettingsAck, settingBytes(http2.SettingEnablePush, 0), http2.ErrCodeFrameSize, connectionError},
	{"settings-length", "R9113-6.5-01.03", http2.FrameSettings, 0, 0, []byte{0}, http2.ErrCodeFrameSize, connectionError},
	{"settings-push", "R9113-6.5.2-01.01", http2.FrameSettings, 0, 0, settingBytes(http2.SettingEnablePush, 2), http2.ErrCodeProtocol, connectionError},
	{"settings-window", "R9113-6.5.2-01.02", http2.FrameSettings, 0, 0, settingBytes(http2.SettingInitialWindowSize, 1<<31), http2.ErrCodeFlowControl, connectionError},
	{"settings-frame-small", "R9113-6.5.2-01.03", http2.FrameSettings, 0, 0, settingBytes(http2.SettingMaxFrameSize, 16383), http2.ErrCodeProtocol, connectionError},
	{"settings-frame-large", "R9113-6.5.2-01.03", http2.FrameSettings, 0, 0, settingBytes(http2.SettingMaxFrameSize, 1<<24), http2.ErrCodeProtocol, connectionError},
	// RFC 9113 sections 6.9 and 6.9.1. Both windows start at 65,535.
	{"window-zero-stream", "R9113-6.9-02.01", http2.FrameWindowUpdate, 1, 0, make([]byte, 4), http2.ErrCodeProtocol, streamError},
	{"window-zero-connection", "R9113-6.9-02.02", http2.FrameWindowUpdate, 0, 0, make([]byte, 4), http2.ErrCodeProtocol, connectionError},
	{"window-length", "R9113-6.9-02.03", http2.FrameWindowUpdate, 0, 0, make([]byte, 3), http2.ErrCodeFrameSize, connectionError},
	{"window-overflow-stream", "R9113-6.9.1-01.01", http2.FrameWindowUpdate, 1, 0, []byte{127, 255, 255, 255}, http2.ErrCodeFlowControl, streamError},
	{"window-overflow-connection", "R9113-6.9.1-01.02", http2.FrameWindowUpdate, 0, 0, []byte{127, 255, 255, 255}, http2.ErrCodeFlowControl, connectionError},
	// RFC 9113 sections 4.3 and 5.1.1. Prefix raw field blocks with a zero table size update (0x20). HPACK index zero is invalid (RFC 7541 section 6.1).
	{"hpack-index-zero", "R9113-4.3-01.01", http2.FrameHeaders, 1, http2.FlagHeadersEndHeaders | http2.FlagHeadersEndStream, []byte{0x20, 0x80}, http2.ErrCodeCompression, connectionError},
	{"decreasing-stream", "R9113-5.1.1-01.01", http2.FrameHeaders, 1, http2.FlagHeadersEndHeaders | http2.FlagHeadersEndStream, nil, http2.ErrCodeProtocol, higherStream},
	// RFC 9113 sections 6.1 and 6.2. The single pad length octet leaves no padding.
	{"data-padding", "R9113-6.1-02.01", http2.FrameData, 1, http2.FlagDataPadded, []byte{1}, http2.ErrCodeProtocol, openStream},
	{"headers-padding", "R9113-6.2-02.01", http2.FrameHeaders, 1, http2.FlagHeadersPadded | http2.FlagHeadersEndHeaders, []byte{4, 0x82, 0x86, 0x84}, http2.ErrCodeProtocol, connectionError},
	// RFC 9113 section 6.10. Only a CONTINUATION on the same stream may follow.
	{"continuation-interleaved", "R9113-6.10-01.01", http2.FrameSettings, 0, 0, nil, http2.ErrCodeProtocol, unfinishedBlock},
	{"continuation-stream", "R9113-6.10-01.01", http2.FrameContinuation, 3, http2.FlagContinuationEndHeaders, nil, http2.ErrCodeProtocol, unfinishedBlock},
	{"continuation-alone", "R9113-6.10-01.02", http2.FrameContinuation, 1, http2.FlagContinuationEndHeaders, nil, http2.ErrCodeProtocol, connectionError},
	// RFC 9113 sections 8.1 and 8.4.
	{"trailers-without-end", "R9113-8.1-03.01", http2.FrameHeaders, 1, http2.FlagHeadersEndHeaders, nil, http2.ErrCodeProtocol, streamError},
	{"client-push", "R9113-8.4-01.01", http2.FramePushPromise, 1, http2.FlagPushPromiseEndHeaders, []byte{0, 0, 0, 2}, http2.ErrCodeProtocol, openStream},
	// RFC 9113 section 4.2. An unknown type on stream zero isolates the size rule.
	{"above-frame-limit", "R9113-4.2-02.01", http2.FrameType(0xee), 0, 0, nil, http2.ErrCodeFrameSize, aboveFrameLimit},
}

func (tc frameCase2) allowReset() bool { return tc.mode == streamError || tc.mode == endedStream }

// RFC 9113 section 6.9. Hold the response open. A stream overflow
// probe needs the normal window so one DATA byte cannot drain it.
func (tc frameCase2) settings() []http2.Setting {
	if tc.kind == http2.FrameWindowUpdate && tc.want == http2.ErrCodeFlowControl {
		return nil
	}
	switch tc.mode {
	case openStream, streamError, endedStream, higherStream, settingsOverflow:
		return []http2.Setting{{ID: http2.SettingInitialWindowSize, Val: 1}}
	}
	return nil
}

func (r *Report) checkFrameErrors2(ctx context.Context, o Options, i int, j contracts.Job) {
	for _, tc := range frameCases2 {
		a := audit{r, i, tc.name, fmt.Sprintf("HTTP/2 %s on stream %d (%s)", tc.kind, tc.stream, tc.name)}
		a.checkFrameError2(ctx, o, j, tc)
	}
}

// RFC 9113 sections 3.4 and 6.7. Confirm a responsive connection first.
// A second, distinct PING separates closure from continued processing.
func (a audit) checkFrameError2(ctx context.Context, o Options, j contracts.Job, tc frameCase2) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	c, release, err := o.open(ctx, j)
	if err != nil {
		a.block(tc.rule, err.Error())
		return
	}
	defer release()
	f, err := startHTTP2(c, tc.settings()...)
	if err != nil {
		a.block(tc.rule, err.Error())
		return
	}
	x := response2{frames: f, maxFrameSize: 16384}
	p := x.ping2(false)
	if p.err != nil {
		a.block(tc.rule, "Control PING failed: "+p.err.Error())
		return
	}
	if p.received != p.sent {
		a.r.gap(a.i, tc.rule, "unobservable", a.scenario+" - No matching control PING acknowledgement")
		return
	}
	if tc.mode == aboveFrameLimit {
		if x.maxFrameSize < 16384 || x.maxFrameSize >= 64<<10 {
			a.r.gap(a.i, tc.rule, "unobservable", fmt.Sprintf("%s - Advertised limit %d outside bounded test range", a.scenario, x.maxFrameSize))
			return
		}
		tc.payload = make([]byte, x.maxFrameSize+1)
		a.evidence = fmt.Sprintf("HTTP/2 frame size %d, peer limit %d", len(tc.payload), x.maxFrameSize)
	}
	// Keep the setup and probe in a single write. A peer can reject
	// the frame header while the rest of the payload is still in flight.
	var nonce [8]byte
	rand.Read(nonce[:])
	if tc.mode == extension && tc.kind == http2.FramePing {
		tc.payload = nonce[:]
	}
	var buf bytes.Buffer
	if err = tc.send(ctx, j, http2.NewFramer(&buf, nil)); err != nil {
		a.block(tc.rule, err.Error())
		return
	}
	if _, err = c.Write(buf.Bytes()); err != nil && !peerStoppedReading(err) {
		a.block(tc.rule, err.Error())
		return
	}
	if tc.mode != extension || tc.kind != http2.FramePing {
		// The peer may have already closed. Read any queued error first.
		_ = f.WritePing(false, nonce)
	}
	a.frameReply2(f, tc, nonce, x.ack)
}

// RFC 9113 sections 5.4.1 and 5.4.2. Connection errors can stand in for
// stream errors, but only a reset on the affected stream is attributable.
func (a audit) frameReply2(f *http2.Framer, tc frameCase2, nonce [8]byte, prefaceAck bool) {
	var window overflowWindow
	if prefaceAck {
		window.acks = 1
	}
	second := false
	for range 128 {
		frame, err := readFrame(f)
		if err != nil {
			a.frameReadError2(tc.rule, err)
			return
		}
		if tc.mode == settingsOverflow {
			window.observe(frame)
		}
		// RFC 9113 section 6.7. An ACK can overtake GOAWAY or RST_STREAM.
		if ping, ok := frame.(*http2.PingFrame); ok && tc.mode != extension && !window.retired && !second && ping.IsAck() && ping.Data == nonce {
			second = true
			rand.Read(nonce[:])
			_ = f.WritePing(false, nonce)
			continue
		}
		if a.frameVerdict2(frame, tc, nonce, window.retired) {
			return
		}
	}
	a.block(tc.rule, errFrameLimit.Error())
}

func (a audit) frameVerdict2(frame http2.Frame, tc frameCase2, nonce [8]byte, retired bool) bool {
	switch v := frame.(type) {
	case *http2.GoAwayFrame:
		a.frameCode2(tc, "GOAWAY", v.ErrCode, true)
		return true
	case *http2.RSTStreamFrame:
		return a.frameReset2(tc, v)
	case *http2.PingFrame:
		if v.IsAck() && v.Data == nonce {
			if tc.mode == extension {
				a.check(tc.rule, "Ignore the extension", "Matching PING ACK", true)
			} else if retired {
				a.r.gap(a.i, tc.rule, "unobservable", a.scenario+" - END_STREAM before the SETTINGS acknowledgement")
			} else if tc.allowReset() {
				a.r.gap(a.i, tc.rule, "unobservable", a.scenario+" - Connection PING cannot prove stream handling")
			} else {
				a.check(tc.rule, "GOAWAY "+expectedError2(tc.want), "Acknowledged two successive PINGs after the frame", false)
			}
			return true
		}
	}
	return false
}

func (a audit) frameCode2(tc frameCase2, kind string, code http2.ErrCode, scopeOK bool) {
	seen := kind + " " + code.String()
	if slices.Contains(unrelatedErrors, code.String()) {
		a.r.gap(a.i, tc.rule, "unobservable", a.scenario+" - "+seen+" does not establish a frame error")
		return
	}
	if tc.mode == extension {
		a.check(tc.rule, "Ignore the extension", seen, false)
		return
	}
	want := "GOAWAY "
	if tc.allowReset() {
		want = "RST_STREAM or GOAWAY "
	}
	expected := want + expectedError2(tc.want)
	if !scopeOK {
		a.check(tc.rule, expected, seen, false)
		return
	}
	a.errorCode2(tc.rule, tc.want, code.String(), errorScope2{expected: want, observed: kind + " "})
}

// RFC 9113 section 5.4. Generic codes can replace a specific code,
// without changing which stream or connection must be closed.
type errorScope2 struct{ expected, observed string }

func (a audit) errorCode2(rule string, want http2.ErrCode, code string, scope errorScope2) {
	expected := scope.expected + expectedError2(want)
	seen := scope.observed + code
	if code != want.String() && code != http2.ErrCodeProtocol.String() && code != http2.ErrCodeInternal.String() {
		// The peer can have detected another applicable error.
		a.recommend(rule, expected, seen, false)
		return
	}
	a.check(rule, expected, seen, true)
}

func expectedError2(code http2.ErrCode) string {
	if code == http2.ErrCodeProtocol {
		return "PROTOCOL_ERROR or INTERNAL_ERROR"
	}
	return code.String() + " or a generic HTTP/2 error"
}

func settingBytes(id http2.SettingID, value uint32) []byte {
	return binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint16(nil, uint16(id)), value)
}

// Use the configured file and authority for every request. Keep the stream
// open until the frame under test arrives.
func (tc frameCase2) send(ctx context.Context, j contracts.Job, f *http2.Framer) error {
	switch tc.mode {
	case unfinishedBlock:
		if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: []byte{0x20, 0x82, 0x86, 0x84}}); err != nil {
			return err
		}
	case higherStream, openStream, streamError, endedStream, settingsOverflow, evenStream:
		if err := tc.open(ctx, j, f); err != nil {
			return err
		}
		if tc.mode == evenStream {
			return nil
		}
	}
	if err := f.WriteRawFrame(tc.kind, tc.flags, tc.stream, tc.payload); err != nil {
		return err
	}
	if tc.mode == settingsOverflow {
		// Force an implementation that applies SETTINGS lazily to consult
		// the active stream window before acknowledging the later PING.
		return f.WriteWindowUpdate(1, 1)
	}
	return nil
}

func (tc *frameCase2) open(ctx context.Context, j contracts.Job, f *http2.Framer) error {
	req, err := request(ctx, j.Binding, "GET", j.Fixture.Path)
	if err != nil {
		return err
	}
	h, err := requestHeaders2(requestFields(req), tc.mode != endedStream)
	if err != nil {
		return err
	}
	if tc.mode == evenStream {
		return f.WriteRawFrame(tc.kind, tc.flags, tc.stream, h.BlockFragment)
	}
	if tc.mode == higherStream {
		h.StreamID = 3
		tc.payload = h.BlockFragment
	}
	if tc.kind == http2.FramePushPromise {
		tc.payload = append(tc.payload, h.BlockFragment...)
	}
	if err := f.WriteHeaders(h); err != nil {
		return err
	}
	if tc.mode == settingsOverflow {
		// A legal increment followed by the new initial size exceeds 2^31-1.
		if err := f.WriteWindowUpdate(1, 1<<30); err != nil {
			return err
		}
	}
	return nil
}

func (a audit) frameReset2(tc frameCase2, v *http2.RSTStreamFrame) bool {
	// RFC 9113 sections 6.9.2 and 8.1. A response and NO_ERROR
	// reset can retire the stream before SETTINGS takes effect.
	if tc.mode == settingsOverflow && v.StreamID == 1 {
		if v.ErrCode == http2.ErrCodeNo {
			a.r.gap(a.i, tc.rule, "unobservable", a.scenario+" - Stream retired before overflow could be established")
		} else {
			a.frameCode2(tc, "RST_STREAM", v.ErrCode, false)
		}
		return true
	}
	if v.StreamID == tc.stream {
		a.frameCode2(tc, "RST_STREAM", v.ErrCode, tc.allowReset())
		return true
	}

	return false
}

// RFC 9113 sections 6.5.3 and 6.9.2. The second ACK confirms that
// the peer applied the change. Before then it may finish sending.
type overflowWindow struct {
	acks    int
	retired bool
}

func (w *overflowWindow) observe(frame http2.Frame) {
	switch v := frame.(type) {
	case *http2.SettingsFrame:
		if v.IsAck() {
			w.acks++
		}
	case *http2.HeadersFrame, *http2.DataFrame:
		h := frame.Header()
		if w.acks < 2 && h.StreamID == 1 && h.Flags.Has(http2.FlagDataEndStream) {
			w.retired = true
		}
	}
}

func (a audit) frameReadError2(rule string, err error) {
	if errors.Is(err, io.EOF) || connectionReset(err) || errors.Is(err, errTCPOnly) {
		a.r.gap(a.i, rule, "unobservable", a.scenario+" - Rejected by closure without an error code")
	} else {
		a.block(rule, err.Error())
	}
}
