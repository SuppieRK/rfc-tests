package verify

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/SuppieRK/rfc-tests/contracts"
)

// RFC 9113 section 3.4. Use the same preface and limits on all connections.
func startHTTP2(c io.ReadWriter, extra ...http2.Setting) (*http2.Framer, error) {
	f := http2.NewFramer(c, c)
	f.SetMaxReadFrameSize(16384)
	if _, err := io.WriteString(c, http2.ClientPreface); err != nil {
		return nil, err
	}
	settings := []http2.Setting{{ID: http2.SettingEnablePush, Val: 0}}
	return f, f.WriteSettings(append(settings, extra...)...)
}

// RFC 9113 sections 3.4 and 8.1. Each exchange uses one fresh stream.
func (o Options) exchange2(ctx context.Context, j contracts.Job, r streamRequest) (exchange, error) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	c, release, err := o.open(ctx, j)
	if err != nil {
		return exchange{}, err
	}
	defer release()
	input := bufio.NewReaderSize(c, 16384)
	f, err := startHTTP2(struct {
		io.Reader
		io.Writer
	}{input, c})
	if err != nil {
		return exchange{}, err
	}
	decoder := hpack.NewDecoder(4096, nil)
	decoder.SetMaxStringLength(64 << 10)
	if r.coding != "" {
		return codedExchange2(f, input, decoder, r)
	}
	headers, err := requestHeaders2(r.fields, r.use != nil || len(r.trailers) > 0 || len(r.body) > 0)
	if err != nil {
		return exchange{}, err
	}
	if r.use == nil {
		if err = writeRequest2(f, headers, r); err != nil {
			return exchange{}, err
		}
	}
	response := response2{
		protocol: protocolHTTP2, input: input,
		frames: f, decoder: decoder, limit: r.limit,
		request: headers, sent: r.use == nil, use: r.use,
	}
	err = response.read()
	if err == nil && r.connection {
		response.ping = response.ping2(false)
	} else if err == nil && r.malformed {
		// RFC 9113 sections 6.7 and 8.1.1. A prioritized ACK can precede
		// the reset. Keep the original deadline and allow a short drain.
		if p := response.ping2(true); p.err == nil && !response.requestReset {
			timer := time.AfterFunc(50*time.Millisecond, func() { _ = c.SetReadDeadline(time.Now()) })
			response.drainReset2(p)
			timer.Stop()
		}
	}
	return response.exchange, err
}

// RFC 9113 section 6.7. Only one PING is outstanding on this fresh
// connection. Keep its outcome independent from the completed HEAD.
type pingReply struct {
	sent, received [8]byte
	err            error
}

func (x *response2) ping2(afterMalformed bool) *pingReply {
	p := new(pingReply)
	rand.Read(p.sent[:])
	if p.err = x.frames.WritePing(false, p.sent); p.err != nil && !afterMalformed {
		return p
	}
	for range 128 {
		frame, err := x.nextFrame()
		if err != nil {
			p.err = err
			return p
		}
		if x.pingFrame(p, frame, afterMalformed) {
			return p
		}
	}
	p.err = errFrameLimit
	return p
}

// The HEAD check reports an incorrect ACK. The malformed request check waits for
// its own ACK and retains any intervening stream or connection error.
func (x *response2) pingFrame(p *pingReply, frame http2.Frame, afterMalformed bool) bool {
	switch v := frame.(type) {
	case *http2.DataFrame, *http2.HeadersFrame:
		// RFC 9113 section 5.1. A response can end before the PING exchange.
		if x.streamFIN && v.Header().StreamID == 1 {
			x.afterEnd = true
		}
	case *http2.PingFrame:
		if v.IsAck() && (!afterMalformed || v.Data == p.sent) {
			p.received = v.Data
			return true
		}
	case *http2.RSTStreamFrame, *http2.GoAwayFrame:
		// RFC 9113 section 8.1.1. Preserve a reset even after END_STREAM.
		_, _ = x.consume(v)
		if afterMalformed && x.requestReset {
			return true
		}
		if v.Header().Type == http2.FrameGoAway {
			p.err = errors.New("GOAWAY before PING acknowledgement")
			return true
		}
	}
	return false
}

func (x *response2) drainReset2(p *pingReply) {
	for range 128 {
		frame, err := x.nextFrame()
		if err != nil || x.pingFrame(p, frame, true) {
			return
		}
	}
}

func (a audit) pingReply(p *pingReply) {
	const id = "R9113-6.7-02.01"
	a.scenario = "ping"
	a.evidence = fmt.Sprintf("HTTP/2 connection after HEAD, PING %x", p.sent)
	if p.err != nil {
		a.block(id, "No attributable PING ACK: "+p.err.Error())
		return
	}
	a.check(id, "PING ACK with identical payload", fmt.Sprintf("PING ACK %x", p.received), p.sent == p.received)
}

// RFC 9113 section 8.3. Keep trailers in a separate final HEADERS frame.
func writeRequest2(f *http2.Framer, headers http2.HeadersFrameParam, r streamRequest) error {
	if err := writeBlock2(f, headers); err != nil {
		return err
	}
	for i, chunk := range r.body {
		end := i == len(r.body)-1 && len(r.trailers) == 0
		if err := f.WriteData(headers.StreamID, end, chunk); err != nil {
			return err
		}
	}
	if len(r.trailers) == 0 {
		return nil
	}
	last, err := requestHeaders2(r.trailers, false)
	if err != nil {
		return err
	}
	return f.WriteHeaders(last)
}

func requestHeaders2(fields []wireField, more bool) (http2.HeadersFrameParam, error) {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	// RFC 9113 section 4.3.1. Blocks are encoded independently. Declare a
	// zero dynamic table, valid even after the peer reduces its limit to zero.
	enc.SetMaxDynamicTableSize(0)
	for _, field := range fields {
		if err := enc.WriteField(hpack.HeaderField{Name: field.name, Value: field.value}); err != nil {
			return http2.HeadersFrameParam{}, err
		}
	}
	return http2.HeadersFrameParam{StreamID: 1, BlockFragment: buf.Bytes(), EndHeaders: true, EndStream: !more}, nil
}

// An HTTP/2 exchange has one request stream. CONTINUATION frames count
// against the same observation budget as every other frame.
type response2 struct {
	exchange
	input                               *bufio.Reader
	frames                              *http2.Framer
	decoder                             *hpack.Decoder
	limit, count                        int
	pushBlock                           uint32
	maxFrameSize, tableSize, maxStreams uint32
	request                             http2.HeadersFrameParam
	sent                                bool
	use                                 func(socket) error
}

// Retain preface evidence even if it arrives after the response body.
func (x *response2) nextFrame() (http2.Frame, error) {
	// RFC 9113 sections 4.3 and 6.10. The framer tracks HEADERS
	// but not PUSH_PROMISE. Check its continuations here instead.
	x.frames.AllowIllegalReads = x.pushBlock != 0
	header, err := x.frames.ReadFrameHeader()
	x.frames.AllowIllegalReads = false
	if err != nil {
		// RFC 9113 section 4.3. The framer enforces field block order
		// when reading the next header, before decoding its payload.
		if _, ok := errors.AsType[http2.ConnectionError](err); ok {
			x.fault("R9113-4.3-02.01", fmt.Sprintf("Unexpected %s on stream %d", header.Type, header.StreamID))
		}
		// An HTTP/1.x response can look like an oversized frame.
		x.oversized = errors.Unwrap(err) == nil && errors.Is(err, http2.ErrFrameTooLarge)
		return nil, err
	}
	if err := x.validateHeader(header); err != nil {
		return nil, err
	}
	if header.Type == http2.FrameSettings && x.input != nil {
		if raw, err := x.input.Peek(int(header.Length)); err == nil {
			x.recordSettings(raw)
		}
	}
	frame, err := x.frames.ReadFrameForHeader(header)
	if err != nil {
		x.rejected(header, err)
		return nil, err
	}
	x.recordFrame(header, frame)
	return frame, acknowledge2(x.frames, frame)
}

// RFC 9113 section 6.5.2. A rejected initial window can hide other
// parameters in the same complete SETTINGS payload.
func (x *response2) recordSettings(raw []byte) {
	for len(raw) >= 6 {
		x.recordSetting(http2.Setting{ID: http2.SettingID(binary.BigEndian.Uint16(raw)), Val: binary.BigEndian.Uint32(raw[2:])})
		raw = raw[6:]
	}
}

func (x *response2) validateHeader(header http2.FrameHeader) error {
	if x.firstFrame == "" {
		x.firstFrame = header.Type.String()
		if header.Type == http2.FrameSettings && header.Flags.Has(http2.FlagSettingsAck) {
			x.firstFrame = "SETTINGS ACK"
		}
	}
	if x.pushBlock != 0 && (header.Type != http2.FrameContinuation || header.StreamID != x.pushBlock) {
		x.fault("R9113-4.3-02.01", fmt.Sprintf("Expected CONTINUATION on stream %d, received %s on stream %d", x.pushBlock, header.Type, header.StreamID))
	}
	return x.checkHeader(header, x.requestStream())
}

func (x *response2) recordFrame(header http2.FrameHeader, frame http2.Frame) {
	if header.Type == http2.FramePushPromise && !header.Flags.Has(http2.FlagPushPromiseEndHeaders) {
		x.pushBlock = header.StreamID
	}
	if header.Type == http2.FrameContinuation && header.Flags.Has(http2.FlagContinuationEndHeaders) {
		x.pushBlock = 0
	}
	if s, ok := frame.(*http2.SettingsFrame); ok {
		if s.IsAck() {
			x.ack = true
		}
		for i := 0; x.input == nil && i < s.NumSettings(); i++ {
			x.recordSetting(s.Setting(i))
		}
	}
}

func (x *response2) recordConnectSetting(value uint32) {
	if x.connectSetting == nil || value > 1 {
		x.connectSetting = &value
	}
	if value == 1 {
		x.connectEnabled = true
	}
	if value == 0 && x.connectEnabled {
		x.connectRevoked = true
	}
}

// RFC 9113 sections 6.5.2 and 8.4. Keep evidence of an invalid
// value even when a later setting changes the negotiated limits.
func (x *response2) recordSetting(s http2.Setting) {
	switch s.ID {
	case http2.SettingEnableConnectProtocol: // RFC 8441 section 3.
		x.recordConnectSetting(s.Val)
	case http2.SettingMaxHeaderListSize:
		size := uint64(s.Val)
		x.fieldLimit = &size
	case http2.SettingMaxConcurrentStreams:
		x.maxStreams = s.Val
	case http2.SettingHeaderTableSize:
		x.tableSize = s.Val
	case http2.SettingMaxFrameSize:
		x.maxFrameSize = s.Val
		if x.sizeSetting == nil || !validFrameSize2(s.Val) {
			x.sizeSetting = &s.Val
		}
	case http2.SettingInitialWindowSize:
		if x.windowSetting == nil || s.Val > 1<<31-1 {
			x.windowSetting = &s.Val
		}
	case http2.SettingEnablePush:
		if x.pushSetting == nil || s.Val != 0 {
			x.pushSetting = &s.Val
		}
	}
}

func validFrameSize2(size uint32) bool { return size >= 16384 && size <= 16777215 }

func (x *response2) read() error {
	for x.count < 128 {
		frame, err := x.nextFrame()
		if err != nil {
			return err
		}
		if x.count == 0 {
			if err := checkPreface2(frame); err != nil {
				return err
			}
		}
		done, err := x.consume(frame)
		if done || err != nil {
			return err
		}
		// The size of the known file bounds DATA with content.
		if data, ok := frame.(*http2.DataFrame); !ok || len(data.Data()) == 0 {
			x.count++
		}
	}
	return errFrameLimit
}

func checkPreface2(frame http2.Frame) error {
	settings, ok := frame.(*http2.SettingsFrame)
	if !ok {
		return errors.New("no initial SETTINGS")
	}
	if settings.IsAck() {
		return errors.New("initial SETTINGS was an ACK")
	}
	return nil
}

func (x *response2) consume(frame http2.Frame) (bool, error) {
	switch v := frame.(type) {
	case *http2.SettingsFrame:
		// RFC 8441 section 3. Wait for explicit peer support.
		if val, ok := v.Value(http2.SettingEnableConnectProtocol); !x.sent && ok && val == 1 {
			if err := x.frames.WriteHeaders(x.request); err != nil {
				return false, err
			}
			x.sent = true
		}
	case *http2.HeadersFrame:
		return x.headers(v)
	case *http2.DataFrame:
		return x.content(v)
	case *http2.RSTStreamFrame:
		// RFC 9113 section 6.4. No other stream is open and push is disabled.
		if v.StreamID != x.requestStream() {
			x.idleReset = v.StreamID
			return false, errors.New("reset on idle stream")
		}
		x.requestReset = true
		x.peerError = v.ErrCode.String()
		return false, fmt.Errorf("response stream reset: %s", v.ErrCode)
	case *http2.GoAwayFrame:
		if v.ErrCode != http2.ErrCodeNo {
			x.peerError = v.ErrCode.String()
		}
		if v.LastStreamID < x.requestStream() {
			return false, errors.New("response stream excluded by GOAWAY")
		}
	}
	return false, nil
}

func (x *response2) headers(v *http2.HeadersFrame) (bool, error) {
	if !x.sent || v.StreamID != x.requestStream() {
		return false, errors.New("response on unrelated stream")
	}
	// RFC 9113 section 8.1. Only a final response or trailers may end the stream.
	ended := v.StreamEnded()
	x.streamFIN = ended
	if x.status != 0 && !ended {
		x.unfinishedTrailers = true
	}
	block, err := x.headerBlock(v)
	if err != nil {
		return false, err
	}
	if err := x.decodeSection(block); err != nil {
		return false, err
	}
	if ended && x.status == 0 {
		x.earlyEnd = true
		return false, errors.New("response ended before final status")
	}
	if x.use != nil && x.status != 0 {
		stream := &webSocketStream{frames: x.frames, ended: ended}
		return true, x.useWebSocket(stream, x.use)
	}
	return ended, nil
}

func (x *response2) headerBlock(v *http2.HeadersFrame) ([]byte, error) {
	block := bytes.Clone(v.HeaderBlockFragment())
	for more := !v.HeadersEnded(); more; {
		next, err := x.nextFrame()
		if err != nil {
			return nil, err
		}
		part, ok := next.(*http2.ContinuationFrame)
		if !ok || part.StreamID != x.requestStream() || len(block)+len(part.HeaderBlockFragment()) > 64<<10 || x.count >= 127 {
			return nil, errors.New("incomplete or oversized header section")
		}
		x.count++
		block = append(block, part.HeaderBlockFragment()...)
		more = !part.HeadersEnded()
	}
	return block, nil
}

func (x *response2) decodeSection(block []byte) error {
	var fields []wireField
	size := 0
	x.decoder.SetEmitFunc(func(h hpack.HeaderField) {
		size += len(h.Name) + len(h.Value) + 32
		if size <= 64<<10 {
			fields = append(fields, wireField{h.Name, h.Value})
		}
	})
	if _, err := x.decoder.Write(block); err != nil {
		return err
	}
	if err := x.decoder.Close(); err != nil {
		return err
	}
	if size > 64<<10 {
		return errors.New("decoded header limit reached")
	}
	return x.addSection(fields)
}

func (x *response2) content(v *http2.DataFrame) (bool, error) {
	x.streamFIN = v.StreamEnded()
	if v.StreamID != x.requestStream() || x.status == 0 {
		x.earlyData = v.StreamID == x.requestStream()
		return false, errors.New("unattributed DATA")
	}
	data := v.Data()
	x.data = append(x.data, data[:min(len(data), x.limit+1-len(x.data))]...)
	if len(x.data) > x.limit || v.StreamEnded() {
		return true, nil
	}
	if v.Length > 0 {
		if err := x.frames.WriteWindowUpdate(0, v.Length); err != nil {
			return false, err
		}
		if err := x.frames.WriteWindowUpdate(v.StreamID, v.Length); err != nil {
			return false, err
		}
	}
	return false, nil
}

// RFC 9113 sections 6.5 and 6.7. Acknowledge connection-level control
// frames both before and after the extended CONNECT response.
func readFrame(f *http2.Framer) (http2.Frame, error) {
	frame, err := f.ReadFrame()
	if err != nil {
		return nil, err
	}
	return frame, acknowledge2(f, frame)
}

func acknowledge2(f *http2.Framer, frame http2.Frame) error {
	var err error
	switch v := frame.(type) {
	case *http2.SettingsFrame:
		if !v.IsAck() {
			err = f.WriteSettingsAck()
		}
	case *http2.PingFrame:
		if !v.IsAck() {
			err = f.WritePing(true, v.Data)
		}
	}
	return err
}

// RFC 8441 section 5. WebSocket bytes can span multiple HTTP/2 DATA frames.
// Only END_STREAM is an orderly end. Losing the connection is inconclusive.
type webSocketStream struct {
	frames  *http2.Framer
	pending []byte
	ended   bool
}

func (s *webSocketStream) Read(p []byte) (int, error) {
	for len(s.pending) == 0 {
		if s.ended {
			return 0, io.EOF
		}
		frame, err := readFrame(s.frames)
		if errors.Is(err, io.EOF) {
			return 0, io.ErrUnexpectedEOF
		}
		if err != nil {
			return 0, err
		}
		switch v := frame.(type) {
		case *http2.DataFrame:
			if v.StreamID != 1 {
				return 0, errors.New("DATA on unrelated stream")
			}
			s.pending, s.ended = v.Data(), v.StreamEnded()
		case *http2.RSTStreamFrame:
			if v.StreamID != 1 {
				return 0, errors.New("reset on unrelated stream")
			}
			return 0, http2.StreamError{StreamID: v.StreamID, Code: v.ErrCode}
		}
	}
	n := copy(p, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}

func (s *webSocketStream) Write(p []byte) (int, error) {
	if s.ended {
		return 0, io.ErrClosedPipe
	}
	if err := s.frames.WriteData(1, false, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// RFC 9113 sections 4.2 and 4.3. Keep each fragment within the default frame size.
func writeBlock2(f *http2.Framer, h http2.HeadersFrameParam) error {
	const size = 16384
	rest := h.BlockFragment
	h.BlockFragment = rest[:min(size, len(rest))]
	rest = rest[len(h.BlockFragment):]
	h.EndHeaders = len(rest) == 0
	if err := f.WriteHeaders(h); err != nil {
		return err
	}
	for len(rest) > 0 {
		n := min(size, len(rest))
		if err := f.WriteContinuation(h.StreamID, n == len(rest), rest[:n]); err != nil {
			return err
		}
		rest = rest[n:]
	}
	return nil
}

// A preface-only exchange has no request yet. Stream 1 is the first
// client-initiated stream on that connection.
func (x *response2) requestStream() uint32 { return max(1, x.request.StreamID) }
