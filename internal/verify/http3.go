package verify

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/quic-go/qpack"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"

	"github.com/SuppieRK/rfc-tests/contracts"
)

// RFC 9114 sections 4.1 and 7. Read the original request stream before
// HTTP body filtering. Only extended CONNECT needs negotiated settings.
func (o Options) exchange3(ctx context.Context, j contracts.Job, r streamRequest) (exchange, error) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	conn, err := o.dialHTTP3(ctx, j)
	if err != nil {
		return exchange{}, err
	}
	closeConn := func() { _ = conn.CloseWithError(0x100, "") }
	defer closeConn()
	stop := context.AfterFunc(ctx, closeConn)
	defer stop()
	if err := startHTTP3(ctx, conn, r.use != nil); err != nil {
		return exchange{}, err
	}
	if r.coding == dynamicQPACK {
		if err := insertConditional3(ctx, conn, r.fields[len(r.fields)-1].value); err != nil {
			return exchange{}, err
		}
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return exchange{}, err
	}
	deadline, _ := ctx.Deadline()
	if err = stream.SetDeadline(deadline); err != nil {
		return exchange{}, err
	}
	if err = writeStreamRequest3(stream, r); err != nil {
		return exchange{}, err
	}
	reader := bufio.NewReader(stream)
	if r.use != nil {
		return openWebSocket3(reader, stream, r.use)
	}
	// A peer that already refused the request can stop reading before this FIN.
	// Its reply decides the outcome.
	_ = stream.Close()
	x, err := readResponse3(reader, r.limit, false)
	x.peerError = peerError3(err)
	if r.connection {
		x.control = observeControl3(ctx, conn)
	}
	return x, err
}

// RFC 9114 section 8. Name the code of a stream or connection error that the
// peer sent. A local cancellation or timeout has none.
func peerError3(err error) string {
	if e, ok := errors.AsType[*quic.StreamError](err); ok && e.Remote {
		return rejectionCode3(http3.ErrCode(e.ErrorCode))
	}
	if e, ok := errors.AsType[*quic.ApplicationError](err); ok && e.Remote {
		return rejectionCode3(http3.ErrCode(e.ErrorCode))
	}
	return ""
}

// RFC 9114 sections 8 and 8.1. Only the HTTP/3 codes defined for this
// exchange can explain a rejection. Treat unknown codes as H3_NO_ERROR.
func rejectionCode3(code http3.ErrCode) string {
	// These probes send ordinary HTTP requests with malformed fields.
	// CONNECT, framing, stream setup and SETTINGS errors cannot be
	// attributed to those fields. Extended CONNECT takes a separate path.
	switch code {
	case http3.ErrCodeQPACKDecompressionFailed:
		return "QPACK_DECOMPRESSION_FAILED"
	case http3.ErrCodeMessageError, http3.ErrCodeGeneralProtocolError, http3.ErrCodeInternalError:
		return code.String()
	default:
		return http3.ErrCodeNoError.String()
	}
}

func startHTTP3(ctx context.Context, conn *quic.Conn, connect bool) error {
	if connect {
		tr := http3.Transport{}
		return waitForConnect3(ctx, tr.NewClientConn(conn))
	}
	// RFC 9114 section 6.2.1. Send an empty SETTINGS frame and leave
	// the control stream open. This client uses the default QPACK limits.
	control, err := conn.OpenUniStreamSync(ctx)
	if err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	if err = control.SetWriteDeadline(deadline); err != nil {
		return err
	}
	_, err = control.Write([]byte{0, 4, 0})
	return err
}

// RFC 9220 section 3. Do not send :protocol before the peer opts in.
func waitForConnect3(ctx context.Context, client *http3.ClientConn) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-client.Context().Done():
		return context.Cause(client.Context())
	case <-client.ReceivedSettings():
		if !client.Settings().EnableExtendedConnect {
			return errors.New("HTTP/3 extended CONNECT not enabled")
		}
		return nil
	}
}

func writeRequest3(stream io.Writer, fields []wireField) error {
	var body bytes.Buffer
	enc := qpack.NewEncoder(&body)
	for _, h := range fields {
		if err := enc.WriteField(qpack.HeaderField{Name: h.name, Value: h.value}); err != nil {
			return err
		}
	}
	if err := enc.Close(); err != nil {
		return err
	}
	header := quicvarint.Append([]byte{1}, uint64(body.Len()))
	_, err := stream.Write(append(header, body.Bytes()...))
	return err
}

func readResponse3(r *bufio.Reader, limit int, connect bool) (exchange, error) {
	x := exchange{protocol: protocolHTTP3}
	for count := 0; count < 128; {
		kind, size, err := frameHeader3(r)
		// The size of the known file bounds DATA with content.
		if kind != 0 || size == 0 {
			count++
		}
		if errors.Is(err, io.EOF) && x.status != 0 {
			x.streamFIN = true
			return x, nil
		}
		if err != nil {
			return x, err
		}
		err = x.frame3(r, kind, size, limit)
		if len(x.data) > limit || (connect && x.status != 0) {
			return x, nil
		}
		if err != nil {
			return x, err
		}
	}
	return x, errFrameLimit
}

func frameHeader3(r *bufio.Reader) (uint64, uint64, error) {
	// EOF is orderly only at a frame boundary, never within a varint.
	if _, err := r.Peek(1); err != nil {
		return 0, 0, err
	}
	kind, err := quicvarint.Read(r)
	var size uint64
	if err == nil {
		size, err = quicvarint.Read(r)
	}
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return kind, size, err
}

func (x *exchange) frame3(r io.Reader, kind, size uint64, limit int) error {
	// RFC 9114 section 4.1. An extension does not end the trailer state.
	if (kind == 0 || kind == 1) && len(x.sections) > 0 && x.sections[len(x.sections)-1].trailer {
		x.afterTrailers = true
	}
	x.serverTypes.record(kind)
	switch kind {
	case 0: // DATA. One actual content octet is enough to contradict HEAD.
		if x.status == 0 {
			x.earlyData = true
			return errors.New("DATA before final response")
		}
		b := make([]byte, min(size, uint64(limit+1-len(x.data))))
		count, err := io.ReadFull(r, b)
		x.data = append(x.data, b[:count]...)
		return err
	case 1:
		return x.headers3(r, size)
	case 3: // RFC 9114 section 7.2.3. CANCEL_PUSH is control-only.
		x.responseCancelPush = true
		return skipFrame3(r, size)
	case 7: // RFC 9114 section 7.2.6.
		x.responseGoAway = true
		return skipFrame3(r, size)
	case 4: // RFC 9114 section 7.2.4. SETTINGS is control-only.
		x.responseSettings = true
		return skipFrame3(r, size)
	default:
		return skipFrame3(r, size)
	}
}

func skipFrame3(r io.Reader, size uint64) error {
	if size > 64<<10 {
		return errFrameLimit
	}
	_, err := io.CopyN(io.Discard, r, int64(size))
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// HEADERS. No dynamic QPACK table was advertised.
func (x *exchange) headers3(r io.Reader, size uint64) error {
	if size > 64<<10 {
		return errors.New("header block limit reached")
	}
	block := make([]byte, size)
	if _, err := io.ReadFull(r, block); err != nil {
		return err
	}
	// RFC 9204 sections 2.1.2 and 4.5.1. Every field section must
	// have zero Required Insert Count under the default QPACK settings.
	if len(block) > 0 {
		x.qpackPrefix = true
		x.needsInsert = x.needsInsert || block[0] != 0
	}
	decode := qpack.NewDecoder().Decode(block)
	var fields []wireField
	decoded := 0
	for {
		h, err := decode()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		decoded += len(h.Name) + len(h.Value) + 32
		if decoded > 64<<10 {
			return errors.New("decoded header limit reached")
		}
		fields = append(fields, wireField{h.Name, h.Value})
	}
	return x.addSection(fields)
}

// RFC 8441 section 5 and RFC 9220 section 3. Decode the original CONNECT
// response before a high-level client can reject connection-specific fields.
func openWebSocket3(r *bufio.Reader, w io.Writer, use func(socket) error) (exchange, error) {
	x, err := readResponse3(r, 0, true)
	if err != nil {
		return x, err
	}
	stream := &webSocketStream3{reader: r, writer: w}
	return x, x.useWebSocket(stream, use)
}

// RFC 9114 sections 4.4 and 7.2.1. WebSocket bytes can span DATA frames.
// Keep the buffered reader so the opening and first DATA can share a packet.
type webSocketStream3 struct {
	reader    *bufio.Reader
	writer    io.Writer
	remaining uint64
	frames    int
}

func (s *webSocketStream3) Write(p []byte) (int, error) {
	return writeData3(s.writer, p)
}

func writeData3(w io.Writer, p []byte) (int, error) {
	if _, err := w.Write(quicvarint.Append([]byte{0}, uint64(len(p)))); err != nil {
		return 0, err
	}
	return w.Write(p)
}

func (s *webSocketStream3) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for s.remaining == 0 {
		if err := s.nextData(); err != nil {
			return 0, err
		}
	}
	n, err := s.reader.Read(p[:min(s.remaining, uint64(len(p)))])
	s.remaining -= uint64(n)
	if errors.Is(err, io.EOF) && s.remaining != 0 {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func (s *webSocketStream3) nextData() error {
	s.frames++
	if s.frames > 128 {
		return errFrameLimit
	}
	kind, size, err := frameHeader3(s.reader)
	if err != nil {
		return err
	}
	switch kind {
	case 0:
		s.remaining = size
		return nil
	// RFC 9114 sections 4.4 and 7.2, RFC 9218 section 7.2.
	// Reserved and control frames cannot appear on this tunnel.
	case 1, 2, 3, 4, 5, 6, 7, 8, 9, 13, 0xf0700, 0xf0701:
		return fmt.Errorf("unexpected HTTP/3 frame %d on CONNECT stream", kind)
	default:
		return skipFrame3(s.reader, size)
	}
}

// RFC 9114 section 8.1. A peer can decline a more specific code.
func (a audit) errorCode3(id, want, seen string) {
	generic := http3.ErrCodeGeneralProtocolError.String()
	a.check(id, want+" or "+generic, seen, seen == want || seen == generic)
}

func (a audit) streamLimits3(x exchange) {
	x.serverTypes.check(a, x.streamFIN)
	if x.earlyData || len(x.data) > 0 {
		a.check("R9114-4.1-02.02", "DATA after final response headers", fmt.Sprintf("Early DATA: %t", x.earlyData), !x.earlyData)
	}
	if x.streamFIN || x.responseCancelPush {
		a.check("R9114-7.2.3-02.01", "No CANCEL_PUSH on the response stream", fmt.Sprintf("CANCEL_PUSH observed: %t", x.responseCancelPush), !x.responseCancelPush)
	}
	if x.streamFIN || x.responseGoAway {
		a.check("R9114-7.2.6-01.03", "No GOAWAY on the response stream", fmt.Sprintf("GOAWAY observed: %t", x.responseGoAway), !x.responseGoAway)
	}
	if x.streamFIN || x.responseSettings {
		a.check("R9114-7.2.4-05.02", "No SETTINGS on the response stream", fmt.Sprintf("SETTINGS observed: %t", x.responseSettings), !x.responseSettings)
	}
	if x.afterTrailers || (x.streamFIN && len(x.sections) > 0 && x.sections[len(x.sections)-1].trailer) {
		a.check("R9114-4.1-02.01", "No DATA or HEADERS after trailers", fmt.Sprintf("Further DATA or HEADERS: %t", x.afterTrailers), !x.afterTrailers)
	}
	if x.qpackPrefix {
		a.check("R9204-2.1.2-02.01", "Zero Required Insert Count", fmt.Sprintf("Nonzero insert count: %t", x.needsInsert), !x.needsInsert)
	}
	// RFC 9000 section 4.5. The QUIC reader exposes the accepted FIN,
	// not data arriving after the stream has been retired.
	if x.streamFIN {
		a.check("R9000-4.5-03.01", "End at the final stream size", "QUIC delivered FIN at a response frame boundary", true)
	}
}

func (o Options) dialHTTP3(ctx context.Context, j contracts.Job) (*quic.Conn, error) {
	cfg, err := o.clientTLS(j.Binding)
	if err != nil {
		return nil, err
	}
	conn, err := quic.DialAddr(ctx, j.Binding.Destination, cfg, &quic.Config{Versions: []quic.Version{quic.Version1}})
	if err != nil {
		return nil, err
	}
	state := conn.ConnectionState()
	if state.TLS.NegotiatedProtocol != "h3" || state.Version != quic.Version1 {
		_ = conn.CloseWithError(0x100, "")
		return nil, errors.New("expected h3 over QUIC v1")
	}

	return conn, nil
}

// RFC 9114 sections 7.2.7 and 7.2.8. These restrictions apply on control and response streams.
type serverFrames3 struct {
	maxPush, pushPromise, priorityUpdate bool
	reservedType                         uint64
}

func (s *serverFrames3) record(kind uint64) {
	switch kind {
	case 0xf0700, 0xf0701: // RFC 9218 section 7.2.
		s.priorityUpdate = true
	case 5: // RFC 9114 sections 7.2.5 and 7.2.7. No MAX_PUSH_ID was sent.
		s.pushPromise = true
	case 13:
		s.maxPush = true
	case 2, 6, 8, 9:
		s.reservedType = kind
	}
}

func (s serverFrames3) check(a audit, complete bool) {
	if s.priorityUpdate || complete {
		a.check("R9218-7.2-01.01", "No server PRIORITY_UPDATE", fmt.Sprintf("Observed: %t", s.priorityUpdate), !s.priorityUpdate)
	}
	if complete || s.reservedType != 0 {
		seen := "No HTTP/2-only type observed"
		if s.reservedType != 0 {
			seen = fmt.Sprintf("Frame type 0x%x", s.reservedType)
		}
		a.check("R9114-7.2.8-02.01", "No HTTP/2-only frame types", seen, s.reservedType == 0)
	}
	if complete || s.pushPromise {
		a.check("R9114-7.2.5-03.01", "No PUSH_PROMISE before MAX_PUSH_ID", fmt.Sprintf("PUSH_PROMISE observed: %t", s.pushPromise), !s.pushPromise)
	}
	if complete || s.maxPush {
		a.check("R9114-7.2.7-02.01", "No server MAX_PUSH_ID", fmt.Sprintf("MAX_PUSH_ID observed: %t", s.maxPush), !s.maxPush)
	}
}

const dynamicQPACK = "qpack-dynamic"

var errNoDynamicQPACK = errors.New("peer settings do not allow one pending dynamic entry of this size")

// RFC 9204 sections 2.1.2, 4.3.1 and 4.3.2. Read this connection's
// SETTINGS before inserting the tag. Leave the encoder stream open.
func insertConditional3(ctx context.Context, conn *quic.Conn, tag string) error {
	reader, _, err := nextControl3(ctx, conn)
	if err != nil {
		return err
	}
	settings := readControl3(reader)
	if settings.err != nil {
		return settings.err
	}
	size := uint64(32 + len(ifNoneMatch) + len(tag))
	if settings.qpackCapacity < size || settings.blockedStreams == 0 {
		return errNoDynamicQPACK
	}
	encoder, err := conn.OpenUniStreamSync(ctx)
	if err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	if err = encoder.SetWriteDeadline(deadline); err != nil {
		return err
	}
	// Type 2, Set Dynamic Table Capacity (5-bit prefix), then insert
	// using static name 9 (if-none-match). Every entry exceeds 31 bytes.
	data := binary.AppendUvarint([]byte{2, 0x3f}, size-31)
	_, err = encoder.Write(codedString(append(data, 0xc9), tag, false, false))
	return err
}

func writeStreamRequest3(stream *quic.Stream, r streamRequest) error {
	var err error
	if r.coding != "" {
		err = writeCoded3(stream, r)
	} else {
		err = writeRequest3(stream, r.fields)
	}
	if err != nil {
		return err
	}
	for _, chunk := range r.body {
		if _, err := writeData3(stream, chunk); err != nil {
			return err
		}
	}
	// RFC 9114 section 4.3. The second HEADERS frame carries trailers.
	if len(r.trailers) > 0 {
		if err := writeRequest3(stream, r.trailers); err != nil {
			return err
		}
	}

	return nil
}
