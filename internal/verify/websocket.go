package verify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/gobwas/ws"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"

	"github.com/SuppieRK/rfc-tests/contracts"
)

const (
	maxSocketFrames   = 128
	webSocketAccept   = "Sec-WebSocket-Accept"
	rejectInvalidUTF8 = "R6455-8.1-01.01"
	fragmentReception = "R6455-5.4-01.02"
	terminateStream   = "R6455-7.1.7-01.01"
)

// RFC 6455 sections 4.2.2 and 10.8 prescribe SHA-1 over a public nonce
// and GUID for handshake compatibility. This check authenticates no peer.
func acceptValue(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}

type socket struct {
	io.Reader
	io.Writer
	status       int
	fields       http.Header
	key          string
	upstream     io.ReadWriter
	frameNumber  int
	lastText     string
	fragmentOp   ws.OpCode
	fragmentData []byte
}

// RFC 8441 section 5 and RFC 9220 section 3. Only a final 2xx
// establishes the tunnel on either carrier.
func (x exchange) useWebSocket(stream io.ReadWriter, use func(socket) error) error {
	if x.status/100 != 2 {
		return fmt.Errorf("extended CONNECT did not open a stream (status %d)", x.status)
	}
	return use(socket{Reader: stream, Writer: stream, status: x.status, fields: x.fields})
}

func (o Options) withSocket(ctx context.Context, j contracts.Job, use func(socket) error) error {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	observe := func(c socket) error {
		c.Reader = socketReader{ctx.Done(), c.Reader}
		return use(c)
	}
	// RFC 8441 section 5 and RFC 9220 section 3 use extended CONNECT.
	if j.Binding.Protocol == protocolHTTP2 || j.Binding.Protocol == protocolHTTP3 {
		_, err := o.frames(ctx, j, "CONNECT", observe)
		return err
	}
	return o.upgrade(ctx, j, observe)
}

// The transport can report EOF or a reset when the local deadline expires.
// Neither establishes that the peer ended the WebSocket connection.
type socketReader struct {
	done <-chan struct{}
	io.Reader
}

func (s socketReader) Read(p []byte) (int, error) {
	n, err := s.Reader.Read(p)
	if err == nil {
		return n, nil
	}
	select {
	case <-s.done:
		return n, context.DeadlineExceeded
	default:
		return n, err
	}
}

func (o Options) upgrade(ctx context.Context, j contracts.Job, use func(socket) error) error {
	tr, release, err := o.transport(j.Binding)
	if err != nil {
		return err
	}
	defer release()
	// After a 101, the response body exposes I/O but no socket deadline.
	var conn net.Conn
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { conn = info.Conn },
	})
	req, err := request(ctx, j.Binding, "GET", j.Fixture.Path)
	if err != nil {
		return err
	}
	req.Header.Set("Sec-WebSocket-Version", "13")
	var c socket
	var nonce [16]byte
	rand.Read(nonce[:])
	c.key = base64.StdEncoding.EncodeToString(nonce[:])
	req.Header.Set("Sec-WebSocket-Key", c.key)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	res, err := tr.RoundTrip(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if strings.TrimSuffix(res.Proto, ".0") != j.Binding.Protocol {
		return fmt.Errorf("unexpected carrier %s", res.Proto)
	}
	c.status, c.fields, c.Reader = res.StatusCode, res.Header, res.Body
	if res.StatusCode != 101 {
		return fmt.Errorf("upgrade returned %d", res.StatusCode)
	}
	c.Writer, _ = res.Body.(io.Writer)
	if c.Writer == nil {
		// A malformed 101 can leave no live socket. Its opening fields
		// still establish the RFC 6455 section 4.2.2 verdicts.
		return use(c)
	}
	stop, err := boundConnection(ctx, conn)
	if err != nil {
		return err
	}
	defer stop()
	return use(c)
}

// RFC 6455 sections 5.2 and 5.3. A new random mask for every client frame.
func (c socket) send(op ws.OpCode, final bool, data []byte) error {
	var mask [4]byte
	rand.Read(mask[:])
	return ws.WriteFrame(c.Writer, ws.MaskFrameInPlaceWith(ws.NewFrame(op, final, data), mask))
}

func (c socket) text(tc textCase) (sent int, err error) {
	send := c.send
	if c.upstream != nil {
		send = func(op ws.OpCode, final bool, data []byte) error {
			return caseFrame(c.upstream, c.Writer, op, final, data)
		}
	}
	if !tc.fragmented {
		return 0, send(ws.OpText, true, []byte(tc.payload))
	}
	op := ws.OpText
	for n := 0; n < len(tc.payload); n++ {
		if err := send(op, false, []byte{tc.payload[n]}); err != nil {
			// Case 6.3.2 may end as soon as the peer has seen the invalid
			// scalar. A partial write before that point proves nothing.
			if tc.reject && strings.Contains(tc.payload[:n], invalidScalar) && peerStoppedReading(err) {
				return n, nil
			}
			return n, err
		}
		op = ws.OpContinuation
	}
	// Autobahn 25.10.1 ends exact-size fragments with an empty continuation.
	err = send(op, true, nil)
	if tc.reject && peerStoppedReading(err) {
		return len(tc.payload), nil
	}
	return len(tc.payload), err
}

// A remote QUIC STOP_SENDING ends writes only. A peer that closed its TCP
// connection causes EPIPE or a reset. The read side still has to establish a
// Close, stream reset or FIN.
func peerStoppedReading(err error) bool {
	if errors.Is(err, errCaseInput) {
		return false
	}
	e, ok := errors.AsType[*quic.StreamError](err)
	return ok && e.Remote || connectionReset(err) || errors.Is(err, syscall.EPIPE) || errors.Is(err, io.ErrClosedPipe)
}

type replyMode uint8

const (
	waitClose replyMode = iota
	waitPong
	waitEcho
	waitRejection
)

type replyTarget struct {
	mode  replyMode
	nonce string
}

// RFC 6455 section 5.5.3. Keep the payload before send masks it in place.
func (c socket) sendPing() (replyTarget, error) {
	var nonce [8]byte
	rand.Read(nonce[:])
	ping := replyTarget{mode: waitPong, nonce: string(nonce[:])}
	return ping, c.send(ws.OpPing, true, nonce[:])
}

// RFC 6455 sections 5.5 and 5.6. A greeting is independent of the
// requested echo or Pong. Keep the connection's read deadline and frame cap.
func (c *socket) awaitReply(a audit, target replyTarget, limit int) (ws.OpCode, []byte, error) {
	// Keep the original frames for one bounded message. Forward the
	// matching reply to Autobahn verbatim, including during closure.
	var pending bytes.Buffer
	if c.upstream == nil {
		return c.matchReply(a, target, limit, nil)
	}
	op, data, err := c.matchReply(a, target, limit, &pending)
	if err != nil {
		return op, data, err
	}
	if _, writeErr := pending.WriteTo(c.upstream); writeErr != nil {
		a.block("Autobahn", "Forwarding origin reply failed: "+writeErr.Error())
		c.upstream = nil
	}
	return op, data, nil
}

func (c *socket) matchReply(a audit, target replyTarget, limit int, pending *bytes.Buffer) (ws.OpCode, []byte, error) {
	for range limit {
		op, data, err := c.receive(a, target, pending)
		if err != nil || target.matches(op, data) {
			return op, data, err
		}
		if op == ws.OpText && target.mode == waitEcho {
			c.lastText = textPreview(data)
		}
		if pending != nil {
			pending.Reset()
		}
	}
	return 0, nil, fmt.Errorf("%w after %d messages", errSocketFrameLimit, limit)
}

func (c socket) echoDiagnostic(err error) error {
	if err == nil || c.lastText == "" {
		return err
	}
	return fmt.Errorf("%w, last unmatched text %s", err, c.lastText)
}

func textPreview(data []byte) string {
	const maxBytes = 80
	if len(data) > maxBytes {
		return strconv.QuoteToASCII(string(data[:maxBytes])) + "..."
	}
	return strconv.QuoteToASCII(string(data))
}

func (target replyTarget) matches(op ws.OpCode, data []byte) bool {
	if op == ws.OpClose {
		return true
	}
	switch target.mode {
	case waitPong:
		return op == ws.OpPong && string(data) == target.nonce
	case waitEcho:
		return op == ws.OpText && string(data) == validText
	case waitRejection:
		return op == ws.OpText && string(data) == invalidText
	default:
		return false
	}
}

var errSocketFrameLimit = errors.New("WebSocket frame limit reached")

// Reassemble a bounded message, allowing control frames between fragments.
func (c *socket) receive(a audit, target replyTarget, pending *bytes.Buffer) (ws.OpCode, []byte, error) {
	// RFC 6455 section 5.4. A matching Pong can interrupt the echo.
	first, data := c.fragmentOp, c.fragmentData
	c.fragmentOp, c.fragmentData = 0, nil
	for c.frameNumber < maxSocketFrames {
		frame, err := c.readReplyFrame(a, first != 0, len(data), pending)
		if err != nil {
			return 0, nil, err
		}
		c.frameNumber++
		h, payload := frame.Header, frame.Payload
		switch h.OpCode {
		case ws.OpClose:
			return ws.OpClose, payload, nil
		case ws.OpPing:
			// RFC 6455 section 5.5.2. Attempt the Pong even if the peer
			// already sent Close. Keep reading any queued reply.
			_ = c.send(ws.OpPong, true, payload)
			continue
		case ws.OpPong:
			if target.matches(ws.OpPong, payload) {
				c.fragmentOp, c.fragmentData = first, data
				return ws.OpPong, payload, nil
			}
			continue
		case ws.OpText, ws.OpBinary:
			first = h.OpCode
		}
		data = append(data, payload...)
		if h.Fin {
			// RFC 6455 section 5.6. Validate each whole message before matching replies.
			if first == ws.OpText {
				message := a
				message.evidence += fmt.Sprintf(", text ending at frame %d", c.frameNumber)
				valid := utf8.Valid(data)
				message.check("R6455-5.6-01.01", "Valid reconstructed text", fmt.Sprintf("UTF-8 valid: %t", valid), valid)
			}
			return first, data, nil
		}
	}
	return 0, nil, errSocketFrameLimit
}

// RFC 6455 sections 5.4 and 5.5. Keep original message frames for Autobahn.
// Control traffic belongs to this connection. Close supersedes a partial message.
func (c socket) readReplyFrame(a audit, fragmented bool, used int, pending *bytes.Buffer) (ws.Frame, error) {
	var raw bytes.Buffer
	if pending != nil {
		c.Reader = io.TeeReader(c.Reader, &raw)
	}
	frame, err := c.readFrame(a, c.frameNumber+1, fragmented, used)
	if err == nil && pending != nil {
		switch frame.Header.OpCode {
		case ws.OpPing, ws.OpPong:
			return frame, nil
		case ws.OpClose:
			pending.Reset()
		}
		pending.Write(raw.Bytes())
	}
	return frame, err
}

func (c socket) readFrame(frame audit, number int, fragmented bool, used int) (ws.Frame, error) {
	var header bytes.Buffer
	h, err := ws.ReadHeader(io.TeeReader(c.Reader, &header))
	// RFC 6455 section 5.2. A truncated header proves neither outcome.
	if errors.Is(err, ws.ErrHeaderLengthMSB) || (err == nil && header.Bytes()[1]&0x7f == 127) {
		frame.check("R6455-5.2-04.02", "Clear high bit of the 64-bit length", fmt.Sprintf("Frame %d, high bit set: %t", number, err != nil), err == nil)
	}
	if err != nil {
		return ws.Frame{}, err
	}
	frame.evidence += fmt.Sprintf(", frame %d opcode %d", number, h.OpCode)
	frame.frameHeader(h, header.Bytes()[1]&0x7f, fragmented)
	state := ws.StateClientSide
	if fragmented {
		state |= ws.StateFragmented
	}
	if err := ws.CheckHeader(h, state); err != nil {
		return ws.Frame{}, err
	}
	if h.Length < 0 || h.Length > 65536-int64(used) {
		return ws.Frame{}, errors.New("WebSocket observation limit reached")
	}
	payload := make([]byte, int(h.Length))
	if _, err := io.ReadFull(c.Reader, payload); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return ws.Frame{}, err
	}
	if h.OpCode == ws.OpClose {
		frame.closePayload(payload)
	}
	return ws.Frame{Header: h, Payload: payload}, nil
}

// RFC 6455 sections 5.1, 5.2 and 5.5. Inspect the header before
// the WebSocket reader can turn a violation into an opaque error.
func (frame audit) frameHeader(h ws.Header, marker byte, fragmented bool) {
	minimal := marker < 126 || marker == 126 && h.Length >= 126 || marker == 127 && h.Length >= 65536
	frame.check("R6455-5.2-04.01", "Minimal payload length encoding", fmt.Sprintf("Length %d, marker %d", h.Length, marker), minimal)
	frame.check("R6455-5.1-02.01", "Unmasked server frames", fmt.Sprintf("Masked: %t", h.Masked), !h.Masked)
	frame.check("R6455-5.2-02.01", "No reserved bits without extensions", fmt.Sprintf("RSV %d", h.Rsv), h.Rsv == 0)
	frame.check("R6455-5.2-03.02", "Defined opcode", strconv.Itoa(int(h.OpCode)), !h.OpCode.IsReserved())
	// RFC 6455 section 5.4. Control frames can interrupt a data message.
	if !h.OpCode.IsControl() && (fragmented || h.OpCode == ws.OpContinuation) {
		frame.check("R6455-5.4-02.01", "Continue an open message", fmt.Sprintf("Fragment in progress: %t, opcode %d", fragmented, h.OpCode), fragmented && h.OpCode == ws.OpContinuation)
	}
	if h.OpCode.IsControl() {
		frame.check("R6455-5.5-01.01", "At most 125 control payload octets", strconv.FormatInt(h.Length, 10), h.Length <= 125)
		frame.check("R6455-5.5-01.02", "Control frame is final", strconv.FormatBool(h.Fin), h.Fin)
	}
}

// RFC 6455 sections 5.5.1 and 7.4.1. No particular close code is required.
func (a audit) closePayload(data []byte) {
	if len(data) == 0 {
		return
	}
	a.check("R6455-5.5.1-01.02", "Nonempty Close starts with a two-octet code", fmt.Sprintf("%d bytes", len(data)), len(data) >= 2)
	if len(data) < 2 {
		return
	}
	code := binary.BigEndian.Uint16(data)
	// RFC 6455 section 7.4.2. Include registered and private-use ranges.
	a.check("R6455-7.4.2-01.01", "Close code in 1000–4999", strconv.Itoa(int(code)), code >= 1000 && code <= 4999)
	a.recommend("R6455-7.4.1-03.01", "Avoid reserved code 1004", strconv.Itoa(int(code)), code != 1004)
	for n, reserved := range []uint16{1005, 1006, 1015} {
		id := []string{"R6455-7.4.1-03.02", "R6455-7.4.1-03.03", "R6455-7.4.1-03.04"}[n]
		a.check(id, fmt.Sprintf("Do not transmit %d", reserved), strconv.FormatUint(uint64(code), 10), code != reserved)
	}
	if len(data) > 2 {
		a.check("R6455-5.5.1-01.03", "UTF-8 Close reason", fmt.Sprintf("Valid: %t", utf8.Valid(data[2:])), utf8.Valid(data[2:]))
	}
}

// RFC 6455 sections 5.5.2 and 5.5.3. An unrelated unsolicited Pong is permitted.
func (r *Report) ping(ctx context.Context, o Options, i int, j contracts.Job) {
	a := audit{r, i, "ping", j.Binding.Protocol + " " + j.Fixture.Path + " Ping"}
	err := o.withSocket(ctx, j, func(c socket) error {
		if j.Binding.Protocol == protocolHTTP2 {
			// RFC 8441 section 5. Reuse this stream's original field block.
			opening := audit{r, i, "connect-fields", "HTTP/2 CONNECT " + j.Fixture.Path + " raw field block"}
			opening.connectFields(c.fields)
		}
		if !a.opening(c) {
			return errors.New("opening failed")
		}
		ping, err := c.sendPing()
		if err != nil {
			return err
		}
		op, _, err := c.awaitReply(a, ping, maxSocketFrames)
		if err != nil {
			return err
		}
		if op != ws.OpPong {
			return errors.New("no attributable Pong")
		}
		a.check("R6455-5.5.2-02.01", "Reply to Ping with Pong", "Pong received", true)
		a.check("R6455-5.5.3-01.01", "Echo Ping payload", "Matching 8 octets", true)
		// Cleanup cannot invalidate the Pong already observed.
		_ = c.send(ws.OpClose, true, ws.NewCloseFrameBody(ws.StatusNormalClosure, ""))
		return nil
	})
	if err != nil {
		a.block("R6455-5.5.2-02.01", err.Error())
	}
}

// RFC 6455 section 4.2.2 versus RFC 8441 section 5.
func (a audit) opening(c socket) bool {
	negotiated := a.negotiation(c.fields)
	if c.key != "" {
		if !a.classicOpening(c.status, c.fields, c.key) || c.Writer == nil {
			return false
		}
	} else {
		a.check("R8441-5-04.01", "Successful extended CONNECT", strconv.Itoa(c.status), c.status/100 == 2)
		if a.r.Scopes[a.i].Protocol == protocolHTTP3 {
			a.connectFields(c.fields)
		}
		a.check("R8441-5-02.03", "Omit Sec-WebSocket-Accept", "Checked response field presence", c.fields.Values(webSocketAccept) == nil)
	}
	return negotiated
}

// RFC 6455 section 4.2.2. The client offered no protocols or extensions.
func (a audit) negotiation(fields http.Header) bool {
	ok := true
	for _, rule := range []struct{ field, id string }{{"Sec-WebSocket-Protocol", "R6455-4.2.2-06.02"}, {"Sec-WebSocket-Extensions", "R6455-4.2.2-07.02"}} {
		field, id := rule.field, rule.id
		absent := fields.Values(field) == nil
		a.check(id, "Omit unoffered "+field, fmt.Sprintf("Present: %t", !absent), absent)
		ok = ok && absent
	}
	return ok
}

// RFC 8441 section 5 and RFC 9220 section 3. Attribute only peer
// cancellation of this stream. A local timeout or connection loss is inconclusive.
func (a audit) reset(err error) string {
	switch a.r.Scopes[a.i].Protocol {
	case protocolHTTP2:
		if e, ok := errors.AsType[http2.StreamError](err); ok && e.Code == http2.ErrCodeCancel {
			a.check("R8441-5-05.02", "Peer stream cancellation", "RST_STREAM CANCEL", true)
			return "RST_STREAM CANCEL"
		}
	case protocolHTTP3:
		if e, ok := errors.AsType[*quic.StreamError](err); ok && e.Remote && e.ErrorCode == quic.StreamErrorCode(http3.ErrCodeRequestCanceled) {
			a.check("R9220-3-04.02", "Peer stream cancellation", "H3_REQUEST_CANCELLED", true)
			return "H3_REQUEST_CANCELLED"
		}
	case http11:
		if connectionReset(err) {
			return "TCP reset"
		}
	}
	return ""
}

func (a audit) connectFields(fields http.Header) {
	// RFC 8441 section 5 and RFC 9220 section 3. Check field presence
	// even when a server sends an empty value.
	var present []string
	for _, name := range []string{"Connection", "Upgrade"} {
		if fields.Values(name) != nil {
			present = append(present, name)
		}
	}
	a.check("R8441-5-02.01", "Omit Connection and Upgrade", fmt.Sprintf("Present %q", present), len(present) == 0)
}

// RFC 6455 section 5.4. Compare the same message on a fresh opening before
// Autobahn starts, keeping control traffic outside the upstream case stream.
func (a audit) unfragmentedEcho(ctx context.Context, o Options, j contracts.Job) bool {
	err := o.withSocket(ctx, j, func(c socket) error {
		if !a.opening(c) {
			return errors.New("opening failed")
		}
		if err := c.send(ws.OpText, true, []byte(validText)); err != nil {
			return err
		}
		op, data, err := c.awaitReply(a, replyTarget{mode: waitEcho}, maxSocketFrames)
		if err != nil {
			return err
		}
		if op != ws.OpText || string(data) != validText {
			return errors.New("unfragmented echo unavailable")
		}
		// Wait for the peer's reply before releasing the control stream.
		// Cleanup cannot invalidate the echo already observed.
		_ = a.closeHandshake(c)
		return nil
	})
	return err == nil
}

func (r *Report) webSocket(ctx context.Context, o Options, i int, j contracts.Job) {
	r.ping(ctx, o, i, j)
	control := audit{r, i, "unfragmented", j.Binding.Protocol + " " + j.Fixture.Path + " single-frame text control"}
	matched := control.unfragmentedEcho(ctx, o, j)
	if matched {
		a := audit{r, i, "ping-between-fragments", j.Binding.Protocol + " Ping between two text fragments"}
		a.probeFrame(ctx, o, j, interleavedPingRule, a.interleavedPing)
	}
	r.checkInvalidFrames(ctx, o, i, j)
	r.checkCloseReplies(ctx, o, i, j)
	if j.Binding.Protocol == http11 {
		r.checkOpenings(ctx, o, i, j)
	}
	client, err := startCases(ctx, o.Timeout)
	if err != nil {
		r.gap(i, "Autobahn", "blocked", "Autobahn client unavailable, local observations only: "+err.Error())
	} else {
		defer client.finish(r, i)
	}
	for _, tc := range autobahnCases {
		a := audit{r, i, tc.id, j.Binding.Protocol + " " + j.Fixture.Mode + " " + j.Fixture.Path + " Autobahn " + tc.id}
		var peer io.ReadWriteCloser
		if client != nil {
			peer, err = client.open(o.Timeout)
			if err != nil {
				a.block("Autobahn", "Autobahn opening failed: "+err.Error())
				client.cancel()
				return
			}
		}
		a.runTextCase(ctx, o, j, tc, peer, matched)
	}
}

func (a audit) runTextCase(ctx context.Context, o Options, j contracts.Job, tc textCase, peer io.ReadWriteCloser, matched bool) {
	r := a.r
	start := len(r.Findings)
	gapStart := len(r.Gaps)
	if peer != nil {
		defer func() { _ = peer.Close() }()
	}
	err := o.withSocket(ctx, j, func(c socket) error {
		if peer != nil {
			c.upstream = peer
		}
		return a.textCase(c, tc, matched)
	})
	for n := start; n < len(r.Findings); n++ {
		r.Findings[n].Evidence = append(r.Findings[n].Evidence, autobahnRevision+" case definition "+tc.id)
		r.Findings[n].Case = tc.id
	}
	if err != nil {
		a.block(tc.rule(), err.Error())
	}
	for n := gapStart; n < len(r.Gaps); n++ {
		r.Gaps[n].caseID = tc.id
	}
}

func (a audit) textCase(c socket, tc textCase, matched bool) error {
	opening := a
	opening.scenario = a.r.Scopes[a.i].Mode
	if !opening.opening(c) {
		return errors.New("opening failed")
	}
	// The peer can send Close after the first valid fragment and stop
	// reading. A later write failure must not discard that reply.
	sent, sendErr := c.text(tc)
	if errors.Is(sendErr, errCaseInput) {
		a.block("Autobahn", sendErr.Error())
		return nil
	}
	if sendErr != nil && (sent == 0 || tc.reject) {
		return sendErr
	}
	if tc.reject {
		return a.invalidTextResponse(c)
	}
	op, data, err := c.awaitReply(a, replyTarget{mode: waitEcho}, maxSocketFrames)
	if err != nil {
		return c.echoDiagnostic(err)
	}
	if op == ws.OpClose {
		_ = c.send(ws.OpClose, true, nil)
		return c.echoDiagnostic(a.fragmentClose(data, matched))
	}
	if sendErr != nil {
		return sendErr
	}
	if op != ws.OpText {
		return errors.New("no complete text echo")
	}
	a.check(fragmentReception, "Receive fragmented text", "Complete matching text echo", true)
	return a.closeHandshake(c)
}

// RFC 6455 sections 7.3 and 7.4.1. Normal closure or a policy
// refusal does not establish a fragmentation error.
func (a audit) fragmentClose(data []byte, matched bool) error {
	if len(data) < 2 {
		return errors.New("no close status for fragmented text")
	}
	code := ws.StatusCode(binary.BigEndian.Uint16(data))
	if !matched || (code != ws.StatusProtocolError && code != ws.StatusInvalidFramePayloadData) {
		return fmt.Errorf("inconclusive Close %d, single-frame echo matched %t", code, matched)
	}
	a.evidence += ", identical text echoed on a separate unfragmented stream"
	a.check(fragmentReception, "Receive fragmented text", fmt.Sprintf("Close %d for valid fragments", code), false)
	return nil
}

func (a audit) invalidTextResponse(c socket) error {
	// RFC 6455 sections 5.5.3 and 8.1. A Pong can precede text
	// validation. Only the matching echo contradicts rejection.
	_, _ = c.sendPing()
	op, _, err := c.awaitReply(a, replyTarget{mode: waitRejection}, maxSocketFrames)
	if errors.Is(err, net.ErrClosed) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, errSocketFrameLimit) {
		a.r.gap(a.i, rejectInvalidUTF8, "unobservable", a.scenario+" - No matching echo or connection end within the observation limit")
		return nil
	}
	return a.failedConnection(c, rejectInvalidUTF8, "Fail the connection on invalid UTF-8", op, err)
}

// RFC 6455 section 7.1.7. Judge the first reply after an invalid frame.
func (a audit) failedConnection(c socket, id, want string, op ws.OpCode, err error) error {
	if reset := a.reset(err); reset != "" {
		a.check(id, want, "Peer reset the transport", true)
		a.check(terminateStream, "Terminate the transport or stream", reset, true)
		return nil
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	closed := op == ws.OpClose || errors.Is(err, io.EOF)
	a.check(id, want, fmt.Sprintf("Close or EOF: %t", closed), closed)
	if op == ws.OpClose {
		// The peer may already have closed. Read its stream end either way.
		_ = c.send(ws.OpClose, true, nil)
		a.evidence += ", after Close"
		_, _, err = c.receive(a, replyTarget{mode: waitClose}, nil)
	}
	end := a.reset(err)
	if errors.Is(err, io.EOF) {
		end = "EOF"
	}
	if end != "" {
		a.check(terminateStream, "Terminate the transport or stream", end, true)
	} else if closed {
		a.block(terminateStream, fmt.Sprintf("No stream termination observed (%v)", err))
	}
	return nil
}

func (a audit) closeHandshake(c socket) error {
	if err := c.send(ws.OpClose, true, ws.NewCloseFrameBody(ws.StatusNormalClosure, "")); err != nil {
		return err
	}
	a.evidence += ", after Close"
	// RFC 6455 section 5.5.1. The peer may finish a message first.
	op, _, err := c.awaitReply(a, replyTarget{mode: waitClose}, maxSocketFrames)
	if err != nil && !errors.Is(err, io.EOF) {
		a.block("R6455-5.5.1-03.01", err.Error())
		return nil
	}
	a.check("R6455-5.5.1-03.01", "Reply with Close", fmt.Sprintf("Close: %t", op == ws.OpClose), op == ws.OpClose)
	if op == ws.OpClose {
		id := "R6455-5.5.1-05.01"
		switch a.r.Scopes[a.i].Protocol {
		case protocolHTTP2:
			id = "R8441-5-05.01"
		case protocolHTTP3:
			id = "R9220-3-04.01"
		}
		var b [1]byte
		n, err := c.Read(b[:])
		if n == 0 && errors.Is(err, io.EOF) {
			a.check(id, "End transport or stream after Close", "EOF", true)
		} else {
			a.block(id, fmt.Sprintf("Orderly end not established (%d bytes, %v)", n, err))
		}
	}
	return nil
}

// RFC 6455 section 4.2.2. Validate every observable acceptance field.
func (a audit) classicOpening(status int, fields http.Header, key string) bool {
	a.check("R6455-4.2.2-08.01", "Switch protocols", strconv.Itoa(status), status == 101)
	a.check("R6455-4.2.2-08.02", "Upgrade to websocket", fmt.Sprintf("%d Upgrade lines", len(fields.Values("Upgrade"))), slices.Contains(list(fields, "Upgrade"), "websocket"))
	a.check("R6455-4.2.2-08.03", "Connection includes Upgrade", fmt.Sprintf("%d Connection lines", len(fields.Values("Connection"))), slices.Contains(list(fields, "Connection"), "upgrade"))
	matches := len(fields.Values(webSocketAccept)) == 1 && fields.Get(webSocketAccept) == acceptValue(key)
	a.check("R6455-4.2.2-09.04", "Correct Sec-WebSocket-Accept", fmt.Sprintf("Matches: %t", matches), matches)

	return matches
}
