package verify

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"

	"github.com/gobwas/ws"

	"github.com/SuppieRK/rfc-tests/contracts"
)

// An invalidFrame breaks one framing requirement and is otherwise valid.
type invalidFrame struct {
	name, id, want string
	op             ws.OpCode
	rsv            byte
	unmasked       bool
}

const reservedBitRule = "R6455-5.2-02.02"

var invalidFrames = []invalidFrame{
	{name: "unmasked-frame", id: "R6455-5.1-01.01", want: "Close the connection on an unmasked frame", op: ws.OpText, unmasked: true},
	{name: "reserved-bit", id: reservedBitRule, want: "Fail the connection on RSV1 without an extension", op: ws.OpText, rsv: ws.Rsv(true, false, false)},
	{name: "reserved-bit-2", id: reservedBitRule, want: "Fail the connection on RSV2 without an extension", op: ws.OpText, rsv: ws.Rsv(false, true, false)},
	{name: "reserved-bit-3", id: reservedBitRule, want: "Fail the connection on RSV3 without an extension", op: ws.OpText, rsv: ws.Rsv(false, false, true)},
	{name: "reserved-data-opcode", id: "R6455-5.2-03.01", want: "Fail the connection on opcode 3", op: 3},
	{name: "reserved-control-opcode", id: "R6455-5.2-03.01", want: "Fail the connection on opcode 11", op: 11},
}

// RFC 6455 sections 5.1 and 5.2, on each carrier. One invalid frame is sent
// per fresh opening, always outside the Autobahn case streams.
func (r *Report) checkInvalidFrames(ctx context.Context, o Options, i int, j contracts.Job) {
	for _, tc := range invalidFrames {
		a := audit{r, i, tc.name, j.Binding.Protocol + " " + j.Fixture.Path + " " + tc.name}
		a.probeFrame(ctx, o, j, tc.id, func(c socket) error { return a.invalidFrame(c, tc) })
	}
}

func (a audit) probeFrame(ctx context.Context, o Options, j contracts.Job, id string, probe func(socket) error) {
	err := o.withSocket(ctx, j, func(c socket) error {
		if !a.opening(c) {
			return errors.New("opening failed")
		}
		return probe(c)
	})
	if err != nil {
		a.block(id, err.Error())
	}
}

func (tc invalidFrame) write(c socket) error {
	frame := ws.NewFrame(tc.op, true, []byte("test"))
	frame.Header.Rsv = tc.rsv
	if !tc.unmasked {
		var mask [4]byte
		rand.Read(mask[:])
		frame = ws.MaskFrameInPlaceWith(frame, mask)
	}
	return ws.WriteFrame(c.Writer, frame)
}

// Follow the invalid frame with a valid Ping. Frames arrive in order, so a
// matching Pong proves that the server continued. Silence proves nothing.
func (a audit) invalidFrame(c socket, tc invalidFrame) error {
	if err := tc.write(c); err != nil && !peerStoppedReading(err) {
		return err
	}
	// The peer may already have closed. Its reply decides the outcome.
	ping, _ := c.sendPing()
	op, _, err := c.awaitReply(a, ping, 8)
	if err == nil && op == ws.OpPong {
		a.check(tc.id, tc.want, "Matching Pong after the invalid frame", false)
		return nil
	}
	return a.failedConnection(c, tc.id, tc.want, op, err)
}

// RFC 6455 sections 5.5.1, 7.4.1 and 8.1. Check what the server actually
// sends on a fresh opening. A receiver need not echo a Close payload.
func (r *Report) checkCloseReplies(ctx context.Context, o Options, i int, j contracts.Job) {
	for _, tc := range []struct {
		name, id string
		payload  []byte
	}{
		{"close-1005", "R6455-7.4.1-03.02", []byte{3, 237}},
		{"close-invalid-reason", rejectInvalidUTF8, []byte{3, 232, 0xff}},
	} {
		a := audit{r, i, tc.name, j.Binding.Protocol + " " + tc.name}
		a.probeFrame(ctx, o, j, tc.id, func(c socket) error { return a.closeReply(c, tc.id, tc.payload) })
	}
}

func (a audit) closeReply(c socket, id string, payload []byte) error {
	if err := c.send(ws.OpClose, true, bytes.Clone(payload)); err != nil {
		return err
	}
	op, reply, err := c.awaitReply(a, replyTarget{mode: waitClose}, maxSocketFrames)
	if errors.Is(err, io.EOF) || a.reset(err) != "" {
		a.r.gap(a.i, id, "unobservable", a.scenario+" - No Close payload observed")
		return nil
	}
	if err != nil {
		return err
	}
	// An empty Close demonstrably omits 1005. A one-byte payload is malformed.
	if id == "R6455-7.4.1-03.02" && op == ws.OpClose && len(reply) < 2 {
		if len(reply) == 0 {
			a.check(id, "Do not transmit 1005", "Empty Close", true)
		} else {
			a.r.gap(a.i, id, "unobservable", a.scenario+" - Incomplete Close code")
		}
	}
	if id == rejectInvalidUTF8 && op == ws.OpClose {
		a.invalidReasonReply(reply, payload)
	}
	return nil
}

// RFC 6455 sections 7.4.1 and 8.1. Only a specific reply establishes the outcome.
func (a audit) invalidReasonReply(reply, payload []byte) {
	const want = "Fail the connection on invalid UTF-8"
	switch {
	case len(reply) >= 2 && binary.BigEndian.Uint16(reply) == 1007:
		a.check(rejectInvalidUTF8, want, "Close 1007", true)
	case bytes.Equal(reply, payload):
		a.check(rejectInvalidUTF8, want, "Echoed the invalid Close reason", false)
	default:
		a.r.gap(a.i, rejectInvalidUTF8, "unobservable", a.scenario+" - A different Close does not establish how the reason was processed")
	}
}

const interleavedPingRule = "R6455-5.4-03.01"

// RFC 6455 sections 5.4 and 5.5.2. Wait for the matching Pong before
// finishing the message. An early protocol error is attributable only
// after the identical single-frame control succeeded.
func (a audit) interleavedPing(c socket) error {
	if err := c.send(ws.OpText, false, []byte(validText[:1])); err != nil {
		return err
	}
	ping, err := c.sendPing()
	if err != nil && !peerStoppedReading(err) {
		return err
	}
	op, data, err := c.awaitReply(a, ping, maxSocketFrames)
	if err == nil && op == ws.OpPong {
		if err = c.send(ws.OpContinuation, true, []byte(validText[1:])); err != nil {
			return err
		}
		op, data, err = c.awaitReply(a, replyTarget{mode: waitEcho}, maxSocketFrames)
	}
	const want = "Handle a Ping between fragments and preserve the message"
	switch {
	case err == nil && op == ws.OpText:
		a.check(interleavedPingRule, want, "Matching Pong and text echo", true)
		_ = c.send(ws.OpClose, true, ws.NewCloseFrameBody(ws.StatusNormalClosure, ""))
	case op == ws.OpClose && len(data) >= 2 && binary.BigEndian.Uint16(data) == 1002:
		a.check(interleavedPingRule, want, "Protocol error 1002 after the single-frame control succeeded", false)
	default:
		a.r.gap(a.i, interleavedPingRule, "unobservable", a.scenario+" - No matching Pong and complete echo")
	}
	return nil
}
