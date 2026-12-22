package verify

import (
	"context"
	"crypto/rand"
	"errors"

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

var invalidFrames = []invalidFrame{
	{name: "unmasked-frame", id: "R6455-5.1-01.01", want: "Close the connection on an unmasked frame", op: ws.OpText, unmasked: true},
	{name: "reserved-bit", id: "R6455-5.2-02.02", want: "Fail the connection on RSV1 without an extension", op: ws.OpText, rsv: ws.Rsv(true, false, false)},
	{name: "reserved-data-opcode", id: "R6455-5.2-03.01", want: "Fail the connection on opcode 3", op: 3},
	{name: "reserved-control-opcode", id: "R6455-5.2-03.01", want: "Fail the connection on opcode 11", op: 11},
}

// RFC 6455 sections 5.1 and 5.2, on each carrier. One invalid frame is sent
// per fresh opening, always outside the Autobahn case streams.
func (r *Report) checkInvalidFrames(ctx context.Context, o Options, i int, j contracts.Job) {
	for _, tc := range invalidFrames {
		a := audit{r, i, tc.name, j.Binding.Protocol + " " + j.Fixture.Path + " " + tc.name}
		err := o.withSocket(ctx, j, func(c socket) error {
			if !a.opening(c) {
				return errors.New("opening failed")
			}
			return a.invalidFrame(c, tc)
		})
		if err != nil {
			a.block(tc.id, err.Error())
		}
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
	var nonce [8]byte
	rand.Read(nonce[:])
	ping := string(nonce[:])
	// The peer may already have closed. Its reply decides the outcome.
	_ = c.send(ws.OpPing, true, nonce[:])
	for range 8 {
		op, _, err := c.receive(a, ping)
		switch {
		case err == nil && op == ws.OpPong:
			a.check(tc.id, tc.want, "Matching Pong after the invalid frame", false)
			return nil
		case err == nil && op != ws.OpClose:
			// A greeting or an echo leaves the Ping reply pending.
			continue
		}
		return a.failedConnection(c, tc.id, tc.want, op, err)
	}
	return errors.New("no reply to Ping within eight messages")
}
