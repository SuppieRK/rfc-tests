package verify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/gobwas/ws"

	"github.com/SuppieRK/rfc-tests/contracts"
)

// RFC 6455 section 4.1. Bind the response to this opening, using the
// WebSocket protocol's prescribed digest.
func acceptValue(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}

type socket struct {
	io.Reader
	io.Writer
	status   int
	fields   http.Header
	key      string
	upstream io.Reader
}

func (o Options) withSocket(ctx context.Context, j contracts.Job, use func(socket) error) error {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	tr, release, err := o.transport(j.Binding)
	if err != nil {
		return err
	}
	defer release()
	req, err := request(ctx, j.Binding, "GET", j.Fixture.Path)
	if err != nil {
		return err
	}
	req.Header.Set("Sec-WebSocket-Version", "13")
	var c socket
	if j.Fixture.Mode == "upgrade" {
		var nonce [16]byte
		rand.Read(nonce[:])
		c.key = base64.StdEncoding.EncodeToString(nonce[:])
		req.Header.Set("Sec-WebSocket-Key", c.key)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
	} else {
		// RFC 8441 section 5 and RFC 9220. Use only a negotiated stream.
		req.Method = "CONNECT"
		if j.Binding.Protocol == "HTTP/2" {
			req.Header.Set(":protocol", "websocket")
		} else {
			req.Proto = "websocket"
		}
		reader, writer := io.Pipe()
		defer reader.Close()
		defer writer.Close()
		req.Body = reader
		req.ContentLength = -1
		c.Writer = writer
	}
	res, err := tr.RoundTrip(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if strings.TrimSuffix(res.Proto, ".0") != j.Binding.Protocol {
		return fmt.Errorf("unexpected carrier %s", res.Proto)
	}
	c.status, c.fields, c.Reader = res.StatusCode, res.Header, res.Body
	if c.key != "" {
		if res.StatusCode != 101 {
			return fmt.Errorf("Upgrade returned %d", res.StatusCode)
		}
		var ok bool
		c.Writer, ok = res.Body.(io.Writer)
		if !ok {
			return fmt.Errorf("Upgrade unavailable")
		}
	} else if res.StatusCode/100 != 2 {
		return fmt.Errorf("extended CONNECT returned %d", res.StatusCode)
	}
	stop := context.AfterFunc(ctx, func() {
		res.Body.Close()
		if w, ok := c.Writer.(*io.PipeWriter); ok {
			w.Close()
		}
	})
	defer stop()
	return use(c)
}

// RFC 6455 sections 5.2 and 5.3. A new random mask for every client frame.
func (c socket) send(op ws.OpCode, final bool, data []byte) error {
	var mask [4]byte
	rand.Read(mask[:])
	return ws.WriteFrame(c.Writer, ws.MaskFrameInPlaceWith(ws.NewFrame(op, final, data), mask))
}

func (c socket) text(tc textCase) error {
	send := c.send
	if c.upstream != nil {
		send = func(op ws.OpCode, final bool, data []byte) error {
			return caseFrame(c.upstream, c.Writer, op, final, data)
		}
	}
	if !tc.fragmented {
		return send(ws.OpText, true, []byte(tc.payload))
	}
	op := ws.OpText
	for n := 0; n < len(tc.payload); n++ {
		if err := send(op, false, []byte{tc.payload[n]}); err != nil {
			// Case 6.3.2 may end as soon as the peer has seen the invalid
			// scalar. A partial write before that point proves nothing.
			if tc.reject && strings.Contains(tc.payload[:n], invalidScalar) && (connectionReset(err) || errors.Is(err, io.ErrClosedPipe)) {
				return nil
			}
			return err
		}
		op = ws.OpContinuation
	}
	// Autobahn 25.10.1 ends exact-size fragments with an empty continuation.
	err := send(op, true, nil)
	if tc.reject && (connectionReset(err) || errors.Is(err, io.ErrClosedPipe)) {
		return nil
	}
	return err
}

// Reassemble a bounded message, allowing control frames between fragments.
func (c socket) receive() (ws.OpCode, []byte, error) {
	var data []byte
	var first ws.OpCode
	for n := 0; n < 128; n++ {
		h, err := ws.ReadHeader(c.Reader)
		if err != nil {
			return 0, nil, err
		}
		state := ws.StateClientSide
		if first != 0 {
			state |= ws.StateFragmented
		}
		if err = ws.CheckHeader(h, state); err != nil {
			return 0, nil, err
		}
		if h.Length < 0 || h.Length > 65536-int64(len(data)) {
			return 0, nil, fmt.Errorf("WebSocket observation limit reached")
		}
		payload := make([]byte, int(h.Length))
		if _, err = io.ReadFull(c.Reader, payload); err != nil {
			return 0, nil, io.ErrUnexpectedEOF
		}
		switch h.OpCode {
		case ws.OpClose:
			return ws.OpClose, payload, nil
		case ws.OpPing:
			if err = c.send(ws.OpPong, true, payload); err != nil {
				return 0, nil, err
			}
			continue
		case ws.OpPong:
			continue
		case ws.OpText, ws.OpBinary:
			first = h.OpCode
		}
		data = append(data, payload...)
		if h.Fin {
			return first, data, nil
		}
	}
	return 0, nil, fmt.Errorf("WebSocket frame limit reached")
}

func (o Options) echoGate(ctx context.Context, j contracts.Job) error {
	return o.withSocket(ctx, j, func(c socket) error {
		if c.key != "" && c.fields.Get("Sec-WebSocket-Accept") != acceptValue(c.key) {
			return fmt.Errorf("WebSocket acceptance not established")
		}
		if err := c.text(textCase{payload: "test"}); err != nil {
			return err
		}
		op, b, err := c.receive()
		if err != nil {
			return err
		}
		if op != ws.OpText || string(b) != "test" {
			return fmt.Errorf("WebSocket echo unavailable")
		}
		return c.send(ws.OpClose, true, ws.NewCloseFrameBody(ws.StatusNormalClosure, ""))
	})
}

// RFC 6455 section 4.2.2 versus RFC 8441 section 5.
func (a audit) opening(c socket) bool {
	if c.key != "" {
		a.check("R6455-4.2.2-08.01", "Switch protocols", fmt.Sprint(c.status), c.status == 101)
		a.check("R6455-4.2.2-08.02", "Upgrade to websocket", fmt.Sprint(c.fields.Values("Upgrade")), slices.Contains(list(c.fields, "Upgrade"), "websocket"))
		a.check("R6455-4.2.2-08.03", "Connection includes Upgrade", fmt.Sprint(c.fields.Values("Connection")), slices.Contains(list(c.fields, "Connection"), "upgrade"))
		matches := len(c.fields.Values("Sec-WebSocket-Accept")) == 1 && c.fields.Get("Sec-WebSocket-Accept") == acceptValue(c.key)
		a.check("R6455-4.2.2-09.04", "Correct Sec-WebSocket-Accept", fmt.Sprintf("Matches: %t", matches), matches)
		if !matches {
			return false
		}
	} else {
		a.check("R8441-5-04.01", "Successful extended CONNECT", fmt.Sprint(c.status), c.status/100 == 2)
		a.check("R8441-5-02.01", "Omit Connection and Upgrade", "Connection-specific fields checked", c.fields.Values("Connection") == nil && c.fields.Values("Upgrade") == nil)
		a.check("R8441-5-02.03", "Omit Sec-WebSocket-Accept", "Checked response field presence", c.fields.Values("Sec-WebSocket-Accept") == nil)
	}
	ok := true
	for _, rule := range []struct{ field, id string }{{"Sec-WebSocket-Protocol", "R6455-4.2.2-06.02"}, {"Sec-WebSocket-Extensions", "R6455-4.2.2-07.02"}} {
		field, id := rule.field, rule.id
		absent := c.fields.Values(field) == nil
		a.check(id, "Omit unoffered "+field, fmt.Sprintf("Present: %t", !absent), absent)
		ok = ok && absent
	}
	return ok
}

func (r *Report) webSocket(ctx context.Context, o Options, i int, j contracts.Job) {
	client, err := startCases(ctx, o.Timeout)
	if err != nil {
		r.gap(i, "Autobahn", "blocked", "Autobahn client unavailable, local observations only: "+err.Error())
	} else {
		defer client.finish(r, i)
	}
	for _, tc := range autobahnCases {
		a := audit{r, i, tc.id, j.Binding.Protocol + " " + j.Fixture.Mode + " " + j.Fixture.Path + " Autobahn " + tc.id}
		start := len(r.Findings)
		var peer io.ReadWriteCloser
		if client != nil {
			peer, err = client.open(o.Timeout)
			if err != nil {
				a.block("Autobahn", "Autobahn opening failed: "+err.Error())
				client.cancel()
				return
			}
		}
		err = o.withSocket(ctx, j, func(c socket) error {
			if client != nil {
				c.upstream = peer
				c.Reader = io.TeeReader(c.Reader, peer)
			}
			opening := a
			opening.scenario = j.Fixture.Mode
			if !opening.opening(c) {
				return fmt.Errorf("opening failed")
			}
			// A transport error before the decisive bytes is inconclusive.
			if err := c.text(tc); err != nil {
				return err
			}
			op, data, err := c.receive()
			if err == nil || errors.Is(err, ws.ErrProtocolMaskUnexpected) {
				a.check("R6455-5.1-02.01", "Unmasked server frames", fmt.Sprintf("Masked: %t", err != nil), err == nil)
			}
			if tc.reject {
				if connectionReset(err) {
					a.check("R6455-8.1-01.01", "Fail the connection on invalid UTF-8", "Peer reset the transport", true)
					a.check("R6455-7.1.7-01.01", "Terminate the transport or stream", "TCP reset", true)
					return nil
				}
				if err != nil && !errors.Is(err, io.EOF) {
					return err
				}
				closed := op == ws.OpClose || err == io.EOF
				a.check("R6455-8.1-01.01", "Fail the connection on invalid UTF-8", fmt.Sprintf("Close or EOF: %t", closed), closed)
				if op == ws.OpClose {
					c.send(ws.OpClose, true, nil)
					_, _, err = c.receive()
				}
				if errors.Is(err, io.EOF) || connectionReset(err) {
					end := "EOF"
					if connectionReset(err) {
						end = "TCP reset"
					}
					a.check("R6455-7.1.7-01.01", "Terminate the transport or stream", end, true)
				} else if closed {
					a.block("R6455-7.1.7-01.01", fmt.Sprintf("No stream termination observed (%v)", err))
				}
				return nil
			}
			if err != nil {
				return err
			}
			if op != ws.OpText {
				return fmt.Errorf("no complete text echo")
			}
			a.check("R6455-5.6-01.01", "Valid reconstructed text", fmt.Sprintf("UTF-8 valid: %t", utf8.Valid(data)), utf8.Valid(data))
			if !bytes.Equal(data, []byte(tc.payload)) {
				return fmt.Errorf("echo content changed")
			}
			a.check("R6455-5.4-01.02", "Receive fragmented text", "Complete matching text echo", true)
			if err = c.send(ws.OpClose, true, ws.NewCloseFrameBody(ws.StatusNormalClosure, "")); err != nil {
				return err
			}
			op, _, err = c.receive()
			if err != nil && !errors.Is(err, io.EOF) {
				a.block("R6455-5.5.1-03.01", err.Error())
				return nil
			}
			a.check("R6455-5.5.1-03.01", "Reply with Close", fmt.Sprintf("Close: %t", op == ws.OpClose), op == ws.OpClose)
			if op == ws.OpClose {
				id := "R6455-5.5.1-05.01"
				switch j.Binding.Protocol {
				case "HTTP/2":
					id = "R8441-5-05.01"
				case "HTTP/3":
					id = "R9220-3-04.01"
				}
				var b [1]byte
				n, err := c.Read(b[:])
				if n == 0 && err == io.EOF {
					a.check(id, "End transport or stream after Close", "EOF", true)
				} else {
					a.block(id, fmt.Sprintf("Orderly end not established (%d bytes, %v)", n, err))
				}
			}
			return nil
		})
		if peer != nil {
			peer.Close()
		}
		for n := start; n < len(r.Findings); n++ {
			r.Findings[n].Evidence = append(r.Findings[n].Evidence, autobahnRevision+" case definition "+tc.id)
			r.Findings[n].Case = tc.id
		}
		if err != nil {
			id := "R6455-5.4-01.02"
			if tc.reject {
				id = "R6455-8.1-01.01"
			}
			a.block(id, err.Error())
		}
	}
}
