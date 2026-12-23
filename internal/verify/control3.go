package verify

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
)

type control3 struct {
	qpackCapacity, blockedStreams uint64
	fieldLimit                    *uint64
	connectSetting                *uint64
	secondControl                 bool
	streamErr                     error
	typed                         bool
	goAway                        []uint64
	badGoAway, partialGoAway      bool
	tailErr                       error
	data, headers                 bool
	serverTypes                   serverFrames3
	reserved                      []uint64
	first                         uint64
	hasFirst                      bool
	duplicate                     bool
	invalidPair                   bool
	settingsFrames                int
	partialSettings               bool
	setting                       uint64
	count                         int
	err                           error
}

// RFC 9114 section 6.2.1. The server may open QPACK streams first.
// Identify the control stream by its type, independently of its stream ID.
func observeControl3(ctx context.Context, conn *quic.Conn) *control3 {
	r, stream, err := nextControl3(ctx, conn)
	if err != nil {
		return &control3{err: err}
	}
	deadline, _ := ctx.Deadline()
	c := observeSettings3(r, stream, deadline)
	// RFC 9114 section 6.2.1. Observe additional streams only during
	// this exchange. An idle observation window is a partial pass.
	window, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	_, second, err := nextControl3(window, conn)
	c.secondControl = second != nil
	if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		c.streamErr = err
	}
	return c
}

func nextControl3(ctx context.Context, conn *quic.Conn) (*bufio.Reader, *quic.ReceiveStream, error) {
	deadline, _ := ctx.Deadline()
	for range 16 {
		stream, err := conn.AcceptUniStream(ctx)
		if err != nil {
			return nil, nil, err
		}
		if err = stream.SetReadDeadline(deadline); err != nil {
			return nil, nil, err
		}
		r := bufio.NewReader(stream)
		kind, err := quicvarint.Read(r)
		// RFC 9114 section 6.2. An untyped stream may be closed or reset.
		if _, reset := errors.AsType[*quic.StreamError](err); reset || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if kind == 0 {
			return r, stream, nil
		}
	}
	return nil, nil, errors.New("control stream not identified within 16 streams")
}

// RFC 9114 sections 6.2.1 and 7.1. A different type contradicts the
// rule immediately. A SETTINGS pass requires a complete frame.
func readControl3(r *bufio.Reader) *control3 {
	first, err := quicvarint.Read(r)
	c := &control3{typed: true, first: first, err: err}
	if err == nil && first == 4 {
		var size uint64
		size, c.err = quicvarint.Read(r)
		if c.err == nil {
			c.err = c.settings(r, size)
		}
		c.hasFirst = c.err == nil
	} else {
		c.hasFirst = err == nil
		if err == nil {
			c.serverTypes.record(first)
		}
	}
	return c
}

// RFC 9114 section 7.2.4. Compare decoded identifiers, including
// unknown settings. A partial list cannot establish uniqueness.
func (c *control3) settings(r *bufio.Reader, size uint64) error {
	c.settingsFrames++
	if size > 64<<10 {
		c.partialSettings = true
		return errFrameLimit
	}
	data := make([]byte, size)
	n, err := io.ReadFull(r, data)
	valid := c.settingPairs(data[:n])
	if err != nil {
		c.partialSettings = true
	} else if !valid {
		c.invalidPair = true
	}
	return err
}

func (c *control3) settingPairs(data []byte) bool {
	values := bytes.NewReader(data)
	seen := map[uint64]bool{}
	for values.Len() > 0 {
		id, err := quicvarint.Read(values)
		if err != nil {
			return false
		}
		value, err := quicvarint.Read(values)
		if err != nil {
			return false
		}
		// RFC 9220 section 3 imports RFC 8441 section 3.
		if id == 8 && (c.connectSetting == nil || value > 1) {
			c.connectSetting = &value
		}
		// RFC 9114 section 7.2.4.1. Other unknown identifiers are allowed.
		if id >= 2 && id <= 5 {
			c.reserved = append(c.reserved, id)
		}
		if seen[id] {
			c.duplicate = true
			c.setting = id
			continue
		}
		c.recordLimit(id, value)
		seen[id] = true
		c.count++
	}
	return true
}

func (a audit) controlStream(c *control3) {
	const first = "R9114-6.2.1-01.02"
	const unique = "R9114-7.2.4-03.01"
	a.scenario = "control-stream"
	a.evidence = "HTTP/3 server control stream on the HEAD connection"
	if c.streamErr != nil {
		a.r.gap(a.i, "R9114-6.2.1-01.01", "unobservable", a.scenario+" - "+c.streamErr.Error())
	} else if c.typed {
		a.check("R9114-6.2.1-01.01", "One server control stream", fmt.Sprintf("Second control stream observed: %t", c.secondControl), !c.secondControl)
	}
	a.controlLifetime3(c)
	a.controlTypes3(c)
	if !c.hasFirst {
		a.block(first, c.err.Error())
	} else {
		a.check(first, "SETTINGS as the first frame", fmt.Sprintf("First frame type 0x%x", c.first), c.first == 4)
		if c.settingsFrames == 0 {
			return
		}
		a.controlFrame3("R9114-7.2.4-05.01", "Repeated SETTINGS", c.settingsFrames > 1, c.tailErr)
		if c.invalidPair || !c.partialSettings {
			a.check("R9114-7.2.4-05.03", "Complete SETTINGS identifier/value pairs", fmt.Sprintf("Incomplete pair: %t", c.invalidPair), !c.invalidPair)
		}
	}
	complete := c.hasFirst && !c.invalidPair && !c.partialSettings
	if complete || len(c.reserved) > 0 {
		a.check("R9114-7.2.4.1-02.01", "Omit reserved HTTP/2 settings", fmt.Sprintf("Reserved IDs %v", c.reserved), len(c.reserved) == 0)
	}
	if !complete && !c.duplicate {
		a.block(unique, "SETTINGS list incomplete")
		return
	}
	observed := fmt.Sprintf("%d setting IDs across observed frames", c.count)
	if c.duplicate {
		observed = fmt.Sprintf("Repeated setting ID 0x%x", c.setting)
	}
	a.check(unique, "Each setting ID appears at most once", observed, !c.duplicate)
}

// RFC 9114 sections 5.2 and 7. Read each frame within its declared boundary.
func (c *control3) readControlTail(r *bufio.Reader) error {
	for range 16 {
		// Distinguish an idle observation boundary from a partial frame.
		if _, err := r.Peek(1); errors.Is(err, os.ErrDeadlineExceeded) {
			return nil
		}
		kind, size, err := frameHeader3(r)
		if err != nil {
			return err
		}
		if err = c.consumeControlFrame(r, kind, size); err != nil {
			return err
		}
	}
	return errFrameLimit
}

func (c *control3) consumeControlFrame(r *bufio.Reader, kind, size uint64) error {
	c.serverTypes.record(kind)
	switch kind {
	case 0:
		c.data = true
	case 1:
		c.headers = true
	case 4:
		return c.settings(r, size)
	case 7:
		return c.readGoAway(r, size)
	}
	return skipFrame3(r, size)
}

func (a audit) controlFrame3(rule, name string, present bool, err error) {
	if !present && err != nil {
		a.r.gap(a.i, rule, "unobservable", a.scenario+" - Control stream observation stopped: "+err.Error())
		return
	}
	a.check(rule, "No "+name+" on the control stream", fmt.Sprintf("%s observed: %t", name, present), !present)
}

func observeSettings3(r *bufio.Reader, stream *quic.ReceiveStream, deadline time.Time) *control3 {
	control := readControl3(r)
	if control.err == nil {
		// GOAWAY is optional. Only compare IDs observed during this exchange.
		if end := time.Now().Add(50 * time.Millisecond); end.Before(deadline) {
			_ = stream.SetReadDeadline(end)
		}
		if control.first != 4 {
			size, err := quicvarint.Read(r)
			if err == nil {
				err = control.consumeControlFrame(r, control.first, size)
			}
			if err != nil {
				control.tailErr = err
				return control
			}
		}
		control.tailErr = control.readControlTail(r)
	}
	return control
}

// RFC 9114 sections 7.2.6 and 5.2. The low two bits identify the stream type.
func (a audit) checkGoAway3(ids []uint64) {
	if len(ids) == 0 {
		return
	}
	valid, ordered := true, true
	for i, id := range ids {
		if id%4 != 0 {
			valid = false
		}
		if i > 0 && id > ids[i-1] {
			ordered = false
		}
	}
	a.check("R9114-7.2.6-01.01", "Client-initiated bidirectional stream IDs", fmt.Sprint(ids), valid)
	if len(ids) > 1 {
		a.check("R9114-5.2-06.02", "Non-increasing GOAWAY identifiers", fmt.Sprint(ids), ordered)
	}
}

// RFC 9114 sections 7.1 and 7.2.6. Discard only the declared payload.
func (c *control3) readGoAway(r io.Reader, size uint64) error {
	// RFC 9000 section 16. Even a non-minimal encoding must have
	// one of the four widths signalled by the two high bits.
	if size != 1 && size != 2 && size != 4 && size != 8 {
		c.badGoAway = true
		return skipFrame3(r, size)
	}
	var buf [8]byte
	if n, err := io.ReadFull(r, buf[:size]); err != nil {
		if n > 0 && 1<<(buf[0]>>6) != size {
			c.badGoAway = true
		}
		c.partialGoAway = true
		return err
	}
	id, n, err := quicvarint.Parse(buf[:size])
	if err != nil || uint64(n) != size {
		c.badGoAway = true
	} else {
		c.goAway = append(c.goAway, id)
	}
	return nil
}

// RFC 9114 section 6.2.1. Only a typed stream FIN or peer reset
// demonstrates stream closure. A connection end is separate.
func (a audit) controlLifetime3(c *control3) {
	const id = "R9114-6.2.1-05.01"
	err := c.tailErr
	if c.err != nil {
		err = c.err
	}
	reset, ok := errors.AsType[*quic.StreamError](err)
	switch {
	case c.typed && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || (ok && reset.Remote)):
		a.check(id, "Keep the control stream open", err.Error(), false)
	case err == nil && c.hasFirst && c.first == 4:
		a.check(id, "Keep the control stream open", "Open during observation", true)
	default:
		a.r.gap(a.i, id, "unobservable", a.scenario+" - Could not establish control stream lifetime")
	}
}

// RFC 9114 sections 7.2.1, 7.2.2 and 7.2.5.
func (a audit) controlTypes3(c *control3) {
	if !c.hasFirst {
		return
	}
	c.serverTypes.check(a, c.first == 4 && c.tailErr == nil)
	if v := c.connectSetting; v != nil {
		a.check("R9220-3-01.01", "SETTINGS_ENABLE_CONNECT_PROTOCOL = 0 or 1", strconv.FormatUint(*v, 10), *v <= 1)
	}
	for _, frame := range []struct {
		id, name string
		seen     bool
	}{
		{"R9114-7.2.1-02.01", "DATA", c.data || c.first == 0},
		{"R9114-7.2.2-02.01", "HEADERS", c.headers || c.first == 1},
		{"R9114-7.2.5-02.01", "PUSH_PROMISE", c.serverTypes.pushPromise},
	} {
		if c.first == 4 || frame.seen {
			a.controlFrame3(frame.id, frame.name, frame.seen, c.tailErr)
		}
	}
	a.goAwayPayload3(c)
}

// RFC 9114 section 7.2.6. A partial payload cannot confirm valid syntax.
func (a audit) goAwayPayload3(c *control3) {
	a.checkGoAway3(c.goAway)
	if c.partialGoAway && !c.badGoAway {
		a.r.gap(a.i, "R9114-7.2.6-01.02", "unobservable", a.scenario+" - Incomplete GOAWAY payload")
	} else if c.badGoAway || len(c.goAway) > 0 {
		a.check("R9114-7.2.6-01.02", "One identifier per GOAWAY", fmt.Sprintf("Malformed GOAWAY payload: %t", c.badGoAway), !c.badGoAway)
	}
}

// RFC 9114 section 7.2.4.1. SETTINGS_MAX_FIELD_SECTION_SIZE.
func (c *control3) recordLimit(id, value uint64) {
	switch id {
	case 1:
		c.qpackCapacity = value
	case 6:
		c.fieldLimit = &value
	case 7:
		c.blockedStreams = value
	}
}
