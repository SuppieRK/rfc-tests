package verify

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
)

type control3 struct {
	goAway           []uint64
	reserved         []uint64
	first            uint64
	hasFirst         bool
	duplicate        bool
	repeatedSettings bool
	setting          uint64
	count            int
	err              error
}

// RFC 9114 section 6.2.1. The server may open QPACK streams first.
// Identify the control stream by its type, independently of its stream ID.
func observeControl3(ctx context.Context, conn *quic.Conn) *control3 {
	deadline, _ := ctx.Deadline()
	for range 16 {
		stream, err := conn.AcceptUniStream(ctx)
		if err != nil {
			return &control3{err: err}
		}
		if err = stream.SetReadDeadline(deadline); err != nil {
			return &control3{err: err}
		}
		r := bufio.NewReader(stream)
		kind, err := quicvarint.Read(r)
		// RFC 9114 section 6.2. An untyped stream may be closed or reset.
		if _, reset := errors.AsType[*quic.StreamError](err); reset || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			continue
		}
		if err != nil {
			return &control3{err: err}
		}
		if kind == 0 {
			return observeSettings3(r, stream, deadline)
		}
	}
	return &control3{err: errors.New("control stream not identified within 16 streams")}
}

// RFC 9114 sections 6.2.1 and 7.1. A different type contradicts the
// rule immediately. A SETTINGS pass requires a complete frame.
func readControl3(r *bufio.Reader) *control3 {
	first, err := quicvarint.Read(r)
	c := &control3{first: first, err: err}
	if err == nil && first == 4 {
		c.err = c.settings(r)
	} else {
		c.hasFirst = err == nil
	}
	return c
}

// RFC 9114 section 7.2.4. Compare decoded identifiers, including
// unknown settings. A partial list cannot establish uniqueness.
func (c *control3) settings(r *bufio.Reader) error {
	size, err := quicvarint.Read(r)
	if err != nil {
		return err
	}
	if size > 64<<10 {
		return errFrameLimit
	}
	data := make([]byte, size)
	if _, err = io.ReadFull(r, data); err != nil {
		return err
	}
	c.hasFirst = true
	values := bytes.NewReader(data)
	seen := map[uint64]bool{}
	for values.Len() > 0 {
		id, err := quicvarint.Read(values)
		if err != nil {
			return err
		}
		if _, err = quicvarint.Read(values); err != nil {
			return err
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
		seen[id] = true
		c.count++
	}
	return nil
}

func (a audit) controlStream(c *control3) {
	const first = "R9114-6.2.1-01.02"
	const unique = "R9114-7.2.4-03.01"
	a.scenario = "control-stream"
	a.evidence = "HTTP/3 server control stream on the HEAD connection"
	a.checkGoAway3(c.goAway)
	if !c.hasFirst {
		a.block(first, c.err.Error())
		a.block(unique, "No initial SETTINGS available")
		return
	}
	a.check(first, "SETTINGS as the first frame", fmt.Sprintf("First frame type 0x%x", c.first), c.first == 4)
	if c.first != 4 {
		return
	}
	if c.err != nil {
		a.block(unique, "Incomplete SETTINGS: "+c.err.Error())
		return
	}
	a.check("R9114-7.2.4.1-02.01", "Omit reserved HTTP/2 settings", fmt.Sprintf("Reserved IDs %v", c.reserved), len(c.reserved) == 0)
	a.check("R9114-7.2.4-05.01", "Only the initial SETTINGS", fmt.Sprintf("Repeated SETTINGS observed: %t", c.repeatedSettings), !c.repeatedSettings)
	observed := fmt.Sprintf("%d distinct setting IDs", c.count)
	if c.duplicate {
		observed = fmt.Sprintf("Repeated setting ID 0x%x", c.setting)
	}
	a.check(unique, "Each setting ID appears at most once", observed, !c.duplicate)
}

// RFC 9114 sections 5.2 and 7.2.6. Ignore unrelated frames and
// compare only complete single-varint identifiers.
func (c *control3) readControlTail(r *bufio.Reader) {
	for range 16 {
		kind, size, err := frameHeader3(r)
		if err != nil {
			return
		}
		// RFC 9114 section 7.2.4. SETTINGS cannot recur.
		if kind == 4 {
			c.repeatedSettings = true
		}
		if kind != 7 {
			if skipFrame3(r, size) != nil {
				return
			}
			continue
		}
		id, ok := goAwayID(r, size)
		if !ok {
			return
		}
		c.goAway = append(c.goAway, id)
	}
}

func observeSettings3(r *bufio.Reader, stream *quic.ReceiveStream, deadline time.Time) *control3 {
	control := readControl3(r)
	if control.err == nil && control.first == 4 {
		// GOAWAY is optional. Only compare IDs observed during this exchange.
		if end := time.Now().Add(50 * time.Millisecond); end.Before(deadline) {
			_ = stream.SetReadDeadline(end)
		}
		control.readControlTail(r)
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

func goAwayID(r *bufio.Reader, size uint64) (uint64, bool) {
	if size > 8 {
		return 0, false
	}
	var buf [8]byte
	if _, err := io.ReadFull(r, buf[:size]); err != nil {
		return 0, false
	}
	id, n, err := quicvarint.Parse(buf[:size])
	if err != nil || uint64(n) != size {
		return 0, false
	}
	return id, true
}
