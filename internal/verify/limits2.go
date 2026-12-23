package verify

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"

	"github.com/SuppieRK/rfc-tests/contracts"
	"golang.org/x/net/http2"
)

const (
	windowRule2 = "R9113-5.2.1-01.01"
	exemptRule2 = "R9113-6.9-01.01"
	tableRule2  = "R7541-4.2-01.01"
)

// RFC 9113 sections 4.3.1, 5.2.1 and 6.9. Only one request, with no
// WINDOW_UPDATE. The peer must apply the advertised limits before replying.
func (r *Report) checkLimits2(ctx context.Context, o Options, i int, j contracts.Job) {
	a := audit{r, i, "one-byte-window", "GET with stream credit 1 and HPACK capacity 0"}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	c, release, err := o.open(ctx, j)
	if err != nil {
		a.block(windowRule2, err.Error())
		return
	}
	defer release()
	f, err := startHTTP2(c, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1}, http2.Setting{ID: http2.SettingHeaderTableSize, Val: 0})
	if err != nil {
		a.block(windowRule2, err.Error())
		return
	}
	x := response2{frames: f}
	p := x.ping2(false)
	if p.err != nil || p.sent != p.received {
		a.block(windowRule2, "No matching PING before GET")
		return
	}
	req, err := request(ctx, j.Binding, "GET", j.Fixture.Path)
	if err != nil {
		a.block(windowRule2, err.Error())
		return
	}
	h, err := requestHeaders2(requestFields(req), false)
	if err == nil {
		err = f.WriteHeaders(h)
	}
	if err != nil {
		a.block(windowRule2, err.Error())
		return
	}
	a.windowReply2(&x)
}

func (a audit) windowReply2(x *response2) {
	var nonce [8]byte
	rand.Read(nonce[:])
	var used uint32
	headers := false
	for range 128 {
		frame, err := x.nextFrame()
		if err != nil {
			a.windowReadError(err)
			return
		}
		switch v := frame.(type) {
		case *http2.HeadersFrame:
			if !headers && v.StreamID == 1 {
				a.headerLimit2(x, v)
				headers = true
			}
		case *http2.DataFrame:
			if a.checkCredit2(x, v, &used, nonce) {
				return
			}
		default:
			if a.windowEnd2(frame, used, nonce) {
				return
			}
		}
	}
	a.block(windowRule2, errFrameLimit.Error())
}

// RFC 9113 section 6.9. DATA padding consumes credit too.
func (a audit) checkCredit2(x *response2, frame *http2.DataFrame, used *uint32, nonce [8]byte) bool {
	if frame.StreamID != 1 || frame.Length == 0 {
		return false
	}
	*used += frame.Length
	if *used > 1 {
		a.check(windowRule2, "At most one DATA octet", fmt.Sprintf("%d octets", *used), false)
		return true
	}
	_ = x.frames.WritePing(false, nonce)
	return false
}

func (a audit) windowReadError(err error) {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		a.block(windowRule2, err.Error())
		return
	}
	a.r.gap(a.i, windowRule2, "unobservable", a.scenario+" - "+err.Error())
}

// RFC 7541 section 4.2. The smallest permitted table size is zero.
func (a audit) headerLimit2(x *response2, h *http2.HeadersFrame) {
	block, err := x.headerBlock(h)
	if err == nil && x.ack {
		a.check(tableRule2, "First HPACK instruction sets size to zero", fmt.Sprintf("First octet %x", block[:min(1, len(block))]), len(block) > 0 && block[0] == 0x20)
	}
}

// RFC 9113 section 6.9. PING consumes no stream credit.
func (a audit) windowEnd2(frame http2.Frame, used uint32, nonce [8]byte) bool {
	switch v := frame.(type) {
	case *http2.PingFrame:
		if used == 1 && v.IsAck() && v.Data == nonce {
			a.check(windowRule2, "At most one DATA octet", "One octet through PING ACK", true)
			a.check(exemptRule2, "Process PING without stream credit", "Matching ACK", true)
			return true
		}
	case *http2.GoAwayFrame:
		if used == 1 && v.ErrCode == http2.ErrCodeFlowControl {
			a.check(exemptRule2, "Process PING without stream credit", "GOAWAY FLOW_CONTROL_ERROR", false)
		}
		return true
	case *http2.RSTStreamFrame:
		return true
	}
	return false
}
