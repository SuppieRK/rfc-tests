package verify

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/SuppieRK/rfc-tests/contracts"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Each exchange has its own QUIC connection. The control bytes include
// the unidirectional stream type, followed by HTTP/3 frames.
type frameCase3 struct {
	name, rule                          string
	control, extra, request, tail       []byte
	closeControl, closeExtra, duplicate bool
	want                                http3.ErrCode
}

const (
	capacityAboveLimit = "capacity-above-limit"
	// RFC 9204 section 6. The HTTP/3 library only names the decompression error.
	encoderError3        http3.ErrCode = 0x201
	decoderError3        http3.ErrCode = 0x202
	reservedSettingRule3               = "R9114-7.2.4.1-01.01"
	reservedFrameRule3                 = "R9114-7.2.8-01.01"
)

// RFC 9204 sections 4.5.1 and 4.5.6. HEADERS with zero dynamic
// references and one literal field. Empty trailers can stop some
// decoders before they reach the following frame.
const trailerFrame3 = "\x01\x08\x00\x00\x23x-t\x01" + "1"

var frameCases3 = []frameCase3{
	// RFC 9114 section 4.1. Only the frame after trailers is out of place.
	{name: "data-after-trailers", rule: "R9114-4.1-01.02", tail: []byte(trailerFrame3 + "\x00\x00"), want: http3.ErrCodeFrameUnexpected},
	{name: "headers-after-trailers", rule: "R9114-4.1-01.03", tail: []byte(trailerFrame3 + trailerFrame3), want: http3.ErrCodeFrameUnexpected},
	// RFC 9114 section 5.2 and RFC 9204 sections 3.1, 4.2, 4.3.2 and 4.4.3.
	{name: "increasing-goaway", rule: "R9114-5.2-06.03", control: []byte{0, 4, 0, 7, 1, 0, 7, 1, 1}, want: http3.ErrCodeIDError},
	{name: "second-encoder", rule: "R9204-4.2-01.01", extra: []byte{2}, duplicate: true, want: http3.ErrCodeStreamCreationError},
	{name: "second-decoder", rule: "R9204-4.2-01.02", extra: []byte{3}, duplicate: true, want: http3.ErrCodeStreamCreationError},
	{name: "invalid-encoder-index", rule: "R9204-3.1-01.02", extra: []byte{2, 0xff, 36, 0}, want: encoderError3},
	{name: "zero-increment", rule: "R9204-4.4.3-01.01", extra: []byte{3, 0}, want: decoderError3},
	// RFC 9204 sections 2.2.3 and 4.5.3. Required Insert Count and Base
	// are zero. The first post-base index therefore references entry zero.
	{name: "dynamic-index-at-count", rule: "R9204-2.2.3-01.01", request: []byte{1, 3, 0, 0, 0x10}, want: http3.ErrCodeQPACKDecompressionFailed},
	// RFC 9204 sections 4.3.1 and 3.2.2. Capacity starts at zero.
	{name: capacityAboveLimit, rule: "R9204-4.3.1-01.01", want: encoderError3},
	{name: "entry-above-capacity", rule: "R9204-3.2.2-01.01", extra: []byte{2, 0x41, 'x', 1, '1'}, want: encoderError3},
	// RFC 9204 sections 4.4.1 and 4.4.3. We advertise no dynamic table.
	{name: "unexpected-section-ack", rule: "R9204-4.4.1-01.01", extra: []byte{3, 0x80}, want: decoderError3},
	{name: "excess-increment", rule: "R9204-4.4.3-01.02", extra: []byte{3, 1}, want: decoderError3},
	// RFC 9204 section 4.2. Each QPACK stream is critical once opened.
	{name: "closed-encoder", rule: "R9204-4.2-02.01", extra: []byte{2}, closeExtra: true, want: http3.ErrCodeClosedCriticalStream},
	{name: "closed-decoder", rule: "R9204-4.2-02.02", extra: []byte{3}, closeExtra: true, want: http3.ErrCodeClosedCriticalStream},
	// RFC 9114 sections 6.2.3 and 9. Reserved identifiers exercise extension handling.
	{name: "unknown-frame", rule: "R9114-9-01.01", request: []byte{0x21, 0}},
	{name: "unknown-setting", rule: "R9114-9-01.02", control: []byte{0, 4, 2, 0x21, 1}},
	{name: "unknown-stream", rule: "R9114-6.2.3-01.01", extra: []byte{0x21, 1}},
	// RFC 9114 sections 4.1 and 7.2, RFC 9204 section 3.1 (static indices end at 98).
	{name: "request-settings", rule: "R9114-7.2.4-04.02", request: []byte{4, 0}, want: http3.ErrCodeFrameUnexpected},
	{name: "client-push-promise", rule: "R9114-7.2.5-01.01", request: []byte{5, 3, 0, 0, 0}, want: http3.ErrCodeFrameUnexpected},
	{name: "request-max-push-id", rule: "R9114-7.2.7-01.01", request: []byte{13, 1, 0}, want: http3.ErrCodeFrameUnexpected},
	{name: "request-cancel-push", rule: "R9114-7.2.3-01.01", request: []byte{3, 1, 0}, want: http3.ErrCodeFrameUnexpected},
	{name: "data-before-headers", rule: "R9114-4.1-01.01", request: []byte{0, 1, 1}, want: http3.ErrCodeFrameUnexpected},
	{name: "invalid-static-index", rule: "R9204-3.1-01.01", request: []byte{1, 4, 0, 0, 0xff, 36}, want: http3.ErrCodeQPACKDecompressionFailed},
	// RFC 9114 sections 7.1 and 7.2.
	{name: "missing-payload", rule: "R9114-7.1-02.01", request: []byte{1, 4, 0, 0, 0xd1}, want: http3.ErrCodeFrameError},
	{name: "extra-payload", rule: "R9114-7.1-02.01", control: []byte{0, 4, 0, 13, 2, 1, 1}, want: http3.ErrCodeFrameError},
	{name: "reserved-setting", rule: reservedSettingRule3, control: []byte{0, 4, 2, 2, 0}, want: http3.ErrCodeSettingsError},
	{name: "reserved-setting-3", rule: reservedSettingRule3, control: []byte{0, 4, 2, 3, 0}, want: http3.ErrCodeSettingsError},
	{name: "reserved-setting-4", rule: reservedSettingRule3, control: []byte{0, 4, 2, 4, 0}, want: http3.ErrCodeSettingsError},
	{name: "reserved-setting-5", rule: reservedSettingRule3, control: []byte{0, 4, 2, 5, 0}, want: http3.ErrCodeSettingsError},
	{name: "reserved-frame-2", rule: reservedFrameRule3, control: []byte{0, 4, 0, 2, 0}, want: http3.ErrCodeFrameUnexpected},
	{name: "reserved-frame-6", rule: reservedFrameRule3, control: []byte{0, 4, 0, 6, 0}, want: http3.ErrCodeFrameUnexpected},
	{name: "reserved-frame-8", rule: reservedFrameRule3, control: []byte{0, 4, 0, 8, 0}, want: http3.ErrCodeFrameUnexpected},
	{name: "reserved-frame-9", rule: reservedFrameRule3, control: []byte{0, 4, 0, 9, 0}, want: http3.ErrCodeFrameUnexpected},
	{name: "decreasing-push-id", rule: "R9114-7.2.7-01.02", control: []byte{0, 4, 0, 13, 1, 1, 13, 1, 0}, want: http3.ErrCodeIDError},
	{name: "cancel-above-limit", rule: "R9114-7.2.3-01.02", control: []byte{0, 4, 0, 13, 1, 0, 3, 1, 1}, want: http3.ErrCodeIDError},
	{name: "cancel-unpromised", rule: "R9114-7.2.3-01.03", control: []byte{0, 4, 0, 13, 1, 1, 3, 1, 0}, want: http3.ErrCodeIDError},
	// RFC 9114 sections 6.2.1 and 6.2.2.
	{name: "duplicate-control", rule: "R9114-6.2.1-03.01", extra: []byte{0, 4, 0}, want: http3.ErrCodeStreamCreationError},
	{name: "client-push-stream", rule: "R9114-6.2.2-01.01", extra: []byte{1, 0}, want: http3.ErrCodeStreamCreationError},
	{name: "closed-control", rule: "R9114-6.2.1-04.01", closeControl: true, want: http3.ErrCodeClosedCriticalStream},
	{name: "missing-settings", rule: "R9114-6.2.1-04.02", control: []byte{0, 0x21, 0}, want: http3.ErrCodeMissingSettings},
	// RFC 9114 sections 7.2.1, 7.2.2 and 7.2.4.
	{name: "second-settings", rule: "R9114-7.2.4-04.01", control: []byte{0, 4, 0, 4, 0}, want: http3.ErrCodeFrameUnexpected},
	{name: "control-data", rule: "R9114-7.2.1-01.01", control: []byte{0, 4, 0, 0, 1, 1}, want: http3.ErrCodeFrameUnexpected},
	{name: "control-headers", rule: "R9114-7.2.2-01.01", control: []byte{0, 4, 0, 1, 2, 0, 0}, want: http3.ErrCodeFrameUnexpected},
}

func (r *Report) checkFrameErrors3(ctx context.Context, o Options, i int, j contracts.Job) {
	for _, tc := range frameCases3 {
		if tc.control == nil {
			tc.control = []byte{0, 4, 0}
		}
		a := audit{r, i, tc.name, "HTTP/3 " + tc.name}
		a.checkFrameError3(ctx, o, j, tc)
	}
}

func (a audit) checkFrameError3(ctx context.Context, o Options, j contracts.Job, tc frameCase3) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	c, err := o.dialHTTP3(ctx, j)
	if err != nil {
		a.block(tc.rule, err.Error())
		return
	}
	defer func() { _ = c.CloseWithError(0x100, "") }()

	req, err := request(ctx, j.Binding, "GET", j.Fixture.Path)
	if err != nil {
		a.block(tc.rule, err.Error())
		return
	}
	var buf bytes.Buffer
	buf.Write(tc.request)
	if tc.request == nil || tc.want == 0 || tc.want == http3.ErrCodeFrameUnexpected {
		if err = writeRequest3(&buf, requestFields(req)); err != nil {
			a.block(tc.rule, err.Error())
			return
		}
	}
	buf.Write(tc.tail)
	if err = tc.send(ctx, c); errors.Is(err, errUnknownCapacity) {
		a.uncertain(tc.rule, err.Error())
		return
	} else if err != nil {
		a.block(tc.rule, "Probe was not submitted: "+err.Error())
		return
	}
	a.evidence = fmt.Sprintf("HTTP/3 control %x, extra stream %x, request prefix %x, tail %x, duplicate %t, control FIN %t, extra FIN %t", tc.control, tc.extra, tc.request, tc.tail, tc.duplicate, tc.closeControl, tc.closeExtra)
	a.observeFrame3(ctx, c, tc, buf.Bytes())
}

func (a audit) observeFrame3(ctx context.Context, c *quic.Conn, tc frameCase3, data []byte) {
	wait, stop := context.WithTimeout(ctx, 150*time.Millisecond)
	defer stop()
	sendCtx := ctx
	if tc.request == nil && tc.tail == nil {
		sendCtx = wait
	}
	stream, err := tc.sendRequest(sendCtx, c, data)
	if err != nil && (tc.request != nil || tc.tail != nil) {
		a.block(tc.rule, "Request was not submitted: "+err.Error())
		return
	}
	status := 0
	var readErr error
	if err == nil {
		deadline, _ := wait.Deadline()
		if stream.SetReadDeadline(deadline) == nil {
			x, e := readResponse3(bufio.NewReader(stream), 0, true)
			status, readErr = x.status, e
		}
	}
	// RFC 9114 section 4.1. Allow a connection error to overtake an
	// early response. Different QUIC streams have no relative ordering.
	select {
	case <-c.Context().Done():
	case <-wait.Done():
	}
	if cause := context.Cause(c.Context()); cause != nil {
		a.frameCode3(tc, cause)
	} else if ctx.Err() != nil {
		a.block(tc.rule, ctx.Err().Error())
	} else if reset, ok := errors.AsType[*quic.StreamError](readErr); ok && reset.Remote && tc.requiresConnection(http3.ErrCode(reset.ErrorCode)) {
		a.check(tc.rule, "Connection error", "Only a stream reset with "+frameCodeName3(http3.ErrCode(reset.ErrorCode)), false)
	} else {
		a.frameStatus3(tc, status)
	}
}

// RFC 9114 section 8. Only a related reset on the affected request
// counts. These cases use small, representable values, so RFC 9204
// section 7.4's exception for decoding limits does not apply.
func (tc frameCase3) requiresConnection(code http3.ErrCode) bool {
	return tc.want != 0 && (tc.request != nil || tc.tail != nil) &&
		(code == tc.want || code == http3.ErrCodeGeneralProtocolError || code == http3.ErrCodeInternalError)
}

func (a audit) frameStatus3(tc frameCase3, status int) {
	if status < 200 || status >= 300 {
		a.r.gap(a.i, tc.rule, "unobservable", a.scenario+" - No connection error or successful response observed")
		return
	}
	// RFC 9114 sections 6.2.3 and 9. A successful GET cannot establish
	// how the peer processed an extension on another QUIC stream.
	if tc.want == 0 && tc.request == nil {
		a.r.gap(a.i, tc.rule, "unobservable", fmt.Sprintf("%s - GET returned %d on an independent stream", a.scenario, status))
		return
	}
	if tc.want == 0 {
		a.check(tc.rule, "Ignore the extension", fmt.Sprintf("GET returned %d", status), true)
		return
	}
	want := "Connection error " + frameCodeName3(tc.want) + " or H3_GENERAL_PROTOCOL_ERROR"
	if tc.tail != nil {
		a.recommend(tc.rule, want, fmt.Sprintf("GET returned %d, possibly before the trailers arrived", status), false)
		return
	}
	if tc.request == nil {
		a.recommend(tc.rule, want, fmt.Sprintf("GET on another stream returned %d. Processing order is unknown.", status), false)
		return
	}
	a.check(tc.rule, want, fmt.Sprintf("HTTP %d on the affected request stream", status), false)
}

func (a audit) frameCode3(tc frameCase3, err error) {
	if e, ok := errors.AsType[*quic.ApplicationError](err); ok && e.Remote {
		code := http3.ErrCode(e.ErrorCode)
		if tc.want == 0 {
			a.extensionCode3(tc, code)
			return
		}
		// RFC 9114 section 8. Ignore unknown or out-of-context codes.
		if code != tc.want && code != http3.ErrCodeGeneralProtocolError && code != http3.ErrCodeInternalError {
			a.r.gap(a.i, tc.rule, "unobservable", a.scenario+" - "+code.String())
			return
		}
		a.errorCode3(tc.rule, frameCodeName3(tc.want), frameCodeName3(code))
		return
	}
	a.block(tc.rule, err.Error())
}

var errUnknownCapacity = errors.New("no usable QPACK capacity in peer SETTINGS")

// RFC 9204 section 4.3.1. Use the limit on this connection, including
// the default of zero when the peer omits the setting.
func aboveCapacity3(ctx context.Context, c *quic.Conn) ([]byte, error) {
	wait, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	reader, _, err := nextControl3(wait, c)
	if err != nil {
		return nil, errUnknownCapacity
	}
	settings := readControl3(reader)
	if settings.err != nil || settings.first != 4 || settings.invalidPair || settings.duplicate {
		return nil, errUnknownCapacity
	}
	size := settings.qpackCapacity + 1
	if size < 31 {
		return []byte{2, 0x20 | byte(size)}, nil
	}
	return binary.AppendUvarint([]byte{2, 0x3f}, size-31), nil
}

func (tc *frameCase3) send(ctx context.Context, c *quic.Conn) error {
	control, err := c.OpenUniStreamSync(ctx)
	if err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	if err = control.SetWriteDeadline(deadline); err != nil {
		return err
	}
	if _, err = control.Write(tc.control); err != nil {
		return err
	}
	if tc.closeControl {
		return control.Close()
	}
	if tc.name == capacityAboveLimit {
		tc.extra, err = aboveCapacity3(ctx, c)
		if err != nil {
			return err
		}
	}
	if tc.extra == nil {
		return nil
	}
	if tc.duplicate {
		if err = tc.sendExtra(ctx, c, deadline); err != nil {
			return err
		}
	}
	return tc.sendExtra(ctx, c, deadline)
}

func (tc frameCase3) sendExtra(ctx context.Context, c *quic.Conn, deadline time.Time) error {
	extra, err := c.OpenUniStreamSync(ctx)
	if err != nil {
		return err
	}
	if err = extra.SetWriteDeadline(deadline); err != nil {
		return err
	}
	_, err = extra.Write(tc.extra)
	if err == nil && tc.closeExtra {
		return extra.Close()
	}
	return err
}

func (tc frameCase3) sendRequest(ctx context.Context, c *quic.Conn, data []byte) (*quic.Stream, error) {
	stream, err := c.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	if err = stream.SetWriteDeadline(deadline); err != nil {
		return nil, err
	}
	if _, err = stream.Write(data); err != nil {
		return nil, err
	}
	// Only a truncated frame needs FIN to trigger the error (RFC 9114 section 7.1).
	err = stream.Close()
	if tc.want == http3.ErrCodeFrameError {
		return stream, err
	}
	return stream, nil
}

func (a audit) extensionCode3(tc frameCase3, code http3.ErrCode) {
	switch code {
	case http3.ErrCodeGeneralProtocolError, http3.ErrCodeFrameUnexpected, http3.ErrCodeStreamCreationError, http3.ErrCodeSettingsError:
		a.check(tc.rule, "Ignore the extension", code.String(), false)
	default:
		a.r.gap(a.i, tc.rule, "unobservable", a.scenario+" - "+code.String())
	}
}

func frameCodeName3(code http3.ErrCode) string {
	switch code {
	case encoderError3:
		return "QPACK_ENCODER_STREAM_ERROR"
	case decoderError3:
		return "QPACK_DECODER_STREAM_ERROR"
	default:
		return code.String()
	}
}
