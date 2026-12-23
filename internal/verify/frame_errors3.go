package verify

import (
	"context"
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
	name, rule              string
	control, extra, request []byte
	closeControl            bool
	want                    http3.ErrCode
}

const (
	reservedSettingRule3 = "R9114-7.2.4.1-01.01"
	reservedFrameRule3   = "R9114-7.2.8-01.01"
)

var frameCases3 = []frameCase3{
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
		a := audit{r, i, tc.name, fmt.Sprintf("HTTP/3 control %x, extra stream %x, request %x, control FIN %t", tc.control, tc.extra, tc.request, tc.closeControl)}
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
	// A peer error during setup cannot be attributed to an unsent frame.
	if err = tc.send(ctx, c); err != nil {
		a.block(tc.rule, "Probe was not submitted: "+err.Error())
		return
	}
	// QUIC streams are unordered. Activity on a second stream cannot
	// prove acceptance. Silence gives no verdict on a connection code.
	select {
	case <-c.Context().Done():
		err = context.Cause(c.Context())
	case <-ctx.Done():
		err = ctx.Err()
	case <-time.After(150 * time.Millisecond):
		a.r.gap(a.i, tc.rule, "unobservable", a.scenario+" - No connection error observed")
		return
	}
	a.frameCode3(tc, err)
}

func (a audit) frameCode3(tc frameCase3, err error) {
	if e, ok := errors.AsType[*quic.ApplicationError](err); ok && e.Remote {
		code := http3.ErrCode(e.ErrorCode)
		// RFC 9114 section 8. Ignore unknown or out-of-context codes.
		if code != tc.want && code != http3.ErrCodeGeneralProtocolError && code != http3.ErrCodeInternalError {
			a.r.gap(a.i, tc.rule, "unobservable", a.scenario+" - "+code.String())
			return
		}
		a.errorCode3(tc.rule, tc.want.String(), code.String())
		return
	}
	a.block(tc.rule, err.Error())
}

func (tc frameCase3) send(ctx context.Context, c *quic.Conn) error {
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
	if tc.extra != nil {
		extra, err := c.OpenUniStreamSync(ctx)
		if err != nil {
			return err
		}
		if err = extra.SetWriteDeadline(deadline); err != nil {
			return err
		}
		_, err = extra.Write(tc.extra)
		return err
	}
	if tc.request == nil {
		return nil
	}
	return tc.sendRequest(ctx, c, deadline)
}

func (tc frameCase3) sendRequest(ctx context.Context, c *quic.Conn, deadline time.Time) error {
	stream, err := c.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	if err = stream.SetWriteDeadline(deadline); err != nil {
		return err
	}
	if _, err = stream.Write(tc.request); err != nil {
		return err
	}
	// Only a truncated frame needs FIN to trigger the error (RFC 9114 section 7.1).
	err = stream.Close()
	if tc.want == http3.ErrCodeFrameError {
		return err
	}
	return nil
}
