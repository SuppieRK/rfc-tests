package verify

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/SuppieRK/rfc-tests/contracts"
)

// RFC 9113 sections 3.4 and 8.1. Observe the actual end of the HEAD
// stream. A high-level HTTP client can expose an empty Body before END_STREAM.
func (o Options) head2(ctx context.Context, j contracts.Job, a audit) (exchange, error) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	c, err := o.connect(ctx, j.Binding)
	if err != nil {
		return exchange{}, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err = c.SetDeadline(deadline); err != nil {
		return exchange{}, err
	}
	req, err := request(ctx, j.Binding, "HEAD", j.Fixture.Path)
	if err != nil {
		return exchange{}, err
	}
	f := http2.NewFramer(c, c)
	f.SetMaxReadFrameSize(16384)
	f.MaxHeaderListSize = 64 << 10
	f.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if _, err = io.WriteString(c, http2.ClientPreface); err != nil {
		return exchange{}, err
	}
	if err = f.WriteSettings(http2.Setting{ID: http2.SettingEnablePush, Val: 0}); err != nil {
		return exchange{}, err
	}
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	for _, field := range []hpack.HeaderField{
		{Name: ":method", Value: "HEAD"}, {Name: ":scheme", Value: req.URL.Scheme},
		{Name: ":authority", Value: j.Binding.Authority}, {Name: ":path", Value: req.URL.RequestURI()},
		{Name: "accept-encoding", Value: "identity"},
		{Name: "user-agent", Value: req.UserAgent()},
	} {
		if err = enc.WriteField(field); err != nil {
			return exchange{}, err
		}
	}
	if err = f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: buf.Bytes(), EndHeaders: true, EndStream: true}); err != nil {
		return exchange{}, err
	}
	x := exchange{protocol: "HTTP/2", fields: make(http.Header)}
	for n := 0; n < 128; n++ {
		frame, err := f.ReadFrame()
		if err != nil {
			return x, err
		}
		if n == 0 {
			settings, ok := frame.(*http2.SettingsFrame)
			valid := ok && !settings.IsAck()
			a.check("R9113-3.4-02.01", "SETTINGS as the server preface", frame.Header().Type.String(), valid)
			if !valid {
				return x, fmt.Errorf("no initial SETTINGS")
			}
		}
		switch v := frame.(type) {
		case *http2.SettingsFrame:
			if v.IsAck() {
				a.check("R9113-3.4-02.02", "Acknowledge the client preface SETTINGS", "SETTINGS ACK", true)
			} else if err = f.WriteSettingsAck(); err != nil {
				return x, err
			}
		case *http2.PingFrame:
			if !v.IsAck() {
				if err = f.WritePing(true, v.Data); err != nil {
					return x, err
				}
			}
		case *http2.MetaHeadersFrame:
			if v.StreamID != 1 || v.Truncated {
				return x, fmt.Errorf("no attributable complete HEAD headers")
			}
			if x.status == 0 {
				code, err := strconv.Atoi(v.PseudoValue("status"))
				if err != nil || code < 100 || code > 599 {
					return x, fmt.Errorf("missing valid :status")
				}
				if code < 200 {
					continue
				}
				x.status = code
				for _, field := range v.RegularFields() {
					x.fields.Add(field.Name, field.Value)
				}
			}
			if v.StreamEnded() {
				return x, nil
			}
		case *http2.DataFrame:
			if v.StreamID != 1 || x.status == 0 {
				return x, fmt.Errorf("unattributed DATA")
			}
			if len(v.Data()) > 0 {
				x.data = []byte{v.Data()[0]}
				return x, nil
			}
			if v.StreamEnded() {
				return x, nil
			}
		case *http2.RSTStreamFrame:
			return x, fmt.Errorf("HEAD stream reset: %s", v.ErrCode)
		case *http2.GoAwayFrame:
			if v.LastStreamID < 1 {
				return x, fmt.Errorf("HEAD stream excluded by GOAWAY")
			}
		}
	}
	return x, fmt.Errorf("frame observation limit reached")
}
