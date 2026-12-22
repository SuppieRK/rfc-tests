package verify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/SuppieRK/rfc-tests/contracts"
)

// RFC 9113 sections 3.4 and 8.1. Each exchange uses one fresh stream.
// For extended CONNECT, use runs while the negotiated stream is open.
func (o Options) frames2(ctx context.Context, j contracts.Job, method string, use func(socket) error) (exchange, error) {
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
	req, err := request(ctx, j.Binding, method, j.Fixture.Path)
	if err != nil {
		return exchange{}, err
	}
	f := http2.NewFramer(c, c)
	f.SetMaxReadFrameSize(16384)
	decoder := hpack.NewDecoder(4096, nil)
	decoder.SetMaxStringLength(64 << 10)
	if _, err = io.WriteString(c, http2.ClientPreface); err != nil {
		return exchange{}, err
	}
	if err = f.WriteSettings(http2.Setting{ID: http2.SettingEnablePush, Val: 0}); err != nil {
		return exchange{}, err
	}
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	fields := requestFields(req)
	connect := use != nil
	if connect {
		fields = append([]wireField{{":protocol", "websocket"}}, fields...)
		fields = append(fields, wireField{"sec-websocket-version", "13"})
	}
	for _, field := range fields {
		if err = enc.WriteField(hpack.HeaderField{Name: field.name, Value: field.value}); err != nil {
			return exchange{}, err
		}
	}
	headers := http2.HeadersFrameParam{StreamID: 1, BlockFragment: buf.Bytes(), EndHeaders: true, EndStream: !connect}
	sent := false
	if !connect {
		if err = f.WriteHeaders(headers); err != nil {
			return exchange{}, err
		}
		sent = true
	}
	x := exchange{protocol: "HTTP/2"}
	limit := contentLimit(j, method)

	for n := 0; n < 128; n++ {
		frame, err := readFrame(f)
		if err != nil {
			// A cleartext HTTP/1 response wraps this error and is not an HTTP/2 frame.
			x.oversized = err == http2.ErrFrameTooLarge
			return x, err
		}
		if n == 0 {
			x.firstFrame = frame.Header().Type.String()
			settings, ok := frame.(*http2.SettingsFrame)
			if !ok {
				return x, fmt.Errorf("no initial SETTINGS")
			}
			if settings.IsAck() {
				x.firstFrame = "SETTINGS ACK"
				return x, fmt.Errorf("initial SETTINGS was an ACK")
			}
		}
		switch v := frame.(type) {
		case *http2.SettingsFrame:
			if v.IsAck() {
				x.ack = true
			}
			// RFC 8441 section 3. Wait for explicit peer support.
			if !sent {
				if val, ok := v.Value(http2.SettingEnableConnectProtocol); ok && val == 1 {
					if err = f.WriteHeaders(headers); err != nil {
						return x, err
					}
					sent = true
				}
			}
		case *http2.HeadersFrame:
			if !sent || v.StreamID != 1 {
				return x, fmt.Errorf("response on unrelated stream")
			}
			ended := v.StreamEnded()
			block := bytes.Clone(v.HeaderBlockFragment())
			for more := !v.HeadersEnded(); more; {
				next, err := f.ReadFrame()
				if err != nil {
					x.oversized = errors.Is(err, http2.ErrFrameTooLarge)
					return x, err
				}
				part, ok := next.(*http2.ContinuationFrame)
				if !ok || part.StreamID != 1 || len(block)+len(part.HeaderBlockFragment()) > 64<<10 || n >= 127 {
					return x, fmt.Errorf("incomplete or oversized header section")
				}
				n++
				block = append(block, part.HeaderBlockFragment()...)
				more = !part.HeadersEnded()
			}
			var fields []wireField
			size := 0
			decoder.SetEmitFunc(func(h hpack.HeaderField) {
				size += len(h.Name) + len(h.Value) + 32
				if size <= 64<<10 {
					fields = append(fields, wireField{h.Name, h.Value})
				}
			})
			if _, err = decoder.Write(block); err != nil {
				return x, err
			}
			if err = decoder.Close(); err != nil {
				return x, err
			}
			if size > 64<<10 {
				return x, fmt.Errorf("decoded header limit reached")
			}
			if err = x.addSection(fields); err != nil {
				return x, err
			}
			if ended && x.status == 0 {
				return x, fmt.Errorf("response ended before final status")
			}
			if connect && x.status != 0 {
				if x.status/100 != 2 {
					return x, fmt.Errorf("extended CONNECT did not open a stream (status %d)", x.status)
				}
				stream := &webSocketStream{frames: f, ended: ended}
				return x, use(socket{Reader: stream, Writer: stream, status: x.status, fields: x.fields})
			}
			if ended {
				return x, nil
			}
		case *http2.DataFrame:
			if v.StreamID != 1 || x.status == 0 {
				return x, fmt.Errorf("unattributed DATA")
			}
			data := v.Data()
			x.data = append(x.data, data[:min(len(data), limit+1-len(x.data))]...)
			if len(x.data) > limit || v.StreamEnded() {
				return x, nil
			}
			if v.Length > 0 {
				if err = f.WriteWindowUpdate(0, v.Length); err != nil {
					return x, err
				}
				if err = f.WriteWindowUpdate(1, v.Length); err != nil {
					return x, err
				}
			}
		case *http2.RSTStreamFrame:
			return x, fmt.Errorf("response stream reset: %s", v.ErrCode)
		case *http2.GoAwayFrame:
			if v.LastStreamID < 1 {
				return x, fmt.Errorf("response stream excluded by GOAWAY")
			}
		}
	}
	return x, fmt.Errorf("frame observation limit reached")
}

// RFC 9113 sections 6.5 and 6.7. Acknowledge connection-level control
// frames both before and after the extended CONNECT response.
func readFrame(f *http2.Framer) (http2.Frame, error) {
	frame, err := f.ReadFrame()
	if err != nil {
		return nil, err
	}
	switch v := frame.(type) {
	case *http2.SettingsFrame:
		if !v.IsAck() {
			err = f.WriteSettingsAck()
		}
	case *http2.PingFrame:
		if !v.IsAck() {
			err = f.WritePing(true, v.Data)
		}
	}
	return frame, err
}

// RFC 8441 section 5. WebSocket bytes can span multiple HTTP/2 DATA frames.
// Only END_STREAM is an orderly end. Losing the connection is inconclusive.
type webSocketStream struct {
	frames  *http2.Framer
	pending []byte
	ended   bool
}

func (s *webSocketStream) Read(p []byte) (int, error) {
	for len(s.pending) == 0 {
		if s.ended {
			return 0, io.EOF
		}
		frame, err := readFrame(s.frames)
		if errors.Is(err, io.EOF) {
			return 0, io.ErrUnexpectedEOF
		}
		if err != nil {
			return 0, err
		}
		switch v := frame.(type) {
		case *http2.DataFrame:
			if v.StreamID != 1 {
				return 0, fmt.Errorf("DATA on unrelated stream")
			}
			s.pending, s.ended = v.Data(), v.StreamEnded()
		case *http2.RSTStreamFrame:
			if v.StreamID != 1 {
				return 0, fmt.Errorf("reset on unrelated stream")
			}
			return 0, http2.StreamError{StreamID: v.StreamID, Code: v.ErrCode}
		}
	}
	n := copy(p, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}

func (s *webSocketStream) Write(p []byte) (int, error) {
	if s.ended {
		return 0, io.ErrClosedPipe
	}
	if err := s.frames.WriteData(1, false, p); err != nil {
		return 0, err
	}
	return len(p), nil
}
