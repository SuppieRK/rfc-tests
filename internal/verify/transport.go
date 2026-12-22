package verify

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"

	"github.com/SuppieRK/rfc-tests/contracts"
)

// An exchange keeps response headers separate from a body read error. In
// particular, an EventSource opening is observable even if the stream is cut.
type exchange struct {
	firstFrame     string
	ack, oversized bool
	sections       []fieldSection
	status         int
	protocol       string
	fields         http.Header
	data           []byte
	readErr        error
	prefixStop     bool
	readEnds       []int
}

func (x exchange) eventOpening() bool {
	values := x.fields.Values("Content-Type")
	if x.status != 200 || len(values) != 1 {
		return false
	}
	typ, _, err := mime.ParseMediaType(values[0])
	return err == nil && typ == "text/event-stream"
}

func request(ctx context.Context, b contracts.Binding, method, path string) (*http.Request, error) {
	u, err := url.ParseRequestURI(path)
	if err != nil {
		return nil, err
	}
	u.Scheme = "http"
	if b.Transport != "tcp" {
		u.Scheme = "https"
	}
	u.Host = b.Authority
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "rfc-tests")
	return req, nil
}

// Dial only the supplied container, independently of HTTP authority and SNI.
func (o Options) transport(b contracts.Binding) (http.RoundTripper, func(), error) {
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) { return o.connect(ctx, b) }
	switch b.Protocol {
	case "HTTP/3":
		cfg, err := o.clientTLS(b)
		if err != nil {
			return nil, nil, err
		}
		// RFC 9114 section 3.2. Direct QUIC v1, no discovery or TCP fallback.
		tr := &http3.Transport{TLSClientConfig: cfg, QUICConfig: &quic.Config{Versions: []quic.Version{quic.Version1}},
			DisableCompression: true, MaxResponseHeaderBytes: 64 << 10,
			Dial: func(ctx context.Context, _ string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
				c, err := quic.DialAddr(ctx, b.Destination, tc, qc)
				if err != nil {
					return nil, err
				}
				state := c.ConnectionState()
				if state.TLS.NegotiatedProtocol != "h3" || state.Version != quic.Version1 {
					c.CloseWithError(0, "unexpected protocol")
					return nil, fmt.Errorf("expected h3 over QUIC v1")
				}
				return c, nil
			}}
		return tr, func() { tr.Close() }, nil
	case "HTTP/2":
		tr := &http2.Transport{DisableCompression: true, AllowHTTP: b.Transport == "tcp", MaxHeaderListSize: 64 << 10,
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				return dial(ctx, network, addr)
			}}
		return tr, tr.CloseIdleConnections, nil
	case "HTTP/1.1":
		tr := &http.Transport{DialContext: dial, DialTLSContext: dial, DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10}
		return tr, tr.CloseIdleConnections, nil
	default:
		return nil, nil, fmt.Errorf("no transport for %s", b.Protocol)
	}
}

func (o Options) fetch(ctx context.Context, j contracts.Job, method string, limit int64) (exchange, error) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	req, err := request(ctx, j.Binding, method, j.Fixture.Path)
	if err != nil {
		return exchange{}, err
	}
	if j.Category == "sse" {
		req.Header.Set("Accept", "text/event-stream")
	}
	tr, closeTransport, err := o.transport(j.Binding)
	if err != nil {
		return exchange{}, err
	}
	defer closeTransport()
	// RoundTrip never follows redirects.
	res, err := tr.RoundTrip(req)
	if err != nil {
		return exchange{}, err
	}
	defer res.Body.Close()
	proto := strings.TrimSuffix(res.Proto, ".0")
	if proto != j.Binding.Protocol {
		return exchange{}, fmt.Errorf("expected %s, received %s", j.Binding.Protocol, res.Proto)
	}
	x := exchange{status: res.StatusCode, protocol: proto, fields: res.Header}
	if j.Category == "sse" && (!x.eventOpening() || j.Fixture.Sample == "capacity") {
		return x, nil
	}
	if j.Category == "sse" {
		buf := make([]byte, 16<<10)
		for len(x.data) <= int(limit) {
			n, e := res.Body.Read(buf[:min(len(buf), int(limit)+1-len(x.data))])
			if n > 0 {
				x.data = append(x.data, buf[:n]...)
				x.readEnds = append(x.readEnds, len(x.data))
			}
			if e == io.EOF {
				break
			}
			if e != nil {
				x.readErr = e
				break
			}
			if j.Fixture.Sample == "prefix" && n > 0 {
				x.prefixStop = true
				x.readErr = fmt.Errorf("prefix sample stopped before stream completion")
				break
			}
		}
	} else {
		x.data, x.readErr = io.ReadAll(io.LimitReader(res.Body, limit+1))
	}
	if int64(len(x.data)) > limit {
		x.readErr = fmt.Errorf("observation exceeded %d bytes", limit)
	}
	return x, nil
}
