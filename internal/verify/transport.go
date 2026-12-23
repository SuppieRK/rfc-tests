package verify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/SuppieRK/rfc-tests/contracts"
)

const (
	protocolHTTP2 = "HTTP/2"
	protocolHTTP3 = "HTTP/3"
)

// An exchange keeps response headers separate from a body read error. In
// particular, an EventSource opening is observable even if the stream is cut.
type exchange struct {
	control                                         *control3
	qpackPrefix, needsInsert, streamFIN             bool
	responseSettings, afterTrailers, responseGoAway bool
	responseCancelPush                              bool
	serverTypes                                     serverFrames3
	ping                                            *pingReply
	firstFrame                                      string
	idleReset                                       uint32
	requestReset                                    bool
	peerError                                       string // Code of a stream or connection error from the peer
	ack, oversized                                  bool
	sections                                        []fieldSection
	status                                          int
	protocol                                        string
	fields                                          http.Header
	data                                            []byte
	readErr                                         error
	prefixStop                                      bool
	readEnds                                        []int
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
	case protocolHTTP3:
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
					_ = c.CloseWithError(0, "unexpected protocol")
					return nil, errors.New("expected h3 over QUIC v1")
				}
				return c, nil
			}}
		return tr, func() { _ = tr.Close() }, nil
	case protocolHTTP2:
		protocols := new(http.Protocols)
		protocols.SetHTTP2(b.Transport != "tcp")
		protocols.SetUnencryptedHTTP2(b.Transport == "tcp")
		// Go 1.27 adds 32 bytes per field for ten fields when converting
		// MaxResponseHeaderBytes to SETTINGS_MAX_HEADER_LIST_SIZE.
		tr := &http.Transport{Protocols: protocols, DialContext: dial, DialTLSContext: dial,
			DisableCompression: true, MaxResponseHeaderBytes: (64 << 10) - 10*32}
		return tr, tr.CloseIdleConnections, nil
	case http11:
		tr := &http.Transport{DialContext: dial, DialTLSContext: dial, DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10}
		return tr, tr.CloseIdleConnections, nil
	default:
		return nil, nil, fmt.Errorf("no transport for %s", b.Protocol)
	}
}

func (o Options) fetchEvents(ctx context.Context, j contracts.Job) (exchange, error) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	req, err := request(ctx, j.Binding, "GET", j.Fixture.Path)
	if err != nil {
		return exchange{}, err
	}
	req.Header.Set("Accept", "text/event-stream")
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
	defer func() { _ = res.Body.Close() }()
	proto := strings.TrimSuffix(res.Proto, ".0")
	if proto != j.Binding.Protocol {
		return exchange{}, fmt.Errorf("expected %s, received %s", j.Binding.Protocol, res.Proto)
	}
	x := exchange{status: res.StatusCode, protocol: proto, fields: res.Header}
	if x.eventOpening() && j.Fixture.Sample != "capacity" {
		x.readEvents(res.Body, j.Fixture.Sample == "prefix")
	}
	return x, nil
}

func (x *exchange) readEvents(body io.Reader, prefix bool) {
	const limit = 256 << 10
	buf := make([]byte, 16<<10)
	for len(x.data) <= limit {
		n, e := body.Read(buf[:min(len(buf), limit+1-len(x.data))])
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
		if prefix && n > 0 {
			x.prefixStop = true
			x.readErr = errors.New("prefix sample stopped before stream completion")
			break
		}
	}
	if len(x.data) > limit {
		x.readErr = fmt.Errorf("observation exceeded %d bytes", limit)
	}
}
