package verify

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SuppieRK/rfc-tests/contracts"
)

const (
	http11           = "HTTP/1.1"
	contentLength    = "Content-Length"
	transferEncoding = "Transfer-Encoding"
	contentRange     = "Content-Range"
)

type Options struct {
	FailOn  string
	Wait    time.Duration
	Timeout time.Duration
	CADir   string
}

// RFC 9112 section 9.8. Go's TLS reader accepts a bare TCP EOF on a
// record boundary. Keep it distinct from a peer's TLS close_notify.
var errTCPOnly = errors.New("TCP EOF without TLS closure alert")

type tlsTransport struct{ net.Conn }

func (c tlsTransport) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if errors.Is(err, io.EOF) {
		return n, errTCPOnly
	}
	return n, err
}

func (o Options) connect(ctx context.Context, b contracts.Binding) (net.Conn, error) {
	d := &net.Dialer{}
	if b.Transport == "tcp" {
		return d.DialContext(ctx, "tcp", b.Destination)
	}
	config, err := o.clientTLS(b)
	if err != nil {
		return nil, err
	}
	tcp, err := d.DialContext(ctx, "tcp", b.Destination)
	if err != nil {
		return nil, err
	}
	var transport = tcp
	if b.Protocol == http11 {
		transport = tlsTransport{tcp}
	}
	c := tls.Client(transport, config)
	if err = c.HandshakeContext(ctx); err != nil {
		_ = tcp.Close()
		return nil, err
	}
	// RFC 9112 section 9.7. HTTP/1.1 over TLS does not depend on ALPN. A server
	// without that extension leaves the protocol empty.
	if got := c.ConnectionState().NegotiatedProtocol; got != config.NextProtos[0] && (got != "" || b.Protocol != http11) {
		_ = c.Close()
		return nil, fmt.Errorf("expected ALPN %s", config.NextProtos[0])
	}
	return c, nil
}

func (o Options) clientTLS(b contracts.Binding) (*tls.Config, error) {
	proto := map[string]string{http11: "http/1.1", "HTTP/2": "h2", "HTTP/3": "h3"}[b.Protocol]
	config := &tls.Config{ServerName: b.ServerName, NextProtos: []string{proto}}
	if b.Trust != "system" {
		if o.CADir == "" {
			return nil, fmt.Errorf("missing --ca-dir for %s", b.Trust)
		}
		pem, err := os.ReadFile(filepath.Join(o.CADir, b.Trust+".pem"))
		if err != nil {
			return nil, err
		}
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("invalid CA bundle %s", b.Trust)
		}
	}
	return config, nil
}

// Readiness identifies a stable public representation independently of HEAD.
func (o Options) baseline(ctx context.Context, j contracts.Job) (observation, error) {
	x := o.capture(ctx, j, requestLine(j, "GET", j.Fixture.Path, ""), false)
	if x.err != nil {
		return x, x.err
	}
	if x.version != http11 {
		return x, fmt.Errorf("expected HTTP/1.1, received %s", x.version)
	}
	if x.code != 200 {
		return x, fmt.Errorf("baseline GET returned %d, expected 200", x.code)
	}
	if coding := x.fields.Get("Content-Encoding"); coding != "" && !strings.EqualFold(coding, "identity") {
		return x, errors.New("expected identity representation")
	}
	if !x.echoesIdentity(j) {
		return x, fmt.Errorf("GET differs from the %d-byte fixture", len(j.Fixture.IdentityHex)/2)
	}
	return x, nil
}

func comparableRepresentation(get, head observation) bool {
	return comparableFields(get.fields, head.fields)
}

func comparableFields(get, head http.Header) bool {
	if coding := head.Get("Content-Encoding"); coding != "" && !strings.EqualFold(coding, "identity") {
		return false
	}
	for _, k := range []string{"ETag", lastModified, "Content-Type", "Content-Language", "Content-Location"} {
		a, b := get.Get(k), head.Get(k)
		if a != "" && b != "" && !sameField(get, head, k) {
			return false
		}
	}
	return true
}

// Check the sender grammar over octets so obs-text in the reason phrase
// stays legal even when it is not valid UTF-8.
func validStatus(line []byte, code int) bool {
	if len(line) < len(http11) || !http1Version(string(line[:len(http11)])) {
		return false
	}
	line = line[len(http11):]
	prefix := []byte(fmt.Sprintf(" %03d ", code))
	if !bytes.HasPrefix(line, prefix) || !bytes.HasSuffix(line, []byte("\r\n")) {
		return false
	}
	for _, b := range line[len(prefix) : len(line)-2] {
		if b != '\t' && b < 0x20 || b == 0x7f {
			return false
		}
	}
	return true
}
