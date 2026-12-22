package verify

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"

	"github.com/quic-go/qpack"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"

	"github.com/SuppieRK/rfc-tests/contracts"
)

// RFC 9114 sections 4.1 and 7. Use quic-go for TLS and the HTTP/3
// control streams. Read this request stream before HTTP body filtering.
func (o Options) frames3(ctx context.Context, j contracts.Job, method string) (exchange, error) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	req, err := request(ctx, j.Binding, method, j.Fixture.Path)
	if err != nil {
		return exchange{}, err
	}
	cfg, err := o.clientTLS(j.Binding)
	if err != nil {
		return exchange{}, err
	}
	conn, err := quic.DialAddr(ctx, j.Binding.Destination, cfg, &quic.Config{Versions: []quic.Version{quic.Version1}})
	if err != nil {
		return exchange{}, err
	}
	closeConn := func() { _ = conn.CloseWithError(0x100, "") }
	defer closeConn()
	stop := context.AfterFunc(ctx, closeConn)
	defer stop()
	state := conn.ConnectionState()
	if state.TLS.NegotiatedProtocol != "h3" || state.Version != quic.Version1 {
		return exchange{}, errors.New("expected h3 over QUIC v1")
	}
	tr := http3.Transport{}
	tr.NewClientConn(conn)
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return exchange{}, err
	}
	deadline, _ := ctx.Deadline()
	if err = stream.SetDeadline(deadline); err != nil {
		return exchange{}, err
	}
	if err := writeRequest3(stream, requestFields(req)); err != nil {
		return exchange{}, err
	}
	return readResponse3(bufio.NewReader(stream), contentLimit(j, method))
}

func writeRequest3(stream io.WriteCloser, fields []wireField) error {
	var body bytes.Buffer
	enc := qpack.NewEncoder(&body)
	for _, h := range fields {
		if err := enc.WriteField(qpack.HeaderField{Name: h.name, Value: h.value}); err != nil {
			return err
		}
	}
	if err := enc.Close(); err != nil {
		return err
	}
	header := quicvarint.Append([]byte{1}, uint64(body.Len()))
	if _, err := stream.Write(append(header, body.Bytes()...)); err != nil {
		return err
	}
	return stream.Close()
}

func readResponse3(r *bufio.Reader, limit int) (exchange, error) {
	x := exchange{protocol: protocolHTTP3}
	for range 128 {
		if _, err := r.Peek(1); errors.Is(err, io.EOF) && x.status != 0 {
			return x, nil
		}
		kind, err := quicvarint.Read(r)
		if err != nil {
			return x, err
		}
		size, err := quicvarint.Read(r)
		if err != nil {
			return x, err
		}
		err = x.frame3(r, kind, size, limit)
		if len(x.data) > limit {
			return x, nil
		}
		if err != nil {
			return x, err
		}
	}
	return x, errors.New("frame observation limit reached")
}

func (x *exchange) frame3(r io.Reader, kind, size uint64, limit int) error {
	switch kind {
	case 0: // DATA. One actual content octet is enough to contradict HEAD.
		if x.status == 0 {
			return errors.New("DATA before final response")
		}
		b := make([]byte, min(size, uint64(limit+1-len(x.data))))
		count, err := io.ReadFull(r, b)
		x.data = append(x.data, b[:count]...)
		return err
	case 1:
		return x.headers3(r, size)
	default:
		if size > 64<<10 {
			return errors.New("frame observation limit reached")
		}
		_, err := io.CopyN(io.Discard, r, int64(size))
		return err
	}
}

// HEADERS. No dynamic QPACK table was advertised.
func (x *exchange) headers3(r io.Reader, size uint64) error {
	if size > 64<<10 {
		return errors.New("header block limit reached")
	}
	block := make([]byte, size)
	if _, err := io.ReadFull(r, block); err != nil {
		return err
	}
	decode := qpack.NewDecoder().Decode(block)
	var fields []wireField
	decoded := 0
	for {
		h, err := decode()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		decoded += len(h.Name) + len(h.Value) + 32
		if decoded > 64<<10 {
			return errors.New("decoded header limit reached")
		}
		fields = append(fields, wireField{h.Name, h.Value})
	}
	return x.addSection(fields)
}
