package verify

import (
	"bytes"
	"io"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// RFC 9204 sections 4.3 and 4.5. One 49-byte dynamic entry and one allowed
// blocked stream. Check the actual insertion and the reference independently.
func TestDynamicQPACK(t *testing.T) {
	target, opt := rawHTTP3Fixture(t, "http3", func(t *testing.T, c *quic.Conn) {
		writeUni3(t, c, []byte{0, 4, 5, 1, 0x41, 0, 7, 1})
		s, err := c.AcceptStream(t.Context())
		if err != nil {
			return
		}
		data, err := io.ReadAll(s)
		if err != nil || len(data) < 5 || !bytes.HasSuffix(data, []byte{0x80}) {
			_ = s.Close()
			return
		}
		verifyInsertion(t, c, s)
	})
	jobs, err := target.Select(nil)
	if err != nil {
		t.Fatal(err)
	}
	j := jobs[0]
	req, err := request(t.Context(), j.Binding, "GET", j.Fixture.Path)
	if err != nil {
		t.Fatal(err)
	}
	opt.Timeout = time.Second
	x, err := opt.streamExchange(t.Context(), j, streamRequest{fields: append(requestFields(req), wireField{ifNoneMatch, "\"v1\""}), coding: "qpack-dynamic", limit: 10})
	if err != nil || x.status != 304 {
		t.Fatalf("dynamic conditional status %d, err %v", x.status, err)
	}
}

func verifyInsertion(t *testing.T, c *quic.Conn, s *quic.Stream) {
	t.Helper()
	for range 2 {
		stream, e := c.AcceptUniStream(t.Context())
		if e != nil {
			return
		}
		var kind [1]byte
		if _, e = io.ReadFull(stream, kind[:]); e != nil {
			return
		}
		if kind[0] != 2 {
			continue
		}
		want := []byte{0x3f, 18, 0xc9, 4, '"', 'v', '1', '"'}
		got := make([]byte, len(want))
		if _, e = io.ReadFull(stream, got); e != nil || !bytes.Equal(got, want) {
			t.Errorf("insert %x, want %x", got, want)
			return
		}
		_, _ = s.Write([]byte{1, 3, 0, 0, 0xda})
		_ = s.Close()
		return
	}
}
