package verify

import (
	"bytes"
	"encoding/hex"
	"net"
	"net/http"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// RFC 9113 section 8.1.1. The stream ends after ten octets of content.
func TestHTTP2ResponseLength(t *testing.T) {
	for length, want := range map[string]string{"10": "pass", "3": "fail", "999": "fail"} {
		s := wireServer(t, func(f *http2.Framer, _ net.Conn) error {
			if err := startResponse2(f, length); err != nil {
				return err
			}
			if err := f.WriteData(1, true, []byte(identity)); err != nil {
				return err
			}
			// Wait for the client's SETTINGS ACK or disconnect.
			_, _ = f.ReadFrame()
			return nil
		})
		r := evaluate(t, protocolTarget(t, s, "http2", "HTTP/2"), Options{})
		s.Close()
		expectRule(t, r, "R9113-8.1.1-01.02", "get", want)
	}
}

// Answer the first request up to its header section.
func startResponse2(f *http2.Framer, length string) error {
	if _, err := f.ReadFrame(); err != nil {
		return err
	}
	if err := f.WriteSettings(); err != nil {
		return err
	}
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for _, h := range []hpack.HeaderField{{Name: ":status", Value: "200"}, {Name: "content-length", Value: length}} {
		if err := enc.WriteField(h); err != nil {
			return err
		}
	}
	return f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true})
}

// The known size bounds DATA with content. Only other frames count.
func TestHTTP2LargeFile(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 3<<16)
	target, opt := http2Fixture(t, "http2", true, func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("ETag", "\"v1\"")
		prepareFileRequest(q)
		http.ServeContent(w, q, "f.bin", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), bytes.NewReader(data))
	})
	target.Suites["http2"][0].IdentityHex = hex.EncodeToString(data)
	opt.Timeout = 10 * time.Second
	r := evaluate(t, target, opt)
	expectRule(t, r, "R9113-6.2-02.01", "headers-padding", "fail")
	expectRule(t, r, requiredPseudoRule2, "path-fragment", "fail")
	if !r.Complete || r.Violations["RFC"] != 2 {
		t.Fatalf("complete %v, violations %v, scope %+v", r.Complete, r.Violations, r.Scopes[0])
	}
}

func TestHTTP2EmptyDataLimit(t *testing.T) {
	s := wireServer(t, func(f *http2.Framer, _ net.Conn) error {
		if err := startResponse2(f, "10"); err != nil {
			return err
		}
		// The client disconnects once it reaches the limit.
		for range 200 {
			if f.WriteData(1, false, nil) != nil {
				break
			}
		}
		// Unread frames would reset the connection and hide the DATA.
		for {
			if _, err := f.ReadFrame(); err != nil {
				return nil
			}
		}
	})
	defer s.Close()
	r := evaluate(t, protocolTarget(t, s, "http2", "HTTP/2"), Options{})
	if len(r.Scopes[0].Evidence) == 0 || r.Scopes[0].Evidence[0] != errFrameLimit.Error() {
		t.Fatalf("scope %+v", r.Scopes[0])
	}
}

// RFC 9114 section 7.2.1. A response may split a known file across more
// than 128 DATA frames. Flush each byte separately.
func TestHTTP3ManyDataFrames(t *testing.T) {
	data := bytes.Repeat([]byte("x"), 160)
	target, opt := http3Fixture(t, "http3", func(w http.ResponseWriter, q *http.Request) {
		if q.Method != http.MethodGet || q.Header.Get("Range") != "" || q.Header.Get("If-None-Match") != "" {
			http.ServeContent(w, q, "file", time.Time{}, bytes.NewReader(data))
			return
		}
		w.Header().Set("Content-Length", "160")
		flush := w.(http.Flusher)
		for i := range data {
			if _, err := w.Write(data[i : i+1]); err != nil {
				return
			}
			flush.Flush()
		}
	})
	target.Suites["http3"][0].IdentityHex = hex.EncodeToString(data)
	r := evaluate(t, target, opt)
	expectRule(t, r, "R9114-4.1.2-01.01", "get", "pass")
}
