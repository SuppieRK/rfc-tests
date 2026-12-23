package verify

import (
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// RFC 9113 sections 8.1.1 to 8.3. The standard server refuses each request,
// either with a stream error or with 400.
func TestMalformedRequestsRefused(t *testing.T) {
	for _, secure := range []bool{false, true} {
		target, opt := http2Fixture(t, "http2", secure, staticRepresentation)
		r := evaluate(t, target, opt)
		for _, tc := range malformedFor("http2") {
			expectRule(t, r, tc.id2, tc.name, "pass")
		}
		expectRule(t, r, "R9113-8.1.1-02.01", "missing-path", "pass")
		if !r.Complete || r.Violations["RFC"] != 0 {
			t.Fatalf("secure %v, complete %v, violations %v", secure, r.Complete, r.Violations)
		}
	}
}

// Answer each request with the file, whatever its fields contain.
func TestMalformedRequestsServed(t *testing.T) {
	s := wireRuleServer(t, "valid")
	defer s.Close()
	r := evaluate(t, protocolTarget(t, s, "http2", "HTTP/2"), Options{})
	expectRule(t, r, "R9113-8.3-03.01", "pseudo-trailer", "warning")
	for _, name := range []string{"space-name", "colon-name", "nul-name", "empty-name"} {
		expectRule(t, r, "R9113-8.2.1-05.01", name, "fail")
	}
	for _, name := range []string{"leading-space", "leading-tab", "trailing-space", "trailing-tab"} {
		expectRule(t, r, fieldValueRule2, name, "fail")
	}
	for _, name := range []string{"keep-alive", "upgrade", "proxy-connection"} {
		expectRule(t, r, connectionFieldRule2, name, "fail")
	}
	expectRule(t, r, "R9113-8.3-02.01", "unknown-pseudo", "fail")
	expectRule(t, r, "R9113-8.3-02.01", "duplicate-authority", "fail")
	for _, name := range []string{"duplicate-method", "duplicate-scheme", "duplicate-path", "missing-method", "missing-scheme", "empty-path"} {
		expectRule(t, r, "R9113-8.3.1-02.01", name, "fail")
	}
	for _, tc := range malformedFor("http2") {
		expectRule(t, r, tc.id2, tc.name, tc.served())
	}
}

// Refuse requests other than the control with an error of the wrong type.
func TestMalformedRequestErrorType(t *testing.T) {
	var control atomic.Int64
	s := wireServer(t, func(f *http2.Framer, _ net.Conn) error {
		frame, err := f.ReadFrame()
		if err != nil {
			return err
		}
		// The first request is the control. An added field changes the length.
		size := int64(len(frame.(*http2.HeadersFrame).HeaderBlockFragment()))
		if control.CompareAndSwap(0, size) || size == control.Load() {
			return writeWireResponse(f, "valid")
		}
		if err := f.WriteSettings(); err != nil {
			return err
		}
		return f.WriteRSTStream(1, http2.ErrCodeInternal)
	})
	defer s.Close()
	r := evaluate(t, protocolTarget(t, s, "http2", "HTTP/2"), Options{})
	expectRule(t, r, "R9113-8.2.2-02.01", "connection-field", "pass")
	expectRule(t, r, "R9113-8.1.1-02.01", "connection-field", "fail")
}

// The RFCs require an error only for a wrong length that the server detects.
func (m malformedRequest) served() string {
	if m.undetected {
		return "warning"
	}
	return "fail"
}

func TestMalformedReplyEvidence(t *testing.T) {
	for _, tc := range []struct {
		name  string
		x     exchange
		err   error
		state string
	}{
		{"load", exchange{peerError: "REFUSED_STREAM"}, http.ErrAbortHandler, "unobservable"},
		{"other status", exchange{status: 404}, nil, "unobservable"},
		{"closed", exchange{}, io.EOF, "unobservable"},
		{"silent", exchange{}, http.ErrHandlerTimeout, "blocked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Report{Scopes: []Scope{{}}, Violations: map[string]int{}}
			audit{&r, 0, tc.name, ""}.malformedReply(malformedRequests[0], "http2", tc.x, tc.err)
			if len(r.Findings) != 0 || len(r.Gaps) != 1 || r.Gaps[0].State != tc.state {
				t.Fatalf("findings %v, gaps %v", r.Findings, r.Gaps)
			}
		})
	}
}

// RFC 9114 sections 4.1.2 to 4.3.1 and 10.3. The server library resets each
// request that it cannot decode. It ignores the length of unread content.
func TestMalformedRequestsRefusedHTTP3(t *testing.T) {
	target, opt := http3Fixture(t, "http3", staticRepresentation)
	r := evaluate(t, target, opt)
	for _, tc := range malformedFor("http3") {
		if !tc.undetected {
			expectRule(t, r, tc.id3, tc.name, "pass")
		}
	}
	expectRule(t, r, "R9114-4.1.2-01.01", "get", "pass")
	expectRule(t, r, "R9114-4.1.2-03.01", "missing-path", "pass")
	if !r.Complete || r.Violations["RFC"] != 0 {
		t.Fatalf("complete %v, violations %v, gaps %v", r.Complete, r.Violations, r.Gaps)
	}
}

// Answer each request with the file and declare a different length.
func TestMalformedRequestsServedHTTP3(t *testing.T) {
	target, opt := rawHTTP3Fixture(t, "http3", func(t *testing.T, c *quic.Conn) {
		s, err := c.AcceptStream(t.Context())
		if err != nil {
			return
		}
		defer closeFixture(t, s)
		if _, err = io.Copy(io.Discard, s); err == nil {
			writeLengthResponse3(t, s, "11")
		}
	})
	opt.Timeout = 500 * time.Millisecond
	r := evaluate(t, target, opt)
	expectRule(t, r, "R9114-4.3-04.01", "pseudo-trailer", "warning")
	for _, name := range []string{"space-name", "colon-name", "nul-name", "empty-name"} {
		expectRule(t, r, "R9114-10.3-03.01", name, "fail")
	}
	for _, name := range []string{"leading-space", "leading-tab", "trailing-space", "trailing-tab"} {
		expectRule(t, r, fieldValueRule3, name, "fail")
	}
	for _, name := range []string{"keep-alive", "upgrade", "proxy-connection"} {
		expectRule(t, r, connectionFieldRule3, name, "fail")
	}
	expectRule(t, r, "R9114-4.3-03.01", "unknown-pseudo", "fail")
	expectRule(t, r, "R9114-4.3.1-01.01", "missing-authority", "fail")
	for _, name := range []string{"duplicate-method", "duplicate-scheme", "duplicate-path", "missing-method", "missing-scheme", "empty-path"} {
		expectRule(t, r, "R9114-4.3.1-01.01", name, "fail")
	}
	for _, tc := range malformedFor("http3") {
		expectRule(t, r, tc.id3, tc.name, tc.served())
	}
	expectRule(t, r, "R9114-4.1.2-01.01", "get", "fail")
}

func writeLengthResponse3(t *testing.T, s io.Writer, length string) {
	t.Helper()
	fields := []hpack.HeaderField{{Name: ":status", Value: "200"}, {Name: "content-length", Value: length}}
	if err := writeFields3(s, fields); err != nil {
		t.Error(err)
		return
	}
	writeFixture(t, s, "\x00\x0a"+identity)
}

// Refuse requests with an added field using an error of the wrong type.
func TestMalformedRequestErrorTypeHTTP3(t *testing.T) {
	var control atomic.Int64
	target, opt := rawHTTP3Fixture(t, "http3", func(t *testing.T, c *quic.Conn) {
		s, err := c.AcceptStream(t.Context())
		if err != nil {
			return
		}
		size, err := io.Copy(io.Discard, s)
		if err != nil {
			return
		}
		// The first request is the control. An added field changes the length.
		if control.CompareAndSwap(0, size) || size == control.Load() {
			writeLengthResponse3(t, s, "10")
			closeFixture(t, s)
			return
		}
		s.CancelWrite(quic.StreamErrorCode(http3.ErrCodeInternalError))
	})
	opt.Timeout = 500 * time.Millisecond
	r := evaluate(t, target, opt)
	expectRule(t, r, "R9114-4.2-04.01", "connection-field", "pass")
	expectRule(t, r, "R9114-4.1.2-03.01", "connection-field", "fail")
}
