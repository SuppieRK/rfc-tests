package verify

import (
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"

	"golang.org/x/net/http2"
)

// RFC 9113 sections 8.1.1 to 8.3. The standard server refuses each request,
// either with a stream error or with 400.
func TestMalformedRequestsRefused(t *testing.T) {
	for _, secure := range []bool{false, true} {
		target, opt := http2Fixture(t, "http2", secure, staticRepresentation)
		r := evaluate(t, target, opt)
		for _, tc := range malformedRequests {
			expectRule(t, r, tc.id, tc.name, "pass")
		}
		expectRule(t, r, malformedRule, "missing-path", "pass")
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
	for _, tc := range malformedRequests {
		expectRule(t, r, tc.id, tc.name, "fail")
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
	expectRule(t, r, connectionFieldRule, "connection-field", "pass")
	expectRule(t, r, malformedRule, "connection-field", "fail")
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
			audit{&r, 0, tc.name, ""}.malformedReply(connectionFieldRule, tc.x, tc.err)
			if len(r.Findings) != 0 || len(r.Gaps) != 1 || r.Gaps[0].State != tc.state {
				t.Fatalf("findings %v, gaps %v", r.Findings, r.Gaps)
			}
		})
	}
}
