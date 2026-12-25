package verify

import (
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// RFC 9113 sections 8.1.1 to 8.5. Pin both the refusals and the
// malformed pseudo-fields that the standard server passes to its handler.
func TestMalformedRequestsRefused(t *testing.T) {
	for _, secure := range []bool{false, true} {
		target, opt := http2Fixture(t, "http2", secure, func(w http.ResponseWriter, q *http.Request) {
			// Otherwise a fast response makes the server stop before the trailers.
			_, _ = io.Copy(io.Discard, q.Body)
			staticRepresentation(w, q)
		})
		r := evaluate(t, target, opt)
		for _, tc := range malformedFor("http2") {
			want := "pass"
			switch tc.name {
			case "host-mismatch":
				want = "warning"
			case "invalid-method", "authority-space", "path-fragment", "path-space":
				want = "fail"
			}
			expectRule(t, r, tc.id2, tc.name, want)
		}
		expectRule(t, r, "R9113-8.1.1-02.01", "missing-path", "pass")
		expectRule(t, r, "R9113-6.2-02.01", "headers-padding", "fail")
		if !r.Complete || r.Violations["RFC"] != 2 {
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
	expectRule(t, r, "R9113-8.2.1-06.01", "empty-name", "warning")
	expectRule(t, r, "R9113-8.3-02.01", "duplicate-authority", "fail")
	expectRule(t, r, "R9113-8.3.1-03.01", "host-mismatch", "warning")
	expectRejectedFields(t, r, "http2")
	expectRule(t, r, "R9110-8.6-10.01", "connect-scheme-path", "pass")
	for _, tc := range malformedFor("http2") {
		expectRule(t, r, tc.id2, tc.name, tc.served("http2"))
	}
}

// Keep the expected clauses independent of the production request table.
func expectRejectedFields(t *testing.T, r Report, protocol string) {
	t.Helper()
	for _, name := range []string{"leading-space", "leading-tab", "trailing-space", "trailing-tab"} {
		if protocol == "http3" {
			expectRule(t, r, "R9114-10.3-01.01", name, "warning")
		} else {
			expectRule(t, r, "R9113-8.2.1-03.01", name, "fail")
		}
	}
	for _, tc := range []struct{ id2, id3, scenarios string }{
		{"R9113-8.2.1-05.01", "R9114-10.3-03.01", "space-name colon-name nul-name"},
		{"R9113-8.2.1-03.01", "R9114-10.3-01.01", "nul-in-value cr-in-value lf-in-value"},
		{"R9113-8.2.2-02.01", "R9114-4.2-04.01", "keep-alive upgrade proxy-connection"},
		{"R9113-8.3-02.01", "R9114-4.3-03.01", "unknown-pseudo request-status"},
		{"R9113-8.3.1-02.01", "R9114-4.3.1-01.01", "duplicate-method duplicate-scheme duplicate-path missing-method missing-scheme empty-path"},
		{requiredPseudoRule2, requiredPseudoRule3, "authority-userinfo authority-space empty-scheme invalid-scheme path-fragment path-relative path-space path-control empty-method invalid-method"},
		{"R9113-8.5-01.01", "R9114-4.4-01.01", "connect-scheme-path"},
	} {
		id := tc.id2
		if protocol == "http3" {
			id = tc.id3
		}
		for name := range strings.FieldsSeq(tc.scenarios) {
			expectRule(t, r, id, name, "fail")
		}
	}
}

// Refuse requests other than the control with an error of the wrong type.
func TestMalformedRequestErrorType(t *testing.T) {
	r := malformedRejection(t, "reset")
	expectRule(t, r, "R9113-8.2.2-02.01", "connection-field", "pass")
	expectRule(t, r, "R9113-8.1.1-02.01", "connection-field", "warning")
}

// RFC 9113 section 8.1.1. A response does not replace the error code.
func TestMalformedResponseBeforeReset(t *testing.T) {
	r := malformedRejection(t, "response")
	expectRule(t, r, "R9113-8.1.1-02.01", "connection-field", "warning")
}

func TestMalformedResetAfterAck2(t *testing.T) {
	r := malformedRejection(t, "ack-first")
	expectRule(t, r, "R9113-8.1.1-02.01", "connection-field", "warning")
}

func malformedRejection(t *testing.T, mode string) Report {
	t.Helper()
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
		if mode != "reset" {
			if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndStream: true, EndHeaders: true, BlockFragment: []byte{0x8c}}); err != nil {
				return err
			}
		}
		if mode == "ack-first" {
			_ = replyToNextPing(f)
		}
		return f.WriteRSTStream(1, http2.ErrCodeFlowControl)
	})
	defer s.Close()
	return evaluate(t, protocolTarget(t, s, "http2", "HTTP/2"), Options{})
}

func (m malformedRequest) served(category string) string {
	if category == "http3" && (strings.HasPrefix(m.name, "leading-") || strings.HasPrefix(m.name, "trailing-")) {
		return "warning"
	}
	if m.undetected || category == "http2" && (m.name == "empty-name" || m.name == "host-mismatch") {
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
		if tc.undetected {
			continue
		}
		want := "pass"
		if tc.name == "path-fragment" || tc.name == "path-space" {
			want = "fail"
		}
		expectRule(t, r, tc.id3, tc.name, want)
	}
	expectRule(t, r, "R9114-4.1.2-01.01", "get", "pass")
	expectRule(t, r, "R9114-4.1.2-03.01", "missing-path", "pass")
	expectSampleHTTP3Failures(t, r)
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
			// RFC 9114 section 4.5 also applies to responses to malformed requests.
			if err = writeFields3(s, wireResponseFields("101")); err != nil {
				t.Error(err)
				return
			}
			writeLengthResponse3(t, s, "11")
		}
	})
	opt.Timeout = 500 * time.Millisecond
	r := evaluate(t, target, opt)
	expectRule(t, r, "R9114-4.5-01.01", "keep-alive", "fail")
	expectRule(t, r, "R9114-4.3-04.01", "pseudo-trailer", "warning")
	expectRule(t, r, "R9114-10.3-03.01", "empty-name", "fail")
	expectRule(t, r, "R9114-4.3.1-01.01", "missing-authority", "fail")
	expectRule(t, r, requiredPseudoRule3, "empty-authority", "fail")
	expectRule(t, r, requiredPseudoRule3, "empty-host", "fail")
	expectRule(t, r, "R9114-4.3.1-05.01", "host-mismatch", "fail")
	expectRejectedFields(t, r, "http3")
	expectConnectLength(t, r, "R9114-4.1.2-01.01")
	for _, tc := range malformedFor("http3") {
		expectRule(t, r, tc.id3, tc.name, tc.served("http3"))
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
	r := malformedReply3(t, func(s *quic.Stream) {
		s.CancelWrite(quic.StreamErrorCode(http3.ErrCodeInternalError))
	})
	expectRule(t, r, "R9114-4.2-04.01", "connection-field", "pass")
	expectRule(t, r, "R9114-4.1.2-03.01", "connection-field", "fail")
}

// RFC 9114 section 8. Unknown codes and CONNECT errors on GET are equivalent to H3_NO_ERROR.
func TestUnknownStreamErrorHTTP3(t *testing.T) {
	for _, code := range []quic.StreamErrorCode{0x424242, quic.StreamErrorCode(http3.ErrCodeConnectError), quic.StreamErrorCode(http3.ErrCodeNoError)} {
		r := malformedReply3(t, func(s *quic.Stream) { s.CancelWrite(code) })
		expectScenarioGap(t, r, "R9114-4.2-04.01", "connection-field", "unobservable")
		for _, f := range r.Findings {
			if f.Rule == "R9114-4.1.2-03.01" {
				t.Errorf("error %x used to judge rejection: %v", code, f)
			}
		}
	}
}

func malformedReply3(t *testing.T, reply func(*quic.Stream)) Report {
	t.Helper()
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
		reply(s)
	})
	opt.Timeout = 500 * time.Millisecond
	return evaluate(t, target, opt)
}

// RFC 9113 sections 8.2.1 and 8.6. A rejection is still an HTTP response.
func readFixtureFields2(f *http2.Framer) ([]hpack.HeaderField, error) {
	block, err := fixtureBlock2(f)
	if err != nil {
		return nil, err
	}
	return hpack.NewDecoder(4096, nil).DecodeFull(block)
}

func keepAliveReply(t *testing.T, reply func(*http2.Framer) error) Report {
	t.Helper()
	s := wireServer(t, func(f *http2.Framer, _ net.Conn) error {
		fields, err := readFixtureFields2(f)
		if err != nil {
			return err
		}
		for _, kv := range fields {
			if kv.Name == "keep-alive" {
				return reply(f)
			}
		}
		return writeWireResponse(f, "valid")
	})
	defer s.Close()
	return evaluate(t, protocolTarget(t, s, "http2", "HTTP/2"), Options{})
}

func TestMalformedRequestInvalidResponse(t *testing.T) {
	r := keepAliveReply(t, func(f *http2.Framer) error { return writeWireResponse(f, "bad-rejection") })
	expectRule(t, r, "R9113-8.2.2-02.01", "keep-alive", "pass")
	expectRule(t, r, "R9113-8.2.1-04.01", "keep-alive", "fail")
}

// RFC 9113 section 6.4. Stream 3 is idle. Only stream 1 carries a request.
func TestResetOnIdleStream(t *testing.T) {
	r := keepAliveReply(t, func(f *http2.Framer) error {
		if err := f.WriteSettings(); err != nil {
			return err
		}
		return f.WriteRSTStream(3, http2.ErrCodeProtocol)
	})
	expectRule(t, r, "R9113-6.4-01.01", "keep-alive", "fail")
	expectScenarioGap(t, r, "R9113-8.2.2-02.01", "keep-alive", "unobservable")
}

// RFC 9113 sections 8.1.1 and 8.3. A response may precede the stream error.
func TestTrailerErrorAfterSuccess(t *testing.T) {
	r := resetOrigin(t, http2.ErrCodeProtocol, 1)
	expectRule(t, r, "R9113-8.3-03.01", "pseudo-trailer", "pass")
	expectRule(t, r, "R9113-8.1.1-02.01", "pseudo-trailer", "pass")
}

func resetBeforeAck(f *http2.Framer, code http2.ErrCode, streams ...uint32) error {
	for {
		next, err := f.ReadFrame()
		if err != nil {
			return nil
		}
		if ping, ok := next.(*http2.PingFrame); ok && !ping.IsAck() {
			for _, id := range streams {
				if err = f.WriteRSTStream(id, code); err != nil {
					return err
				}
			}
			return f.WritePing(true, ping.Data)
		}
	}
}

// RFC 9113 section 8.1.1 and RFC 9114 section 4.1.2. A 400 can reject
// a request correctly while declaring the wrong response length.
func TestRejectionLength(t *testing.T) {
	r := keepAliveReply(t, func(f *http2.Framer) error { return writeWireResponse(f, "short-rejection") })
	expectRule(t, r, "R9113-8.2.2-02.01", "keep-alive", "pass")
	expectRule(t, r, "R9113-8.1.1-01.02", "keep-alive", "fail")

	r = malformedReply3(t, func(s *quic.Stream) {
		if err := writeFields3(s, wireResponseFields("short-rejection")); err != nil {
			t.Error(err)
			return
		}
		writeFixture(t, s, "\x00\x0a"+identity)
		closeFixture(t, s)
	})
	expectRule(t, r, "R9114-4.2-04.01", "connection-field", "pass")
	expectRule(t, r, "R9114-4.1.2-01.01", "connection-field", "fail")
}

// RFC 9113 section 6.4. A later reset of stream 1 cannot undo a reset
// of idle stream 3 observed before the matching PING acknowledgement.
func TestIdleResetBeforeAck(t *testing.T) {
	r := resetOrigin(t, http2.ErrCodeProtocol, 3, 1)
	for _, name := range []string{"head", "pseudo-trailer"} {
		expectRule(t, r, "R9113-6.4-01.01", name, "fail")
	}
	expectRule(t, r, "R9113-8.1.1-02.01", "pseudo-trailer", "pass")
}

func resetOrigin(t *testing.T, code http2.ErrCode, streams ...uint32) Report {
	t.Helper()
	s := wireServer(t, func(f *http2.Framer, _ net.Conn) error {
		fr, err := f.ReadFrame()
		if err != nil {
			return err
		}
		if !fr.(*http2.HeadersFrame).StreamEnded() {
			if _, err = f.ReadFrame(); err != nil {
				return err
			}
		}
		if err = writeWireResponse(f, "valid"); err != nil {
			return err
		}
		return resetBeforeAck(f, code, streams...)
	})
	defer s.Close()
	return evaluate(t, protocolTarget(t, s, "http2", "HTTP/2"), Options{})
}

// RFC 9113 section 8.1. A completed response followed by NO_ERROR
// does not show whether the peer processed the request trailers.
func TestEarlyResponseStopsReading(t *testing.T) {
	r := resetOrigin(t, http2.ErrCodeNo, 1)
	expectScenarioGap(t, r, "R9113-8.3-03.01", "pseudo-trailer", "unobservable")
}

// RFC 9113 section 5.4 permits a generic error on a malformed request.
func TestGenericRequestError(t *testing.T) {
	r := keepAliveReply(t, func(f *http2.Framer) error {
		if err := f.WriteSettings(); err != nil {
			return err
		}
		return f.WriteRSTStream(1, http2.ErrCodeInternal)
	})
	expectRule(t, r, "R9113-8.1.1-02.01", "keep-alive", "pass")
}

// RFC 9110 section 8.6. A complete error body does not excuse a
// signed length or two conflicting length fields.
func TestRejectionLengthGrammar(t *testing.T) {
	r := keepAliveReply(t, func(f *http2.Framer) error {
		if err := f.WriteSettings(); err != nil {
			return err
		}
		h, err := requestHeaders2([]wireField{{":status", "400"}, {"content-length", "+3"}}, true)
		if err != nil {
			return err
		}
		if err = f.WriteHeaders(h); err != nil {
			return err
		}
		return f.WriteData(1, true, []byte("xyz"))
	})
	expectRule(t, r, "R9113-8.2.2-02.01", "keep-alive", "pass")
	expectRule(t, r, "R9110-8.6-01.01", "keep-alive", "fail")
}

func TestRejectionLengthGrammarHTTP3(t *testing.T) {
	r := malformedReply3(t, func(s *quic.Stream) {
		fields := []hpack.HeaderField{{Name: ":status", Value: "400"}, {Name: "content-length", Value: "3"}, {Name: "content-length", Value: "4"}}
		if err := writeFields3(s, fields); err != nil {
			t.Error(err)
			return
		}
		writeFixture(t, s, "\x00\x03xyz")
		closeFixture(t, s)
	})
	expectRule(t, r, "R9114-4.2-04.01", "connection-field", "pass")
	expectRule(t, r, "R9110-8.6-01.01", "connection-field", "fail")
}

// RFC 9114 section 8.1 permits declining a more specific code.
func TestGenericHTTP3Error(t *testing.T) {
	r := malformedReply3(t, func(s *quic.Stream) { s.CancelWrite(quic.StreamErrorCode(http3.ErrCodeGeneralProtocolError)) })
	expectRule(t, r, "R9114-4.1.2-03.01", "connection-field", "pass")
}

// RFC 9204 section 2.1.2. The client never acknowledges inserts and
// advertises zero blocked streams. A nonzero Required Insert Count is invalid.
func TestBlockedQPACKResponse(t *testing.T) {
	r := malformedReply3(t, func(s *quic.Stream) {
		writeFixture(t, s, "\x01\x03\x02\x00\xd9")
		closeFixture(t, s)
	})
	expectRule(t, r, "R9204-2.1.2-02.01", "connection-field", "fail")
	expectRule(t, r, "R9204-2.1.2-02.01", "get", "pass")
	expectRule(t, r, "R9000-4.5-03.01", "get", "pass")
}

// RFC 9530 section 2. A refusal still has independently checkable content.
func TestRejectionDigest(t *testing.T) {
	r := keepAliveReply(t, func(f *http2.Framer) error { return writeWireResponse(f, "bad-digest") })
	expectRule(t, r, "R9530-2-01.01", "keep-alive", "fail")
}

// RFC 9110 section 15.5.6. A control GET establishes no methods on a
// different authority or on the authority-form target of plain CONNECT.
func TestMalformedTargetAllow(t *testing.T) {
	s := wireServer(t, func(f *http2.Framer, _ net.Conn) error {
		fields, err := readFixtureFields2(f)
		if err != nil {
			return err
		}
		pseudo := map[string]string{}
		for _, field := range fields {
			pseudo[field.Name] = field.Value
		}
		if pseudo[":authority"] != "bad host" && pseudo[":method"] != "CONNECT" && pseudo["host"] != "other.invalid" {
			return writeWireResponse(f, "valid")
		}
		checkTargetPseudoFields(t, pseudo)
		if err = f.WriteSettings(); err != nil {
			return err
		}
		h, err := requestHeaders2([]wireField{{":status", "405"}, {"allow", "POST"}}, true)
		if err != nil {
			return err
		}
		h.EndStream = true
		return f.WriteHeaders(h)
	})
	defer s.Close()
	r := evaluate(t, protocolTarget(t, s, "http2", "HTTP/2"), Options{})
	for _, name := range []string{"authority-space", "connect-scheme-path", "host-mismatch"} {
		expectRule(t, r, "R9110-10.2.1-01.01", name, "pass")
	}
	expectScenarioGap(t, r, requiredPseudoRule2, "authority-space", "unobservable")
	expectScenarioGap(t, r, "R9113-8.5-01.01", "connect-scheme-path", "unobservable")
}

// RFC 9110 section 9.3.6. A missing port alone would require rejection.
func checkTargetPseudoFields(t *testing.T, fields map[string]string) {
	t.Helper()
	if fields[":scheme"] == "" || fields[":path"] == "" || fields[":protocol"] != "" {
		t.Errorf("unexpected request %v", fields)
	}
	if fields[":method"] == "CONNECT" {
		host, port, err := net.SplitHostPort(fields[":authority"])
		if err != nil || host != "app.example.test" || port == "" {
			t.Errorf("CONNECT authority %q lacks a valid host and port", fields[":authority"])
		}
	}
}

// RFC 9110 sections 6.4.1 and 8.6. A successful CONNECT has no HTTP content.
func expectConnectLength(t *testing.T, r Report, lengthRule string) {
	t.Helper()
	expectRule(t, r, "R9110-8.6-10.01", "connect-scheme-path", "fail")
	for _, f := range r.Findings {
		if f.Scenario == "connect-scheme-path" && f.Rule == lengthRule {
			t.Errorf("compared tunnel bytes as HTTP content: %s", f.Observed)
		}
	}
}

func TestSuccessfulConnectZeroLength(t *testing.T) {
	s := wireServer(t, func(f *http2.Framer, _ net.Conn) error {
		fields, err := readFixtureFields2(f)
		if err != nil {
			return err
		}
		for _, field := range fields {
			if field.Name == ":method" && field.Value == "CONNECT" {
				return connectZeroLength(f)
			}
		}
		return writeWireResponse(f, "valid")
	})
	defer s.Close()
	r := evaluate(t, protocolTarget(t, s, "http2", "HTTP/2"), Options{})
	expectConnectLength(t, r, "R9113-8.1.1-01.02")
}

func connectZeroLength(f *http2.Framer) error {
	if err := f.WriteSettings(); err != nil {
		return err
	}
	h, err := requestHeaders2([]wireField{{":status", "200"}, {"content-length", "0"}}, false)
	if err != nil {
		return err
	}
	return f.WriteHeaders(h)
}

// RFC 9113 section 8.3.1. Only the known file is available at this origin.
func TestMalformedFilePaths(t *testing.T) {
	s := wireServer(t, func(f *http2.Framer, _ net.Conn) error {
		fields, err := readFixtureFields2(f)
		if err != nil {
			return err
		}
		for _, kv := range fields {
			if kv.Name == ":path" {
				switch kv.Value {
				case "/file", "file", "/file?q=a b", "/file?q=\x01",
					"/", ".", "/?q=a b", "/?q=\x01",
					"/f?id=7", "f?id=7", "/f?id=7&q=a b", "/f?id=7&q=\x01":
					return writeWireResponse(f, "valid")
				}
			}
		}
		return f.WriteRSTStream(1, http2.ErrCodeProtocol)
	})
	defer s.Close()
	for _, path := range []string{"/file", "/", "/f?id=7"} {
		target := protocolTarget(t, s, "http2", "HTTP/2")
		target.Suites["http2"][0].Path = path
		r := evaluate(t, target, Options{})
		for _, name := range []string{"path-space", "path-control", "path-relative"} {
			expectRule(t, r, requiredPseudoRule2, name, "fail")
		}
	}
}
