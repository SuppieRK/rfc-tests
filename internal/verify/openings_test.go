package verify

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gobwas/ws"
)

// The server library refuses both openings and names version 13.
func TestOpeningsRefused(t *testing.T) {
	r := openingOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if c, _, _, err := ws.UpgradeHTTP(q, w); err == nil {
			_ = c.Close()
		}
	})
	expectRule(t, r, openingRule, "missing-key", "pass")
	expectRule(t, r, openingRule, "invalid-base64-key", "pass")
	expectRule(t, r, openingRule, "wrong-key-length", "pass")
	expectRule(t, r, openingVersionRule, "unsupported-version", "pass")
	expectRule(t, r, supportedVersionRule, "unsupported-version", "pass")
}

// Accept an opening whatever its fields contain.
func TestOpeningsAccepted(t *testing.T) {
	r := openingOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		raw(t, w, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: "+acceptValue(q.Header.Get(webSocketKey))+"\r\n\r\n")
	})
	expectRule(t, r, openingRule, "missing-key", "fail")
	// net/http refuses a missing Host before the permissive handler runs.
	expectRule(t, r, openingRule, "opening-no-host", "pass")
	expectRule(t, r, openingRule, "opening-http10", "fail")
	expectRule(t, r, openingRule, "opening-post", "fail")
	expectScenarioGap(t, r, openingRule, "invalid-base64-key", "unobservable")
	expectScenarioGap(t, r, openingRule, "wrong-key-length", "unobservable")
	expectRule(t, r, openingVersionRule, "unsupported-version", "fail")
	expectCoverageGap(t, r, supportedVersionRule, "not-exercised")
}

func TestOpeningReplies(t *testing.T) {
	for _, tc := range []struct{ name, reply, version, state string }{
		{"no version", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", "fail", ""},
		{"ordinary page", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "", "unobservable"},
		{"closed", "", "", "blocked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := openingOrigin(t, func(w http.ResponseWriter, q *http.Request) {
				if q.Header.Get(webSocketKey) == "" || q.Header.Get(webSocketVersion) != "13" {
					raw(t, w, tc.reply)
					return
				}
				if c, _, _, err := ws.UpgradeHTTP(q, w); err == nil {
					_ = c.Close()
				}
			})
			if tc.version != "" {
				expectRule(t, r, supportedVersionRule, "unsupported-version", tc.version)
				return
			}
			expectCoverageGap(t, r, openingRule, tc.state)
			expectCoverageGap(t, r, openingVersionRule, tc.state)
		})
	}
}

func openingOrigin(t *testing.T, serve http.HandlerFunc) Report {
	t.Helper()
	t.Setenv("PATH", t.TempDir())
	s := httptest.NewServer(serve)
	defer s.Close()
	return evaluate(t, protocolTarget(t, s, "websocket", "HTTP/1.1"), Options{Timeout: 500 * time.Millisecond})
}

// Hold writes after a number of octets until the peer has closed.
type closedPeerWriter struct {
	net.Conn
	open   int
	closed <-chan struct{}
}

func (w *closedPeerWriter) Write(p []byte) (int, error) {
	if w.open <= 0 {
		<-w.closed
	}
	w.open -= len(p)
	return w.Conn.Write(p)
}

// RFC 6455 section 8.1. The peer sends Close 1007 and closes while the client
// still sends fragments. The failed write must not hide that reply.
func TestCloseBeforeLastFragment(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer closeFixture(t, listener)
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		text := ""
		for !strings.Contains(text, invalidScalar) {
			f, ok := readFixtureFrame(c)
			if !ok {
				return
			}
			text += string(f.Payload)
		}
		_ = ws.WriteFrame(c, ws.NewCloseFrame(ws.NewCloseFrameBody(ws.StatusInvalidFramePayloadData, "")))
	}()
	c, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err = c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	r := Report{Scopes: []Scope{{Protocol: http11}}, Violations: map[string]int{}}
	a := audit{&r, 0, "6.3.2", ""}
	// Each fragment has a two-octet header, a mask and one octet of text.
	open := 7 * (strings.Index(invalidText, invalidScalar) + len(invalidScalar))
	s := socket{Reader: c, Writer: &closedPeerWriter{c, open, closed}}
	if _, err = s.text(autobahnCases[2]); err != nil {
		t.Fatal(err)
	}
	if err = a.invalidTextResponse(s); err != nil {
		t.Fatal(err)
	}
	expectRule(t, r, rejectInvalidUTF8, "6.3.2", "pass")
}

// RFC 9110 section 15.5.22. Listing WebSocket versions does not replace Upgrade.
func TestUpgradeRequired(t *testing.T) {
	for _, tc := range []struct{ upgrade, outcome string }{
		{"", "fail"}, {"/", "fail"}, {"bad protocol", "fail"}, {"example/", "fail"},
		{"websocket, foo/1/2", "fail"}, {"websocket", "pass"}, {"one/2, two", "pass"},
	} {
		r := versionRefusal(t, tc.upgrade, "Upgrade")
		expectRule(t, r, "R9110-15.5.22-01.01", "unsupported-version", tc.outcome)
		expectRule(t, r, supportedVersionRule, "unsupported-version", "pass")
	}
}

// RFC 9110 section 15.5.22. Positive echo fixtures advertise both fields.
func upgradeEchoFixture(w http.ResponseWriter, q *http.Request) net.Conn {
	if version := q.Header.Get(webSocketVersion); version == "" || version == "13" {
		c, _, _, err := ws.UpgradeHTTP(q, w)
		if err != nil {
			return nil
		}
		return c
	}
	w.Header().Set("Connection", "Upgrade")
	w.Header().Set("Upgrade", "websocket")
	w.Header().Set(webSocketVersion, "13")
	w.WriteHeader(http.StatusUpgradeRequired)
	return nil
}

// RFC 9110 section 7.8. Sending Upgrade also requires its connection option.
func TestUpgradeConnectionOption(t *testing.T) {
	for _, tc := range []struct{ connection, outcome string }{
		{"", "fail"}, {"close", "fail"}, {"keep-alive, uPgRaDe", "pass"}, {"Upgrade, close", "pass"},
	} {
		r := versionRefusal(t, "websocket", tc.connection)
		expectRule(t, r, "R9110-7.8-01.01", "unsupported-version", tc.outcome)
	}
}

func versionRefusal(t *testing.T, upgrade, connection string) Report {
	t.Helper()
	return openingOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get(webSocketVersion) == "99" {
			if upgrade != "" {
				w.Header().Set("Upgrade", upgrade)
			}
			if connection != "" {
				w.Header().Set("Connection", connection)
			}
			w.Header().Set(webSocketVersion, "13")
			w.WriteHeader(http.StatusUpgradeRequired)
			return
		}
		if c, _, _, err := ws.UpgradeHTTP(q, w); err == nil {
			_ = c.Close()
		}
	})
}

// RFC 9110 section 7.8 applies even when RFC 6455 section 4.2.2
// leaves decoding a malformed key unobservable.
func TestUpgradeFieldsOnAcceptedKey(t *testing.T) {
	r := openingOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if strings.HasPrefix(q.Header.Get(webSocketKey), "!") {
			raw(t, w, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: "+acceptValue(q.Header.Get(webSocketKey))+"\r\n\r\n")
			return
		}
		if c, _, _, err := ws.UpgradeHTTP(q, w); err == nil {
			_ = c.Close()
		}
	})
	expectScenarioGap(t, r, openingRule, "invalid-base64-key", "unobservable")
	expectRule(t, r, upgradeConnectionRule, "invalid-base64-key", "fail")
}

// RFC 9112 section 4. A missing SP does not obscure the 400 or 101.
func TestOpeningWithoutStatusSpace(t *testing.T) {
	r := openingOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get(webSocketVersion) == "99" {
			raw(t, w, "HTTP/1.1 400\r\nContent-Length: 0\r\n\r\n")
			return
		}
		if q.Header.Get(webSocketKey) == "" {
			raw(t, w, "HTTP/1.1 101\r\n\r\n")
			return
		}
		if c, _, _, err := ws.UpgradeHTTP(q, w); err == nil {
			_ = c.Close()
		}
	})
	expectRule(t, r, statusLine, "unsupported-version", "fail")
	expectRule(t, r, supportedVersionRule, "unsupported-version", "fail")
	expectRule(t, r, statusLine, "missing-key", "fail")
	expectRule(t, r, openingRule, "missing-key", "fail")
}

// RFC 9112 section 5.2. Report folding independently from the unfolded options.
func TestFoldedOpeningFields(t *testing.T) {
	r := openingOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get(webSocketVersion) == "99" {
			raw(t, w, "HTTP/1.1 426 Upgrade Required\r\nConnection: keep-alive,\r\n Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 12,\r\n 13\r\nContent-Length: 0\r\n\r\n")
			return
		}
		if c, _, _, err := ws.UpgradeHTTP(q, w); err == nil {
			_ = c.Close()
		}
	})
	expectRule(t, r, "R9112-5.2-01.01", "unsupported-version", "fail")
	expectRule(t, r, upgradeConnectionRule, "unsupported-version", "pass")
	expectRule(t, r, supportedVersionRule, "unsupported-version", "pass")
}

// RFC 6455 section 4.2.2. A 101 still has required fields when decoding is optional.
func TestBareSwitchOnMalformedKey(t *testing.T) {
	r := openingOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if strings.HasPrefix(q.Header.Get(webSocketKey), "!") {
			raw(t, w, "HTTP/1.1 101 Switching Protocols\r\n\r\n")
			return
		}
		if c, _, _, err := ws.UpgradeHTTP(q, w); err == nil {
			_ = c.Close()
		}
	})
	expectScenarioGap(t, r, openingRule, "invalid-base64-key", "unobservable")
	for _, id := range []string{"R6455-4.2.2-08.02", "R6455-4.2.2-08.03", "R6455-4.2.2-09.04"} {
		expectRule(t, r, id, "invalid-base64-key", "fail")
	}
}

// RFC 9112 section 4. Record a complete bad line even if its status cannot be used.
func TestOpeningBadStatusDigits(t *testing.T) {
	r := openingOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get(webSocketVersion) == "99" {
			raw(t, w, "HTTP/1.1 40X Bad\r\n\r\n")
			return
		}
		if c, _, _, err := ws.UpgradeHTTP(q, w); err == nil {
			_ = c.Close()
		}
	})
	expectRule(t, r, statusLine, "unsupported-version", "fail")
	expectScenarioGap(t, r, openingVersionRule, "unsupported-version", "blocked")
}

// RFC 6455 section 4.2.2. Key decoding and negotiation are independent.
func TestUnsolicitedNegotiationOnBadKey(t *testing.T) {
	r := openingOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		key := q.Header.Get(webSocketKey)
		if strings.HasPrefix(key, "!") || key == "" {
			raw(t, w, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: "+acceptValue(key)+"\r\nSec-WebSocket-Protocol: chat\r\nSec-WebSocket-Extensions: xyz\r\n\r\n")
			return
		}
		if c, _, _, err := ws.UpgradeHTTP(q, w); err == nil {
			_ = c.Close()
		}
	})
	for _, scenario := range []string{"invalid-base64-key", "missing-key"} {
		expectRule(t, r, "R6455-4.2.2-06.02", scenario, "fail")
		expectRule(t, r, "R6455-4.2.2-07.02", scenario, "fail")
	}
	expectScenarioGap(t, r, openingRule, "invalid-base64-key", "unobservable")
}

// RFC 6455 section 4.2.2. A wrong accept value does not hide
// unsolicited negotiation in an ordinary switching response.
func TestNegotiationWithBadAccept(t *testing.T) {
	r := openingOrigin(t, func(w http.ResponseWriter, _ *http.Request) {
		raw(t, w, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: bad\r\nSec-WebSocket-Protocol: chat\r\nSec-WebSocket-Extensions: xyz\r\n\r\n")
	})
	for _, id := range []string{"R6455-4.2.2-09.04", "R6455-4.2.2-06.02", "R6455-4.2.2-07.02"} {
		expectRule(t, r, id, "upgrade", "fail")
	}
}
