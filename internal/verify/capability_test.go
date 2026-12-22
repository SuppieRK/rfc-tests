package verify

import (
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// RFC 9110 sections 9.1 and 15.6.2. A plain HEAD after a successful GET.
func TestHeadNotImplemented(t *testing.T) {
	handler := func(w http.ResponseWriter, q *http.Request) {
		if q.Method == http.MethodHead {
			w.WriteHeader(http.StatusNotImplemented)
			return
		}
		serveIdentity(w, q)
	}
	h2, opt2 := http2Fixture(t, "http2", true, handler)
	h3, opt3 := http3Fixture(t, "http3", handler)
	for _, report := range []Report{publicOrigin(t, handler), evaluate(t, h2, opt2), evaluate(t, h3, opt3)} {
		expectRule(t, report, "R9110-9.1-06.01", "head", "fail")
	}
}

func TestHeadRestrictionIsInconclusive(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == http.MethodHead {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		serveIdentity(w, q)
	})
	expectCoverageGap(t, r, "R9110-9.1-06.01", "not-exercised")
}

// RFC 9112 section 3.2.2. Only target form changes between the requests.
func TestAbsoluteFormRejected(t *testing.T) {
	for _, code := range []int{400, 403} {
		r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
			if q.URL.IsAbs() {
				w.WriteHeader(code)
				return
			}
			serveIdentity(w, q)
		})
		const id = "R9112-3.2.2-03.01"
		if code == 400 {
			expectRule(t, r, id, "absolute-form", "fail")
		} else {
			expectCoverageGap(t, r, id, "unobservable")
		}
	}
}

// RFC 9112 section 9.6. A complete denial after the two successful
// controls cannot establish whether a half-close cancelled the request.
func TestHalfCloseDenied(t *testing.T) {
	var gets atomic.Int32
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "GET" && gets.Add(1) > 2 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		serveIdentity(w, q)
	})
	expectCoverageGap(t, r, "R9112-9.6-05.02", "unobservable")
}

// RFC 9112 section 3.2.2. A silent close cannot explain a refusal.
// A timeout leaves the exchange unfinished.
func TestAbsoluteFormNoResponse(t *testing.T) {
	for _, tc := range []struct{ end, state string }{
		{"EOF", "unobservable"}, {"reset", "unobservable"}, {"timeout", "blocked"},
	} {
		t.Run(tc.end, func(t *testing.T) {
			s := httptest.NewServer(closeCoded(silentAbsoluteForm(t, tc.end)))
			defer s.Close()
			r := evaluate(t, fixture(t, s, "/file"), Options{Timeout: 300 * time.Millisecond})
			expectCoverageGap(t, r, "R9112-3.2.2-03.01", tc.state)
		})
	}
}

// RFC 9112 section 9.6. A silent EOF after the controls does not
// prove whether the origin cancelled the half-closed GET.
func TestHalfCloseSilent(t *testing.T) {
	var gets atomic.Int32
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "GET" && gets.Add(1) > 2 {
			raw(t, w, "")
			return
		}
		serveIdentity(w, q)
	})
	expectCoverageGap(t, r, "R9112-9.6-05.02", "unobservable")
}

func silentAbsoluteForm(t *testing.T, end string) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, q *http.Request) {
		if !q.URL.IsAbs() || q.Method != "GET" {
			serveIdentity(w, q)
			return
		}
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer closeFixture(t, c)
		switch end {
		case "reset":
			if err := c.(*net.TCPConn).SetLinger(0); err != nil {
				t.Error(err)
			}
		case "timeout":
			waitForClientClose(t, c)
		}
	}
}
