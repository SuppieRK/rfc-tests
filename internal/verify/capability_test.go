package verify

import (
	"net/http"
	"sync/atomic"
	"testing"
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
