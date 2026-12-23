package verify

import (
	"net/http"
	"testing"
)

// RFC 9745 sections 2 and 4 and RFC 8594 section 3 use different date formats.
// The comparison uses the response Date, independent of the verifier clock.
func TestSunsetAndDeprecation(t *testing.T) {
	const (
		deprecation = "R9745-2.1-01.01"
		sunset      = "R8594-3-01.01"
		sequence    = "R9745-4-01.01"
		future      = "R8594-3-02.01"
		epoch       = "Thu, 01 Jan 1970 00:00:00 GMT"
		tomorrow    = "Fri, 02 Jan 1970 00:00:00 GMT"
	)
	for _, tc := range []struct{ deprecated, sunset, rule, outcome string }{
		{"@-1", tomorrow, deprecation, "pass"},
		{"@123; ext", tomorrow, deprecation, "pass"},
		{"@86400", tomorrow, sequence, "pass"},
		{"@86401", tomorrow, sequence, "fail"},
		{"@0", tomorrow, sunset, "pass"},
		{"@0", tomorrow, future, "pass"},
		{"@0", epoch, future, "warning"},
		{"@0", "@86400", sunset, "fail"},
		{epoch, tomorrow, deprecation, "fail"},
		{"1234", tomorrow, deprecation, "fail"},
	} {
		r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
			if q.Method == http.MethodHead {
				w.Header().Set("Date", epoch)
				w.Header().Set("Deprecation", tc.deprecated)
				w.Header().Set("Sunset", tc.sunset)
			}
			serveIdentity(w, q)
		})
		expectRule(t, r, tc.rule, "head", tc.outcome)
	}
}

func TestStructuredResponseFields(t *testing.T) {
	const (
		cache    = "R9211-2-01.01"
		priority = "R9218-5-01.01"
	)
	for _, tc := range []struct{ name, rule, valid, invalid string }{
		{"Cache-Status", cache, `ExampleCache; hit, "Example CDN"; fwd=uri-miss`, "123; hit"},
		{"Cache-Status", cache, `hit; ttl=2`, "(hit)"},
		{"Priority", priority, `u=3, i, extension=(1.2 "x" ?0 @123 :YQ==:)`, "U=2"},
		{"Priority", priority, "u=99, i=3", "a=:YQ:"},
		{"Priority", priority, "u=1", "u=1,"},
	} {
		for _, o := range []struct{ value, outcome string }{{tc.valid, "pass"}, {tc.invalid, "fail"}} {
			r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
				if q.Method == http.MethodHead {
					w.Header().Add(tc.name, "extension")
					w.Header().Add(tc.name, o.value)
				}
				serveIdentity(w, q)
			})
			expectRule(t, r, tc.rule, "head", o.outcome)
		}
	}
}

// RFC 9530 sections 2 and 3. HEAD carries empty content but represents ten bytes.
func TestStructuredDigests(t *testing.T) {
	const (
		content        = "R9530-2-01.01"
		representation = "R9530-3-01.01"
		empty          = "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"
		digits         = "sha-512=:u5bC/EDS1UYX1vJ2/r5XH2I6ja3wtzSFUpmw4Qf9oyz2tp8toys2RF1zaQuTy9D3v8IOD38oVT0qRCjyO3FukA==:"
	)
	for _, tc := range []struct{ body, repr, bodyResult, reprResult string }{
		{empty, digits, "pass", "pass"},
		{digits, empty, "fail", "fail"},
		{"sha-256=\"not bytes\"", "sha-512=(123)", "fail", "fail"},
		{"SHA-256=:YQ==:", "sha-512=:YQ:", "fail", "fail"},
	} {
		r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
			if q.Method == http.MethodHead {
				w.Header().Add("Content-Digest", "extension=:AQI=:")
				w.Header().Add("Content-Digest", tc.body)
				w.Header().Set("Repr-Digest", tc.repr)
			}
			serveIdentity(w, q)
		})
		expectRule(t, r, content, "head", tc.bodyResult)
		expectRule(t, r, representation, "head", tc.reprResult)
	}
}

func TestFullRepresentationDigests(t *testing.T) {
	for _, tc := range []struct{ value, outcome string }{
		{"sha-256=:hNiYd/DUBB77a/kaFvAkjy/Vc+avBcGflr7bn4gveII=:", "pass"},
		{"sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:", "fail"},
	} {
		r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
			if q.Method == http.MethodGet {
				w.Header().Set("Content-Digest", tc.value)
				w.Header().Set("Repr-Digest", tc.value)
			}
			serveIdentity(w, q)
		})
		expectRule(t, r, "R9530-2-01.01", "get", tc.outcome)
		expectRule(t, r, "R9530-3-01.01", "get", tc.outcome)
	}
}

// RFC 9530 sections 2 and 3. A one-byte range has a different content
// digest from the known ten-byte representation.
func TestStructuredRangeDigests(t *testing.T) {
	const (
		first = "sha-256=:X+zrZv/IbzjZUnhsbWlsecLbwjndTpG0ZynXOif7V+k=:"
		all   = "sha-256=:hNiYd/DUBB77a/kaFvAkjy/Vc+avBcGflr7bn4gveII=:"
	)
	for _, tc := range []struct{ body, repr, outcome string }{
		{first, all, "pass"},
		{all, first, "fail"},
	} {
		r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
			if q.Method == http.MethodGet && q.Header.Get("Range") == "bytes=0-0" && q.Header.Get("If-None-Match") == "" {
				w.Header().Set("Content-Digest", tc.body)
				w.Header().Set("Repr-Digest", tc.repr)
			}
			staticRepresentation(w, q)
		})
		expectRule(t, r, "R9530-2-01.01", "single-range", tc.outcome)
		expectRule(t, r, "R9530-3-01.01", "single-range", tc.outcome)
	}
}

// RFC 9530 section 2 also applies to a complete error response on the
// optional control request, even without a configured sample path.
func TestControlErrorDigest(t *testing.T) {
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/file/rfc-tests-absent" {
			w.Header().Set("Content-Digest", "sha-256=:AAAA:")
			w.WriteHeader(404)
			writeFixture(t, w, identity)
			return
		}
		staticRepresentation(w, q)
	})
	expectRule(t, r, "R9530-2-01.01", "missing-control", "fail")
}
