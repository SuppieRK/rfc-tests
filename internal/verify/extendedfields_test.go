package verify

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// RFC 6797 sections 6.1 and 7 distinguish the transport from field syntax.
// RFC 8470 section 5.1 forbids Early-Data on either transport.
func TestTransportResponseFields(t *testing.T) {
	const (
		grammar = "R6797-6.1-01.01"
		single  = "R6797-7.1-01.01"
		plain   = "R6797-7.2-01.01"
	)
	for _, tc := range []struct{ value, rule, outcome string }{
		{`max-age="42"; includeSubDomains; x="a;b";;`, grammar, "pass"},
		{"includeSubDomains", grammar, "fail"},
		{"max-age=42; MAX-age=20", grammar, "fail"},
		{"max-age=1; includeSubDomains=yes", grammar, "fail"},
		{"max-age=0", single, "fail"},
	} {
		s := httptest.NewTLSServer(closeCoded(func(w http.ResponseWriter, q *http.Request) {
			if q.Method == http.MethodHead {
				w.Header().Add("Strict-Transport-Security", tc.value)
				if tc.rule == single {
					w.Header().Add("Strict-Transport-Security", "max-age=1")
				}
			}
			serveIdentity(w, q)
		}))
		t.Cleanup(s.Close)
		target := fixture(t, s, "/file")
		opt := trustServer(t, s, &target.Endpoints[0], "http/1.1")
		r := evaluate(t, target, opt)
		expectRule(t, r, tc.rule, "head", tc.outcome)
		for _, f := range r.Findings {
			if f.Rule == plain && f.Outcome == "fail" {
				t.Fatal("TLS misclassified as plain HTTP")
			}
		}
	}
}

func TestCleartextTransportFields(t *testing.T) {
	const plain = "R6797-7.2-01.01"
	const early = "R8470-5.1-01.01"
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == http.MethodHead {
			w.Header().Set("Strict-Transport-Security", "max-age=60")
			w.Header().Set("Early-Data", "1")
		}
		serveIdentity(w, q)
	})
	expectRule(t, r, plain, "head", "fail")
	expectRule(t, r, early, "head", "fail")
}

func checkExtension(t *testing.T, name, rule string, valid, invalid []string) {
	t.Helper()
	for _, tc := range []struct {
		values []string
		want   string
	}{{valid, "pass"}, {invalid, "fail"}} {
		for _, value := range tc.values {
			t.Run(name+"/"+value, func(t *testing.T) {
				r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
					if q.Method == http.MethodHead {
						w.Header().Set(name, value)
					}
					serveIdentity(w, q)
				})
				expectRule(t, r, rule, "head", tc.want)
			})
		}
	}
}

func TestAdvertisedFormatsAndPreferences(t *testing.T) {
	checkExtension(t, "Accept-Patch", "R5789-3.1-01.01",
		[]string{`text/plain; x="a,b", application/json-patch+json`},
		[]string{"", "application", "text/plain; x =y"})
	checkExtension(t, "Preference-Applied", "R7240-3-01.01",
		[]string{`return=representation, wait, x="a,b"`},
		[]string{"", "return=minimal; p=1", "return="})
}

func TestDispositionParameters(t *testing.T) {
	checkExtension(t, "Content-Disposition", "R6266-4.1-01.01",
		[]string{`attachment; filename = "a;b"; filename*=UTF-8'en'%E2%82%AC.txt`, "attachment; filename*=iso-8859-1''%E9", "inline", "extension; x=1"},
		[]string{`attachment; filename="a"; FILENAME=b`, `attachment; filename*="UTF-8''file"`, "attachment; filename*=UTF-8''%XX", "attachment; filename*=utf-8'no_und'%20", "attachment; filename*=utf-8''%FF", "attachment; filename*=x''y", "attachment; filename", "/"})
}

func TestAlternativeServiceSyntax(t *testing.T) {
	checkExtension(t, "Alt-Svc", "R7838-3-01.01",
		[]string{"clear", `h3=":443"; ma=60; persist=1, h2="[::1]:8000"; x="a,b"`, `w%3Dx%3Ay#z="example.test:443"`},
		[]string{"", "CLEAR", `clear, h3=":443"`, `h2=:8000`, `h3="example.test"`, `h3="user@host:80"`, `h3=":abc"`, `h%33=":80"`, `h%3a=":80"`, `h3=":80"; ma=abc`, `h3=":80"; persist=2`})
}

func TestLinkTargetsAndRelations(t *testing.T) {
	checkExtension(t, "Link", "R8288-3-01.01",
		[]string{`</a,b#top>; rel="next prev"; title="a,b", <>; rel=self; ext`, `</>; rel="https://example.test/a,b"`},
		[]string{`/a; rel=next`, `</abc%>; rel=next`, `</a>; rel=next; =bad`, `</a>; rel="next`})
	checkExtension(t, "Link", "R8288-3.3-01.01",
		[]string{`</a>; rel="next prev", </b>; rel=up`},
		[]string{`</a>`, `</a>; rel=next; REL=prev`, `</a>; rel=""`, `</a>; rel=next, </b>; title=b`})
}

func TestExtendedFieldValuesPrivate(t *testing.T) {
	const marker = "verifierprivatemarker"
	r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Method == http.MethodHead {
			for name := range strings.FieldsSeq("Strict-Transport-Security Content-Disposition Link Alt-Svc Deprecation Sunset Content-Digest Repr-Digest Cache-Status Priority Accept-Patch Preference-Applied Early-Data") {
				w.Header().Set(name, marker+"=x")
			}
		}
		serveIdentity(w, q)
	})
	assertFieldPrivacy(t, r, marker)
}

// Exercise the public verifier with printable values and fixed field names.
// Limit the independent date expression to the bare RFC 9651 production.
func FuzzExtendedResponseFields(f *testing.F) {
	for _, s := range []string{"@0", "@-123", "@1234567890123456", "a=:YQ==:", "a=(1.2 ?0)", "@-", "x=\"foo\"", "</a,b>", "application/json", "clear", "h3=\":443\"", "\"no-end"} {
		f.Add(s)
	}
	date := regexp.MustCompile("^@-?[0-9]{1,15}$")
	printable := regexp.MustCompile("^[ -~]{0,256}$")
	f.Fuzz(func(t *testing.T, value string) {
		if !printable.MatchString(value) || strings.Trim(value, " ") != value || strings.Contains(value, ";") {
			t.Skip()
		}
		r := publicOrigin(t, func(w http.ResponseWriter, q *http.Request) {
			if q.Method == http.MethodHead {
				for name := range strings.FieldsSeq("Content-Disposition Link Alt-Svc Deprecation Sunset Content-Digest Repr-Digest Cache-Status Priority Accept-Patch Preference-Applied") {
					w.Header().Set(name, value)
				}
			}
			serveIdentity(w, q)
		})
		expectRule(t, r, "R9745-2.1-01.01", "head", grammarOutcome(date.MatchString(value)))
	})
}
