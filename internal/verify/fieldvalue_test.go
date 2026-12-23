package verify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// Isolate each field in a sample scope. A pass from a different request
// must never satisfy the field assertion.
func sampleResponse(t *testing.T, reply string) Report {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/sample" {
			raw(t, w, reply)
			return
		}
		w.WriteHeader(404)
	}))
	defer server.Close()
	target := fixture(t, server, "/file")
	target.Suites["http1"][0].SamplePaths = []string{"/sample"}
	return evaluate(t, target, Options{})
}

func TestCoreFieldValues(t *testing.T) {
	const prefix = "HTTP/1.1 200 OK\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\nConnection: close\r\n"
	const suffix = "\r\nContent-Length: 0\r\n\r\n"
	control := sampleResponse(t, prefix+"X-Example: valid"+suffix)
	baseline := map[string]bool{}
	for _, f := range control.Findings {
		if f.Outcome == "fail" || f.Outcome == "warning" {
			baseline[f.Rule] = true
		}
	}
	for _, tc := range []struct{ name, fields, rule, outcome string }{
		{"R1", "Content-Type: text", "R9110-8.3-02.01", "fail"},
		{"R2", "Content-Type: text/plain; charset =utf-8", "R9110-8.3-02.01", "fail"},
		{"R3", "Content-Type: text/plain; x=a@b", "R9110-8.3-02.01", "fail"},
		{"R4", "Content-Type: text/plain; x=\"a", "R9110-8.3-02.01", "fail"},
		{"R7", "Content-Encoding: Identity", "R9110-8.4-05.02", "warning"},
		{"R7valid", "Content-Encoding: br", "R9110-8.4-05.02", "pass"},
		{"R8", "Content-Language: en_US", "R9110-8.5-02.01", "fail"},
		{"R9", "Content-Location: /a b", "R9110-8.7-02.01", "fail"},
		{"R10", "Location: /a b", "R9110-10.2.2-02.01", "fail"},
		{"R11", "Accept-Ranges: by tes", "R9110-14.3-02.01", "fail"},
		{"R12", "Retry-After: soon", "R9110-10.2.3-03.01", "fail"},
		{"R13", "Server: demo (open", "R9110-10.2.4-02.01", "fail"},
		{"R14", "Vary: Accept Encoding", "R9110-12.5.5-02.01", "fail"},
		{"R15", "Vary: Accept,, Origin", "R9110-5.6.1.1-01.01", "fail"},
		{"R15split", "Vary: Accept\r\nVary: , Origin", "R9110-5.6.1.1-01.01", "fail"},
		{"R16", "Allow: GET POST", "R9110-10.2.1-02.01", "fail"},
		{"R19", "Cache-Control: max-age=\"60\"", "R9111-5.2.2.1-04.01", "fail"},
		{"R20", "Cache-Control: max-age=1.5", "R9111-5.2.2.1-04.01", "fail"},
		{"R21", "Cache-Control: private=Cookie", "R9111-5.2.2.7-06.01", "warning"},
		{"R22", "Cache-Control: max-age=\"60", "R9111-5.2-05.01", "fail"},
		{"R23", "Expires: 0", "R9111-5.3-04.01", "fail"},
		{"R24", "Age: -1", "R9111-5.1-02.01", "fail"},
		{"R25", "Set-Cookie: =novalue; Path", "R6265-4.1.1-01.01", "warning"},
		{"R32", "Bad Name: value", "R9112-5-01.01", "fail"},
		{"R33", "X-Example: abc\r\n def", "R9112-5.2-01.01", "fail"},
		{"R36list", "Vary: A,  B", "R9110-5.6.3-02.01", "warning"},
		{"R36param", "Content-Type: text/xml;\tx=y", "R9110-5.6.3-02.01", "warning"},
		{"R37", "Server: a\tb", "R9110-5.6.3-03.01", "warning"},
		{"R41", "WWW-Authenticate: Scheme a=1, A=2", "R9110-11.2-04.01", "fail"},
		{"R42", "WWW-Authenticate: Scheme realm=myrealm", "R9110-11.5-05.01", "fail"},
		{"R43", "Authentication-Info: invalid", "R9110-11.6.3-03.01", "fail"},
		{"R43ok", "Authentication-Info: nextnonce=\"a,b\", ext=abc", "R9110-11.6.3-03.01", "pass"},
		{"R44", "Accept-Encoding: gzip;q=1.1", "R9110-12.5.3-05.01", "fail"},
		{"R46", "Accept-Encoding: br;q=0.1234", "R9110-12.4.2-04.01", "fail"},
		{"R51", "Content-Type: multipart/form-data; boundary=\"abc@\"", "R2046-5.1-01.01", "fail"},
		{"R51missing", "Content-Type: multipart/mixed", "R2046-5.1-01.01", "fail"},
		{"R52", "Cache-Control: must-understand", "R9111-5.2.2.3-02.01", "warning"},
		{"R52ok", "Cache-Control: must-understand\r\nCache-Control: No-Store", "R9111-5.2.2.3-02.01", "pass"},
		{"F19", "WWW-Authenticate: Basic charset=\"UTF-8\"", "R7617-2-01.01", "fail"},
		{"F19charset", "WWW-Authenticate: Basic realm=\"demo\", charset=latin1", "R7617-2-01.01", "fail"},
		{"F19ok", "WWW-Authenticate: Basic realm=\"demo\", charset=\"utf-8\"", "R7617-2-01.01", "pass"},
		{"F20", "WWW-Authenticate: Digest realm=\"a\", nonce=token, qop=\"auth\"", "R7616-3.3-01.01", "fail"},
		{"F20alg", "WWW-Authenticate: Digest realm=\"a\", qop=\"auth\", algorithm=\"MD5\"", "R7616-3.3-01.01", "fail"},
		{"digestMissingQop", `WWW-Authenticate: Digest realm="a", nonce="token"`, "R7616-3.3-01.01", "fail"},
		{"digestEmptyQop", "WWW-Authenticate: Digest realm=\"a\", nonce=\"token\", qop=\"\"", "R7616-3.3-01.01", "fail"},
		{"digestOption", "WWW-Authenticate: Digest realm=\"r\", nonce=\"n\", qop=\"auth int\"", "R7616-3.3-01.01", "fail"},
		{"digestUserhash", "WWW-Authenticate: Digest realm=\"r\", nonce=\"n\", qop=\"auth\", userhash=maybe", "R7616-3.3-01.01", "fail"},
		{"digestExtension", "WWW-Authenticate: Digest realm=\"r\", nonce=\"n\", qop=\"auth, ext-token\", userhash=true", "R7616-3.3-01.01", "pass"},
		{"digestCharset", "WWW-Authenticate: Digest realm=\"a\", nonce=\"token\", qop=\"auth\", charset=x", "R7616-3.3-01.01", "fail"},
		{"F20ok", "WWW-Authenticate: Digest realm=\"a\", nonce=\"token\", qop=\"auth,auth-int\", algorithm=SHA-256, charset=utf-8", "R7616-3.3-01.01", "pass"},
		{"F21", "WWW-Authenticate: Digest realm=\"a\", qop=\"auth\", algorithm=SHA-256\r\nWWW-Authenticate: Digest realm=\"b\", qop=\"auth\", algorithm=sha-256", "R7616-3.7-01.01", "fail"},
		{"F21ok", "WWW-Authenticate: Digest realm=\"a\", qop=\"auth\", algorithm=SHA-256, Digest realm=\"b\", qop=\"auth\", algorithm=MD5", "R7616-3.7-01.01", "pass"},
		{"age", "Age: 000", "R9111-5.1-02.01", "pass"},
		{"allowEmpty", "Allow:", "R9110-10.2.1-02.01", "pass"},
		{"bws", "WWW-Authenticate: Scheme realm = \"demo\"", "R9110-5.6.3-05.01", "fail"},
		{"cacheArg", "Cache-Control: no-store=1", "R9111-5.2-06.01", "fail"},
		{"cacheExt", "Cache-Control: foo=\"bar,baz\", baz", "R9111-5.2-05.01", "pass"},
		{"challenge", "WWW-Authenticate: Scheme a=\"open", "R9110-11.6.1-02.01", "fail"},
		{"coding", "Content-Encoding: g zip", "R9110-8.4-02.01", "fail"},
		{"connection", "Connection: bad option", "R9110-7.6.1-02.02", "fail"},
		{"cookieRelative", "Set-Cookie: x=1; Expires=yesterday", "R6265-4.1.1-01.01", "warning"},
		{"cookieHyphens", "Set-Cookie: x=1; expires=Wed, 09-Jun-2021 10:18:14 GMT", "R6265-4.1.1-01.01", "warning"},
		{"cookieExpires", "Set-Cookie: x=1; Expires=Wed, 09 Jun 2021 10:18:14 GMT; Secure", "R6265-4.1.1-01.01", "pass"},
		{"cookieAge", "Set-Cookie: a=b; Max-Age=0", "R6265-4.1.1-01.01", "warning"},
		{"cookieAttr", "Set-Cookie: x=1; Foo=bar; FOO=baz", "R6265-4.1.1-02.01", "warning"},
		{"cookieCase", "Set-Cookie: x=1\r\nSet-Cookie: X=2", "R6265-4.1.1-03.01", "pass"},
		{"cookieName", "Set-Cookie: x=1\r\nSet-Cookie: x=2", "R6265-4.1.1-03.01", "warning"},
		{"cookieSeparate", "Set-Cookie: a=b\r\nSet-Cookie: x=\"y\"; Path=/; Max-Age=60; HttpOnly; Secure; SameSite=Lax", "R6265-4.1.1-01.01", "pass"},
		{"delay", "Retry-After: 18446744073709551616", "R9110-10.2.3-03.01", "pass"},
		{"escaped", "Content-Type: text/plain;x=\"a\\b\"", "R9110-5.6.4-05.01", "warning"},
		{"expires", "Expires: Sun, 06 Nov 1994 08:49:37 GMT", "R9111-5.3-04.01", "pass"},
		{"fragment", "Content-Location: /a#b", "R9110-8.7-02.01", "fail"},
		{"infoBWS", "Authentication-Info: key =token", "R9110-5.6.3-05.01", "fail"},
		{"ipv6", "Content-Location: //[::1]/a:b", "R9110-8.7-02.01", "pass"},
		{"lang", "Content-Language: i-klingon,zh-Hant-HK,fr-CA-u-nu-latn-x-a,x-a", "R9110-8.5-02.01", "pass"},
		{"multi", "WWW-Authenticate: First, Second dG9rZW4=, Third realm=\"one,two\", q=\"x\"", "R9110-11.6.1-02.01", "pass"},
		{"emptyCharset", "WWW-Authenticate: Basic realm=\"demo\", charset=", "R9110-11.6.1-02.01", "fail"},
		{"multiRealm", "WWW-Authenticate: A realm=\"one\", B realm=\"two\"", "R9110-11.2-04.01", "pass"},
		{"noCache", "Cache-Control: no-cache=Cookie", "R9111-5.2.2.4-07.01", "warning"},
		{"pairOK", "Content-Type: text/plain; x=\"a\\\"b\"", "R9110-5.6.4-05.01", "pass"},
		{"private", "Cache-Control: private=\"A,B\"", "R9111-5.2.2.7-06.01", "pass"},
		{"product", "Server: demo/2 (a (b)\\), c) other/3", "R9110-10.2.4-02.01", "pass"},
		{"protocol", "Connection: upgrade\r\nUpgrade: HTTP/2.0, example", "R9110-7.8-03.01", "pass"},
		{"query", "Location: /foo?x=%xy", "R9110-10.2.2-02.01", "fail"},
		{"smax", "Cache-Control: s-maxage=-1", "R9111-5.2.2.10-05.01", "fail"},
		{"trailer", "Trailer: x bad", "R9110-6.6.2-02.01", "fail"},
		{"upgrade", "Connection: upgrade\r\nUpgrade: demo/", "R9110-7.8-03.01", "fail"},
		{"uri", "Location: #top", "R9110-10.2.2-02.01", "pass"},
		{"validBoundary", "Content-Type: multipart/form-data; boundary=\"a b:c\"", "R2046-5.1-01.01", "pass"},
		{"validList", "Vary: Accept\r\nVary: Origin", "R9110-5.6.1.1-01.01", "pass"},
		{"validQuotes", "Content-Type: text/plain;;charset=\"utf-8\";x=\"foo,\\\"bar\"", "R9110-8.3-02.01", "pass"},
		{"weights", "Accept-Encoding: gzip; Q=1.000, identity;q=0., *;q=0.333", "R9110-12.5.3-05.01", "pass"},
	} {
		field, _, _ := strings.Cut(tc.fields, ":")
		t.Run(field+"/"+tc.name, func(t *testing.T) {
			r := sampleResponse(t, prefix+tc.fields+suffix)
			checkFieldDelta(t, r, baseline, tc.rule)
			expectSampleField(t, r, tc.rule, tc.outcome)
		})
	}
}

// The same synthetic marker exercises every checked field in one
// response, including legacy checks that also consume those fields.
func TestCoreFieldValuesPrivate(t *testing.T) {
	const marker = "verifierprivatemarker"
	var head strings.Builder
	head.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n")
	for name := range strings.FieldsSeq("Content-Type Content-Encoding Content-Language Content-Location Location Age Accept-Ranges Allow Trailer Vary Retry-After Expires Server Cache-Control Connection Upgrade Accept-Encoding Authentication-Info WWW-Authenticate Set-Cookie Date Last-Modified Transfer-Encoding Content-Length") {
		head.WriteString(name + ": " + marker + "=x\r\n")
	}
	r := sampleResponse(t, head.String()+"\r\n")
	assertFieldPrivacy(t, r, marker)
}

func assertFieldPrivacy(t *testing.T, r Report, marker string) {
	t.Helper()
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(data)), marker) {
		for _, finding := range r.Findings {
			encoded, _ := json.Marshal(finding)
			if strings.Contains(strings.ToLower(string(encoded)), marker) {
				t.Errorf("raw value disclosed by %s", finding.Rule)
			}
		}
		t.Fatal("report contains private field data")
	}
}

func TestMethodNotAllowedNeedsAllow(t *testing.T) {
	r := sampleResponse(t, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
	expectRule(t, r, "R9110-10.2.1-01.01", "sample", "fail")
}

// Fuzz only field value bytes. Keep names, line breaks and the public
// origin fixed. The same bytes reach the different sender grammars.
func FuzzCoreResponseFields(f *testing.F) {
	for _, seed := range []string{"0", "-1", "en-US", "a (nested (comment))", "x, y", "\"a,b\"", "1.0000", "/a%20b#c", "\"a\\\"b\"", "\"no-end"} {
		f.Add(seed)
	}
	seconds := regexp.MustCompile("^[0-9]+$")
	tokenOrQuoted := regexp.MustCompile("^(?:[!#$%&'*+.^_`|~A-Za-z0-9-]+|\"(?:[ !#-\\[\\]-~\\t]|\\\\[\\t -~])*\")$")
	f.Fuzz(func(t *testing.T, value string) {
		if len(value) > 256 || strings.Trim(value, " \t") != value || strings.ContainsAny(value, ";\r\n") {
			t.Skip()
		}
		for _, b := range []byte(value) {
			if b != '\t' && (b < 32 || b > 126) {
				t.Skip()
			}
		}
		const marker = "verifierprivatemarker"
		lines := []string{
			"Age: " + value,
			"Content-Type: text/plain; " + marker + "=" + value,
			"Set-Cookie: " + marker + "=" + value,
			"WWW-Authenticate: Scheme " + marker + "=" + value,
			"Authentication-Info: " + marker + "=" + value,
			"Cache-Control: " + marker + "=" + value,
			"Accept-Encoding: " + marker + ";q=" + value,
			"Content-Language: " + value,
			"Location: " + value,
			"Server: " + marker + " " + value,
		}
		r := sampleResponse(t, "HTTP/1.1 200 OK\r\n"+strings.Join(lines, "\r\n")+"\r\nContent-Length: 0\r\n\r\n")
		assertFieldPrivacy(t, r, marker)
		expectRule(t, r, "R9111-5.1-02.01", "sample", grammarOutcome(seconds.MatchString(value)))
		expectRule(t, r, "R9110-8.3-02.01", "sample", grammarOutcome(tokenOrQuoted.MatchString(value)))
	})
}

func grammarOutcome(ok bool) string {
	if ok {
		return "pass"
	}
	return "fail"
}

func checkFieldDelta(t *testing.T, r Report, baseline map[string]bool, rule string) {
	t.Helper()
	if baseline[rule] {
		t.Fatalf("control already triggered %s", rule)
	}
	for _, f := range r.Findings {
		// Obsolete folding also breaks the HTTP/1.1 field line grammar.
		if rule == "R9112-5.2-01.01" && f.Rule == "R9112-5-01.01" {
			continue
		}
		if (f.Outcome == "fail" || f.Outcome == "warning") && !baseline[f.Rule] && f.Rule != rule {
			t.Errorf("also triggered %s %s", f.Rule, f.Outcome)
		}
	}
}

// Verify the valid cases in isolation. Unrelated requests cannot
// contribute a pass on the sample path.
func TestCoreFieldValuesSample(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path != "/sample" {
			w.WriteHeader(404)
			return
		}
		raw(t, w, strings.Join([]string{
			"HTTP/1.1 200 OK", "Date: Sun, 06 Nov 1994 08:49:37 GMT", "Connection: close", "Content-Length: 0",
			"Accept-Ranges: bytes, other", "Allow:", "Trailer: X-Example", "Vary: Accept, Origin",
			"Accept-Encoding: gzip;q=1.000, *;q=0", "Content-Encoding: custom",
			"Server: a (b (c))", "Content-Type: text/plain;;charset=\"utf-8\"", "Location: #top",
			"Cache-Control: max-age=60, s-maxage=120, no-cache=\"A, B\", private=\"Foo\", must-revalidate, ext=\"a,b\"",
			"Set-Cookie: x=1; Path=/; HttpOnly", "WWW-Authenticate: Basic realm=\"one\"", "", "",
		}, "\r\n"))
	}))
	defer server.Close()
	target := fixture(t, server, "/file")
	target.Suites["http1"][0].SamplePaths = []string{"/sample"}
	r := evaluate(t, target, Options{})
	for id := range strings.FieldsSeq("R9110-14.3-02.01 R9110-10.2.1-02.01 R9110-6.6.2-02.01 R9110-12.5.5-02.01 R9110-7.6.1-02.02 R9110-12.4.2-04.01 R9110-8.4-02.01 R9110-5.6.3-03.01 R9110-8.3-02.01 R9110-10.2.2-02.01 R9111-5.2.2.1-04.01 R9111-5.2.2.10-05.01 R9111-5.2.2.4-07.01 R9111-5.2.2.7-06.01 R9111-5.2-06.01 R6265-4.1.1-02.01 R9110-11.5-05.01 R9110-5.6.3-05.01") {
		expectRule(t, r, id, "sample", "pass")
	}
	for _, finding := range r.Findings {
		if finding.Scenario == "sample" && (finding.Rule == "R9111-5.1-02.01" || finding.Outcome == "fail" || finding.Outcome == "warning") {
			t.Fatalf("unexpected sample result %s %s", finding.Rule, finding.Outcome)
		}
	}
}

// One field can contain both conforming and malformed parameters.
func expectSampleField(t *testing.T, r Report, rule, outcome string) {
	t.Helper()
	found := false
	for _, f := range r.Findings {
		if f.Scenario != "sample" || f.Rule != rule {
			continue
		}
		if f.Outcome == outcome {
			found = true
		} else if f.Outcome != "pass" {
			t.Errorf("%s sample: unexpected %s (%s)", rule, f.Outcome, f.Observed)
		}
	}
	if !found {
		t.Fatalf("missing %s sample %s", rule, outcome)
	}
}
