package verify

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func uploadOrigin(t *testing.T, handler http.HandlerFunc) Report {
	t.Helper()
	s := httptest.NewServer(closeCoded(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path != "/upload" {
			serveIdentity(w, q)
			return
		}
		if q.Method != http.MethodPost {
			t.Errorf("upload used %s", q.Method)
		}
		handler(w, q)
	}))
	defer s.Close()
	target := fixture(t, s, "/file")
	target.Suites["http1"][0].UploadPath = "/upload"
	return evaluate(t, target, Options{})
}

func uploadEcho(w http.ResponseWriter, q *http.Request) {
	file, _, err := q.FormFile("file")
	if err != nil {
		w.WriteHeader(400)
		return
	}
	defer func() { _ = file.Close() }()
	_, _ = io.Copy(w, file)
}

func TestUploadControlAndCase(t *testing.T) {
	const id = "R9110-8.3.1-03.01"
	r := uploadOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if strings.HasPrefix(q.Header.Get("Content-Type"), "Multipart/") && len(q.TransferEncoding) > 0 {
			w.WriteHeader(415)
			return
		}
		uploadEcho(w, q)
	})
	expectRule(t, r, id, "upload-media-case", "pass")
	expectRule(t, r, id, "upload-media-case-chunked", "fail")
	blocked := uploadOrigin(t, func(w http.ResponseWriter, q *http.Request) { w.WriteHeader(404) })
	expectCoverageGap(t, blocked, id, "blocked")
}

func TestUploadOverFramedStreams(t *testing.T) {
	handler := func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path != "/upload" {
			serveIdentity(w, q)
			return
		}
		if strings.HasPrefix(q.Header.Get("Content-Type"), "Multipart/") {
			w.WriteHeader(422)
			return
		}
		uploadEcho(w, q)
	}
	h2, opt2 := http2Fixture(t, "http2", true, handler)
	h3, opt3 := http3Fixture(t, "http3", handler)
	h2.Suites["http2"][0].UploadPath = "/upload"
	h3.Suites["http3"][0].UploadPath = "/upload"
	for id, r := range map[string]Report{"R9113-8.1.1-01.01": evaluate(t, h2, opt2), "R9114-4.1.2-02.01": evaluate(t, h3, opt3)} {
		for _, name := range []string{"upload-short-length", "upload-length-in-file", "upload-invalid-length", "upload-conflicting-lengths"} {
			expectRule(t, r, id, name, "pass")
		}
		expectRule(t, r, "R9110-8.3.1-03.01", "upload-media-case", "fail")
	}
}

func TestUploadBoundaryAlternatives(t *testing.T) {
	r := uploadOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Content-Type") != "multipart/form-data; boundary=rfc-tests-1" {
			w.WriteHeader(400)
			return
		}
		uploadEcho(w, q)
	})
	for _, tc := range []struct{ id, name string }{
		{"R9110-5.6.6-03.01", "parameter-case"},
		{"R2046-5.1.1-01.01", "boundary-case"},
		{"R9110-5.6.6-04.01", "quoted-boundary"},
		{"R9110-5.6.4-03.01", "quoted-pair"},
		{"R9110-5.6.6-01.01", "whitespace"},
		{"R9110-5.6.6-01.01", "empty-parameter"},
		{"R9110-5.6.4-03.02", "quoted-delimiter"},
		{"R2046-5.1.1-01.02", "boundary-alphabet"},
		{"R2046-5.1.1-01.02", "boundary-1"},
		{"R2046-5.1.1-01.02", "boundary-70"},
	} {
		for _, suffix := range []string{"", "-chunked"} {
			expectRule(t, r, tc.id, "upload-"+tc.name+suffix, "fail")
		}
	}
}

func TestUploadPartsAndDelimiters(t *testing.T) {
	// This fixture returns successful control bytes only for the unmodified
	// form. Exercise both explicit rejection and a 200 with incorrect bytes.
	const control = "--rfc-tests-1\r\nContent-Disposition: form-data; name=\"file\"; filename=\"file.txt\"\r\nContent-Type: application/octet-stream\r\n\r\n0123456789\r\n--rfc-tests-1--\r\n"
	r := uploadOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		body, err := io.ReadAll(q.Body)
		if err != nil {
			t.Error(err)
			return
		}
		if string(body) == control {
			serveIdentity(w, q)
			return
		}
		if len(q.TransferEncoding) > 0 {
			w.WriteHeader(500)
			return
		}
		writeFixture(t, w, "wrong")
	})
	for _, tc := range []struct{ id, name string }{
		{"R2046-5.1.1-02.01", "preamble"},
		{"R2046-5.1.1-03.01", "padding"},
		{"R2046-5.1.1-04.01", "inline-delimiter"},
		{"R2046-5.1.1-04.02", "trailing-crlf"},
		{"R2045-5.1-01.01", "part-case"},
		{"R7578-4.8-01.01", "part-extension"},
		{"R7578-4.4-01.01", "part-no-type"},
		{"R7578-4.2-01.01", "part-order"},
		{"R2046-5.1-02.01", "part-fold"},
		{"R2045-5.1-02.01", "part-token"},
		{"R2045-5.1-03.01", "escaped-filename"},
		{"R2046-5.1.1-05.01", "empty-file"},
		{"R2046-5.1.1-04.03", "near-delimiter"},
	} {
		for _, suffix := range []string{"", "-chunked"} {
			expectRule(t, r, tc.id, "upload-"+tc.name+suffix, "fail")
		}
	}
}

func TestUploadSplitDelimiter(t *testing.T) {
	r := uploadOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if len(q.TransferEncoding) == 0 || q.Header.Get("Content-Type") != "multipart/form-data; boundary=rfc-tests-1" {
			if _, err := io.Copy(io.Discard, q.Body); err != nil {
				t.Error(err)
			}
			serveIdentity(w, q)
			return
		}
		c, buffer := uploadWireFixture(t, w)
		if c == nil {
			return
		}
		defer closeFixture(t, c)
		// Inspect the actual chunk boundary before net/http joins the body.
		first := fixtureUploadChunk(t, buffer.Reader)
		second := fixtureUploadChunk(t, buffer.Reader)
		if second != "" && fixtureUploadChunk(t, buffer.Reader) != "" {
			t.Error("unexpected third upload chunk")
		}
		if strings.HasSuffix(first, "\r\n--rfc-t") && second == "ests-1--\r\n" {
			writeFixture(t, c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		writeFixture(t, c, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789")
	})
	const id = "R2046-5.1.1-04.04"
	expectRule(t, r, id, "upload-split-delimiter", "pass")
	expectRule(t, r, id, "upload-split-delimiter-chunked", "fail")
}

func uploadRecoveryOrigin(t *testing.T) Report {
	t.Helper()
	return uploadOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		body, err := io.ReadAll(q.Body)
		if err != nil {
			t.Error(err)
			return
		}
		if strings.Contains(string(body), "\r\nContent-Disposition: form-data\r\n") {
			w.WriteHeader(422)
			return
		}
		if len(q.Header.Values("Content-Type")) > 1 {
			w.WriteHeader(400)
			return
		}
		serveIdentity(w, q)
	})
}

func TestUploadRecoveryIsInformational(t *testing.T) {
	r := uploadRecoveryOrigin(t)
	const id = "R9110-2.4-01.01"
	observed := map[string]string{}
	for _, f := range r.Findings {
		if f.Rule != id {
			continue
		}
		observed[f.Scenario] = f.Observed
		if f.Coverage != "info-only" || f.Outcome != "info" {
			t.Fatalf("unexpected recovery verdict %+v", f)
		}
	}
	for scenario, want := range map[string]string{
		"upload-repeated-type":        "Rejected with 400",
		"upload-missing-name":         "Rejected with 422",
		"upload-missing-name-chunked": "Rejected with 422",
		"upload-at-sign":              "Accepted with 200",
	} {
		if got := observed[scenario]; got != want {
			t.Errorf("%s got %s, want %s", scenario, got, want)
		}
	}
	if len(observed) != 26 {
		t.Fatalf("got %d informational outcomes, want 13 per framing", len(observed))
	}
}

func TestUploadObservability(t *testing.T) {
	const id = "R9110-8.3.1-03.01"
	for _, tc := range []struct{ reply, state string }{
		{"HTTP/1.1 415 Unsupported Media Type\r\nContent-Length: 3\r\n\r\nx", "blocked"},
		{"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n", "unobservable"},
		{"", "blocked"},
	} {
		r := uploadOrigin(t, func(w http.ResponseWriter, q *http.Request) {
			if strings.HasPrefix(q.Header.Get("Content-Type"), "Multipart/") {
				raw(t, w, tc.reply)
				return
			}
			uploadEcho(w, q)
		})
		expectCoverageGap(t, r, id, tc.state)
		for _, f := range r.Findings {
			if f.Rule == id {
				t.Fatalf("unexpected verdict on an inconclusive exchange: %s", f.Observed)
			}
		}
	}
}

func TestUploadReferenceForms(t *testing.T) {
	r := uploadOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		// Adapt two valid HTTP parameter spellings to the standard library's
		// MIME parser. The file bytes and part headers go through unchanged.
		media := q.Header.Get("Content-Type")
		media = strings.ReplaceAll(media, `"rfc\-tests"`, `"rfc-tests"`)
		q.Header.Set("Content-Type", strings.ReplaceAll(media, ";;", ";"))
		uploadEcho(w, q)
	})
	pass, info := 0, 0
	for _, f := range r.Findings {
		if !strings.HasPrefix(f.Scenario, "upload-") || !strings.HasPrefix(f.Expected, "200 with exactly") && f.Rule != "R9110-2.4-01.01" {
			continue
		}
		switch f.Outcome {
		case "pass":
			pass++
		case "info":
			info++
		default:
			t.Errorf("%s %s: %s", f.Rule, f.Scenario, f.Observed)
		}
	}
	// U10 has two separate cases, for the shortest and longest boundary.
	if pass != 50 || info != 26 {
		t.Fatalf("got %d passes and %d informational outcomes", pass, info)
	}
}

// The fixture sends a complete refusal as soon as the headers arrive.
// Keep its write side open until the client stops sending.
func TestUploadEarlyFinalResponse(t *testing.T) {
	r := uploadOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if !strings.HasPrefix(q.Header.Get("Content-Type"), "Multipart/") {
			if _, err := io.Copy(io.Discard, q.Body); err != nil {
				t.Error(err)
			}
			serveIdentity(w, q)
			return
		}
		c, buffer := uploadWireFixture(t, w)
		if c == nil {
			return
		}
		defer closeFixture(t, c)
		writeFixture(t, c, "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 415 Unsupported Media Type\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		if _, err := buffer.ReadByte(); !errors.Is(err, io.EOF) {
			t.Errorf("expected client to close without sending body, got %v", err)
		}
	})
	for _, scenario := range []string{"upload-media-case", "upload-media-case-chunked"} {
		expectRule(t, r, "R9110-8.3.1-03.01", scenario, "fail")
	}
}

func fixtureUploadChunk(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	size, err := r.ReadString('\n')
	if err != nil {
		t.Error(err)
		return ""
	}
	n, err := strconv.ParseUint(strings.TrimSuffix(size, "\r\n"), 16, 12)
	if err != nil {
		t.Error(err)
		return ""
	}
	data := make([]byte, n+2)
	if _, err = io.ReadFull(r, data); err != nil || string(data[n:]) != "\r\n" {
		t.Errorf("incomplete upload chunk: %v", err)
		return ""
	}
	return string(data[:n])
}

// A partial informational head must not stop a valid upload. The fixture
// completes the 103 only after receiving the application content.
func TestUploadInterimResponse(t *testing.T) {
	r := uploadOrigin(t, func(w http.ResponseWriter, q *http.Request) {
		if q.ContentLength <= 0 || !strings.HasPrefix(q.Header.Get("Content-Type"), "Multipart/") {
			uploadEcho(w, q)
			return
		}
		c, buffer := uploadWireFixture(t, w)
		if c == nil {
			return
		}
		defer closeFixture(t, c)
		writeFixture(t, c, "HTTP/1.1 103 Early Hints\r\n")
		if _, err := io.CopyN(io.Discard, buffer, q.ContentLength); err != nil {
			t.Error(err)
			return
		}
		writeFixture(t, c, "\r\nHTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789")
	})
	expectRule(t, r, "R9110-8.3.1-03.01", "upload-media-case", "pass")
}

func uploadWireFixture(t *testing.T, w http.ResponseWriter) (net.Conn, *bufio.ReadWriter) {
	t.Helper()
	c, buffer, err := w.(http.Hijacker).Hijack()
	if err != nil {
		t.Error(err)
		return nil, nil
	}
	if err = c.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Error(err)
		closeFixture(t, c)
		return nil, nil
	}
	return c, buffer
}

// RFC 9113 section 8.1.1. Only a file spanning the declared length
// establishes that the receiver consumed bytes past the boundary.
func TestUploadLengthEvidence(t *testing.T) {
	s := wireRuleServer(t, "valid")
	defer s.Close()
	target := protocolTarget(t, s, "http2", "HTTP/2")
	target.Suites["http2"][0].UploadPath = "/upload"
	r := evaluate(t, target, Options{})
	const id = "R9113-8.1.1-01.01"
	expectRule(t, r, id, "upload-short-length", "warning")
	expectRule(t, r, id, "upload-length-in-file", "fail")
	expectRule(t, r, id, "upload-invalid-length", "fail")
	expectRule(t, r, id, "upload-conflicting-lengths", "fail")
}
