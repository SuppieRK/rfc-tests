package verify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/SuppieRK/rfc-tests/contracts"
)

const (
	uploadBytes    = "0123456789"
	uploadBoundary = "rfc-tests-1"
	uploadType     = "multipart/form-data; boundary=" + uploadBoundary
	uploadPart     = "Content-Disposition: form-data; name=\"file\"; filename=\"file.txt\"\r\n"
	uploadPartType = "Content-Type: application/octet-stream\r\n"
)

type uploadCase struct {
	name, id, media, body, want string
	split, repeatType           bool
}

func controlUpload() uploadCase {
	return uploadCase{
		name: "control", media: uploadType, want: uploadBytes,
		body: "--" + uploadBoundary + "\r\n" + uploadPart + uploadPartType + "\r\n" + uploadBytes + "\r\n--" + uploadBoundary + "--\r\n",
	}
}

func uploadForms() []uploadCase {
	const media = "multipart/form-data"
	const parameter = "; boundary="
	const alphabet = "a'()+_,-./:=? z"
	const limits = "R2046-5.1.1-01.02"
	longest := strings.Repeat("x", 70)
	split := controlUpload()
	split.name, split.id, split.split = "split-delimiter", "R2046-5.1.1-04.04", true
	return []uploadCase{
		uploadWithType("media-case", "R9110-8.3.1-03.01", "Multipart/Form-Data"+parameter+uploadBoundary, uploadBoundary),
		uploadWithType("parameter-case", "R9110-5.6.6-03.01", media+"; BoUnDaRy="+uploadBoundary, uploadBoundary),
		uploadWithType("boundary-case", "R2046-5.1.1-01.01", media+parameter+"AbC", "AbC"),
		uploadWithType("quoted-boundary", "R9110-5.6.6-04.01", media+parameter+strconv.Quote(uploadBoundary), uploadBoundary),
		uploadWithType("quoted-pair", "R9110-5.6.4-03.01", media+parameter+`"rfc\-tests"`, "rfc-tests"),
		uploadWithType("whitespace", "R9110-5.6.6-01.01", media+" \t;\t boundary="+uploadBoundary, uploadBoundary),
		uploadWithType("empty-parameter", "R9110-5.6.6-01.01", media+";"+parameter+uploadBoundary, uploadBoundary),
		uploadWithType("quoted-delimiter", "R9110-5.6.4-03.02", media+`; x="a;boundary=z"`+parameter+uploadBoundary, uploadBoundary),
		uploadWithType("boundary-alphabet", limits, media+parameter+strconv.Quote(alphabet), alphabet),
		uploadWithType("boundary-1", limits, media+parameter+"a", "a"),
		uploadWithType("boundary-70", limits, media+parameter+longest, longest),
		uploadPartChange("preamble", "R2046-5.1.1-02.01", controlUpload().body, "preamble\r\n"+controlUpload().body+"epilogue\r\n"),
		uploadPartChange("padding", "R2046-5.1.1-03.01", uploadBoundary+"\r\n", uploadBoundary+" \t\r\n"),
		uploadPartChange("inline-delimiter", "R2046-5.1.1-04.01", uploadBytes, "before--"+uploadBoundary+"after"),
		uploadPartChange("trailing-crlf", "R2046-5.1.1-04.02", uploadBytes, uploadBytes+"\r\n"),
		uploadPartChange("part-case", "R2045-5.1-01.01", "Content-Disposition: form-data; name=", "content-DISPOSITION: Form-Data; NAME="),
		uploadPartChange("part-extension", "R7578-4.8-01.01", uploadPartType, uploadPartType+"X-Note: ignored\r\n"),
		uploadPartChange("part-no-type", "R7578-4.4-01.01", uploadPartType, ""),
		uploadPartChange("part-order", "R7578-4.2-01.01", uploadPart, "Content-Disposition: form-data; name=\"note\"\r\n\r\nnote\r\n--"+uploadBoundary+"\r\n"+uploadPart),
		uploadPartChange("part-fold", "R2046-5.1-02.01", "form-data; name=", "form-data;\r\n name="),
		uploadPartChange("part-token", "R2045-5.1-02.01", "name=\"file\"", "name=file"),
		uploadPartChange("escaped-filename", "R2045-5.1-03.01", "file.txt", "a\\\"b.txt"),
		uploadPartChange("empty-file", "R2046-5.1.1-05.01", uploadBytes, ""),
		uploadPartChange("near-delimiter", "R2046-5.1.1-04.03", uploadBytes, "before\r\n--rfc-tests-2\r\nafter"),
		split,
	}
}

func uploadWithType(name, id, media, boundary string) uploadCase {
	c := controlUpload()
	c.name, c.id, c.media = name, id, media
	c.body = strings.ReplaceAll(c.body, uploadBoundary, boundary)
	return c
}

// Readiness establishes the route. Repeat the control with the same
// framing as each series before attributing any difference to the form.
func (o Options) uploadReady(ctx context.Context, j contracts.Job) bool {
	x := o.postUpload(ctx, j, audit{}, controlUpload(), false)
	return uploadComplete(x) && x.echoes(uploadBytes)
}

func uploadComplete(x observation) bool {
	return x.err == nil && (x.framedStream() || x.delimited("POST"))
}

func (r *Report) checkUpload(ctx context.Context, o Options, i int, j contracts.Job) {
	r.uploadSeries(ctx, o, i, j, false)
	if j.Category == "http1" {
		r.uploadSeries(ctx, o, i, j, true)
	}
}

func (r *Report) uploadSeries(ctx context.Context, o Options, i int, j contracts.Job, chunked bool) {
	suffix := ""
	if chunked {
		suffix = "-chunked"
	}
	a := audit{r, i, "upload-control" + suffix, "POST " + j.Fixture.Path + " with a multipart file"}
	control := o.postUpload(ctx, j, a, controlUpload(), chunked)
	complete := uploadComplete(control)
	ready := complete && control.echoes(uploadBytes)
	if ready && j.Category != "http1" {
		r.checkUploadLengths(ctx, o, i, j)
	}
	for _, c := range append(uploadForms(), uploadRecoveryForms()...) {
		a.scenario = "upload-" + c.name + suffix
		if !complete {
			a.block(c.id, "No complete multipart control response")
			continue
		}
		if !ready {
			r.gap(i, c.id, "unobservable", a.scenario+" - multipart control did not return the test file")
			continue
		}
		a.uploadResult(c, o.postUpload(ctx, j, a, c, chunked))
	}
}

// RFC 9113 section 8.1.1 and RFC 9114 section 4.1.2. The last octet
// of the multipart body belongs to the delimiter. A second length cuts
// through the file itself so an exact echo demonstrates overreading.
func (r *Report) checkUploadLengths(ctx context.Context, o Options, i int, j contracts.Job) {
	c := controlUpload()
	short := strconv.Itoa(len(c.body) - 1)
	inFile := strconv.Itoa(strings.Index(c.body, uploadBytes) + len(uploadBytes) - 1)
	for _, test := range []struct {
		name    string
		lengths []string
	}{
		{"upload-short-length", []string{short}},
		{"upload-length-in-file", []string{inFile}},
		{"upload-invalid-length", []string{"abc"}},
		{"upload-conflicting-lengths", []string{strconv.Itoa(len(c.body)), short}},
	} {
		a := audit{r, i, test.name, fmt.Sprintf("POST %s, Content-Length fields %q, %d DATA octets", j.Fixture.Path, test.lengths, len(c.body))}
		x, err := o.uploadExchange(ctx, j, c, test.lengths)
		a.responseFrames(x, err, j.Fixture.HasClock)
		tc := malformedRequest{id2: "R9113-8.1.1-01.01", id3: "R9114-4.1.2-02.01"}
		switch test.name {
		case "upload-short-length":
			tc.undetected = true
		case "upload-length-in-file":
			tc.undetected = !x.streamFIN || !x.observation(err, j.Fixture.HasClock).echoes(uploadBytes)
		}
		a.malformedReply(tc, j.Category, x, err)
	}
}

func (a audit) uploadResult(c uploadCase, x observation) {
	if !uploadComplete(x) {
		a.block(c.id, "No usable upload response")
		return
	}
	const want = "200 with exactly the file part bytes"
	seen := "POST returned " + strconv.Itoa(x.code)
	if c.id == uploadRecoveryRule {
		a.recordUploadRecovery(x.code)
		return
	}
	switch x.code {
	case 200:
		body, err := x.content(4096)
		if err != nil {
			a.block(c.id, "Incomplete upload response")
			return
		}
		ok := string(body) == c.want
		if !ok {
			seen += " with different bytes"
		}
		a.check(c.id, want, seen, ok)
	case 400, 415, 422, 500:
		a.check(c.id, want, seen, false)
	default:
		a.r.gap(a.i, c.id, "unobservable", a.scenario+" - "+seen)
	}
}

func (o Options) postUpload(ctx context.Context, j contracts.Job, a audit, c uploadCase, chunked bool) observation {
	if j.Category != "http1" {
		return o.streamUpload(ctx, j, a, c)
	}
	extra := "Content-Type: " + c.media + "\r\n"
	if c.repeatType {
		extra += extra
	}
	parts := c.parts()
	if chunked {
		extra += "Transfer-Encoding: chunked\r\n"
		for i, s := range parts {
			parts[i] = fmt.Sprintf("%x\r\n%s\r\n", len(s), s)
		}
		parts[len(parts)-1] += "0\r\n\r\n"
	} else {
		extra += "Content-Length: " + strconv.Itoa(len(c.body)) + "\r\n"
	}
	x := o.capture(ctx, j, requestLine(j, "POST", j.Fixture.Path, extra), false, parts...)
	if a.r != nil {
		return a.checkedStatus(x)
	}
	return x
}

func (o Options) streamUpload(ctx context.Context, j contracts.Job, a audit, c uploadCase) observation {
	x, err := o.uploadExchange(ctx, j, c, nil)
	if a.r != nil {
		a.responseFrames(x, err, j.Fixture.HasClock)
	}
	if err == nil && (!x.streamFIN || len(x.data) > 4096) {
		err = errors.New("incomplete multipart response")
	}
	return x.observation(err, j.Fixture.HasClock)
}

func (o Options) uploadExchange(ctx context.Context, j contracts.Job, c uploadCase, lengths []string) (exchange, error) {
	req, err := request(ctx, j.Binding, "POST", j.Fixture.Path)
	if err != nil {
		return exchange{}, err
	}
	fields := append(requestFields(req), wireField{"content-type", c.media})
	malformed := lengths != nil
	if !malformed {
		lengths = []string{strconv.Itoa(len(c.body))}
	}
	for _, length := range lengths {
		fields = append(fields, wireField{"content-length", length})
	}
	if c.repeatType {
		fields = append(fields, wireField{"content-type", c.media})
	}
	var chunks [][]byte
	for _, part := range c.parts() {
		chunks = append(chunks, []byte(part))
	}
	return o.streamExchange(ctx, j, streamRequest{fields: fields, malformed: malformed, limit: 4096, body: chunks})
}

func uploadPartChange(name, id, old, replacement string) uploadCase {
	c := controlUpload()
	c.name, c.id = name, id
	c.body = strings.Replace(c.body, old, replacement, 1)
	if old == uploadBytes {
		c.want = replacement
	}
	return c
}

// Preserve identical multipart bytes while splitting the closing delimiter
// across two HTTP chunks, two DATA frames or two writes. TCP may coalesce them.
func (c uploadCase) parts() []string {
	if !c.split {
		return []string{c.body}
	}
	cut := strings.LastIndex(c.body, uploadBoundary) + len(uploadBoundary)/2
	return []string{c.body[:cut], c.body[cut:]}
}

// RFC 9110 section 2.4 permits recovery. None of these application-level
// variations changes HTTP message framing or requires a particular status.
const uploadRecoveryRule = "R9110-2.4-01.01"

func uploadRecoveryForms() []uploadCase {
	const media = "multipart/form-data"
	const param = media + "; boundary="
	long := strings.Repeat("x", 71)
	repeated := uploadWithType("repeated-type", uploadRecoveryRule, uploadType, uploadBoundary)
	repeated.repeatType = true
	return []uploadCase{
		uploadWithType("at-sign", uploadRecoveryRule, param+"a@b", "a@b"),
		uploadWithType("quoted-at-sign", uploadRecoveryRule, param+"\"a@b\"", "a@b"),
		uploadWithType("colon", uploadRecoveryRule, param+"a:b", "a:b"),
		uploadWithType("trailing-space", uploadRecoveryRule, param+"\"abc \"", "abc "),
		uploadWithType("boundary-71", uploadRecoveryRule, param+long, long),
		uploadWithType("empty-boundary", uploadRecoveryRule, param+"\"\"", ""),
		uploadWithType("missing-boundary", uploadRecoveryRule, media, uploadBoundary),
		uploadWithType("padded-equals", uploadRecoveryRule, media+"; boundary = abc", "abc"),
		uploadWithType("unclosed-quote", uploadRecoveryRule, param+"\"abc", "abc"),
		uploadWithType("two-boundaries", uploadRecoveryRule, param+"abc; boundary=xyz", "abc"),
		repeated,
		uploadPartChange("missing-close", uploadRecoveryRule, "\r\n--"+uploadBoundary+"--\r\n", ""),
		uploadPartChange("missing-name", uploadRecoveryRule, uploadPart, "Content-Disposition: form-data\r\n"),
	}
}

func (a audit) recordUploadRecovery(status int) {
	observed := "POST returned " + strconv.Itoa(status)
	switch {
	case status >= 200 && status < 300:
		observed = "Accepted with " + strconv.Itoa(status)
	case status >= 400 && status < 500:
		observed = "Rejected with " + strconv.Itoa(status)
	}
	a.decide(uploadRecoveryRule, "Recovery or rejection", observed, false, "info")
}

// HTTP/1.1 connections are isolated and bounded by the exchange deadline.
// Check for an early final response between writes without requiring Expect
// support. Retain every byte, including interim heads, for the normal parser.
func captureUpload(ctx context.Context, j contracts.Job, c net.Conn, parts []string) observation {
	var early bytes.Buffer
	deadline, _ := ctx.Deadline()
	for _, part := range parts {
		wait := min(5*time.Millisecond, time.Until(deadline)/10)
		if err := c.SetReadDeadline(time.Now().Add(wait)); err != nil {
			return observation{err: err}
		}
		_, err := io.Copy(&early, io.LimitReader(c, captureLimit(j)-int64(early.Len())))
		if restore := c.SetReadDeadline(deadline); restore != nil {
			return observation{err: restore}
		}
		if ctx.Err() != nil {
			return observation{err: ctx.Err()}
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) || uploadFinalStatus(early.Bytes()) {
			break
		}
		// A refused write can race a response already queued by the server.
		if _, err = io.WriteString(c, part); err != nil {
			break
		}
	}
	// Some origins drain the request before closing. A complete framed
	// response already establishes the message boundary without an EOF.
	if early.Len() > 0 {
		if x := parseWire(early.Bytes()); x.delimited("POST") {
			x.nonPersistent = j.Fixture.NonPersistent
			x.hasClock = j.Fixture.HasClock
			return x
		}
	}
	return readCapture(ctx, j, io.MultiReader(&early, c))
}

// Stop on the final status line, even if its fields are still in flight.
// A partial interim response can be waiting for client data.
func uploadFinalStatus(data []byte) bool {
	for len(data) > 0 {
		m, rest, err := lines(data)
		if m.code == 101 || m.code >= 200 {
			return true
		}
		if err != nil {
			return false
		}
		data = rest
	}
	return false
}
