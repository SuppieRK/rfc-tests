package verify

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

const (
	gzipWeights = "R9110-12.5.3-12.01"
	gzipAlias   = "x-gzip"
)

// Replace the default identity field instead of appending to it. Keep
// compressed input and decoded output bounded independently.
func (f *fileChecks) negotiated(ctx context.Context, a audit, value string, partial bool) observation {
	j := f.job
	if j.Category == "http1" {
		extra := ""
		if partial {
			extra = "Range: bytes=0-0\r\n"
		}
		req := requestLine(j, "GET", j.Fixture.Path, extra)
		req = strings.Replace(req, "\r\nAccept-Encoding: identity\r\n", "\r\nAccept-Encoding: "+value+"\r\n", 1)
		x := f.options.observe(ctx, j, a, req, false)
		if x.end == captureStopped && x.err == nil {
			x.err = io.ErrUnexpectedEOF
		}
		return x
	}
	req, err := request(ctx, j.Binding, "GET", j.Fixture.Path)
	if err != nil {
		return observation{err: err}
	}
	fields := requestFields(req)
	for i, v := range fields {
		if v.name == "accept-encoding" {
			fields[i].value = value
		}
	}
	if partial {
		fields = append(fields, firstByte)
	}
	limit := int(captureLimit(j))
	x, err := f.options.streamExchange(ctx, j, streamRequest{fields: fields, limit: limit})
	a.responseFrames(x, err, j.Fixture.HasClock)
	if err == nil && (len(x.data) > limit || !x.streamFIN) {
		err = io.ErrUnexpectedEOF
	}
	return observation{version: x.protocol, code: x.status, fields: x.fields, body: x.data, err: err, hasClock: j.Fixture.HasClock}
}

func (f *fileChecks) gzipFile(x observation) []byte {
	codings := list(x.fields, contentEncoding)
	if x.err != nil || x.code != 200 || len(codings) != 1 || (codings[0] != "gzip" && codings[0] != gzipAlias) {
		return nil
	}
	limit := int(captureLimit(f.job))
	data, err := x.content(limit)
	if err != nil || len(data) > limit {
		return nil
	}
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil
	}
	defer func() { _ = z.Close() }()
	identity, _ := hex.DecodeString(f.job.Fixture.IdentityHex)
	decoded, err := io.ReadAll(io.LimitReader(z, int64(len(identity)+1)))
	if err != nil || !bytes.Equal(decoded, identity) {
		return nil
	}
	return data
}

func (f *fileChecks) encodingCases(ctx context.Context) {
	a := f.audit("gzip-vary", "GET with Accept-Encoding gzip")
	c := f.negotiated(ctx, a, "gzip", false)
	if c.err == nil {
		a.knownContent(c)
	}
	data := f.gzipFile(c)
	if len(data) == 0 {
		state := "unobservable"
		if c.err != nil && c.code == 0 {
			state = "blocked"
		} else if c.echoesIdentity(f.job) {
			state = "inapplicable"
		}
		if f.rangeControl {
			f.report.gap(f.scope, "R9110-14.1.2-03.01", state, "No verified gzip representation of the known file")
		}
		for _, id := range []string{gzipWeights, "R9110-12.5.5-10.01", "R9110-8.4.1-03.01", "R9110-8.4.1.3-01.01", "R9110-8.8.3-07.01"} {
			f.report.gap(f.scope, id, state, "No verified gzip representation of the known file")
		}
		return
	}
	vary := list(c.fields, "Vary")
	a.decide("R9110-12.5.5-10.01", "Vary includes Accept-Encoding or * when selective reuse is intended", fmt.Sprintf("Vary includes Accept-Encoding or *: %t", slices.Contains(vary, "accept-encoding") || slices.Contains(vary, "*")), false, "info")
	f.compareGzipTag(c)
	if f.rangeControl {
		f.codedRange(ctx, c, data)
	}
	f.encodingVariants(ctx)
}
func (f *fileChecks) compareGzipTag(c observation) {
	plain, coded := f.control.fields.Values("ETag"), c.fields.Values("ETag")
	if len(plain) == 1 && len(coded) == 1 && entityTag.MatchString(plain[0]) && entityTag.MatchString(coded[0]) && !strings.HasPrefix(plain[0], "W/") && !strings.HasPrefix(coded[0], "W/") {
		f.audit("gzip-strong-tag", "Identity and verified gzip responses for the same file").check("R9110-8.8.3-07.01", "Distinct strong entity tags", fmt.Sprintf("Strong entity tags differ: %t", plain[0] != coded[0]), plain[0] != coded[0])
	}
}

func (f *fileChecks) encodingVariants(ctx context.Context) {
	for _, tc := range []struct{ name, value string }{
		{"gzip-upper", "GZIP"}, {"gzip-alias", gzipAlias}, {"gzip-zero", "gzip;q=0"}, {"gzip-zero-uppercase-q", "gzip;Q=0"}, {"gzip-zero-space", "gzip ; q=0"}, {"gzip-zero-decimal", "gzip;q=0.000"}, {"gzip-empty", ""},
	} {
		b := f.audit(tc.name, "Accept-Encoding "+strconv.Quote(tc.value)+" after matching gzip response")
		x := f.negotiated(ctx, b, tc.value, false)
		id := codingRule(tc.value)
		if b.missingResponse(id, x) || x.err != nil {
			continue
		}
		if !b.limitedRequest(id, x.code) {
			f.codingResult(b, x, tc.value, id)
		}
	}
}

func codingRule(value string) string {
	id := gzipWeights
	switch value {
	case "GZIP":
		id = "R9110-8.4.1-03.01"
	case gzipAlias:
		id = "R9110-8.4.1.3-01.01"
	}
	return id
}

func (f *fileChecks) codingResult(b audit, x observation, value, id string) {
	codings := list(x.fields, contentEncoding)
	seen := fmt.Sprintf("Status %d, %d coding tokens, gzip present: %t", x.code, len(codings), slices.Contains(codings, "gzip") || slices.Contains(codings, gzipAlias))
	switch value {
	case "GZIP", gzipAlias:
		f.aliasResult(b, x, value, id, seen)
	case "":
		if x.code == 200 {
			b.decide(gzipWeights, "No coding preferred for an empty field", seen, false, "info")
		}
	default:
		if x.code == 200 {
			b.recommend(gzipWeights, "Avoid gzip when excluded", seen, !slices.Contains(codings, "gzip") && !slices.Contains(codings, gzipAlias))
		}
	}
}

func (f *fileChecks) codedRange(ctx context.Context, c observation, data []byte) {
	const id = "R9110-14.1.2-03.01"
	a := f.audit("gzip-range", "Range bytes=0-0 with gzip accepted")
	x := f.negotiated(ctx, a, "gzip", true)
	if a.missingResponse(id, x) {
		return
	}
	if x.err != nil {
		a.uncertain(id, "No complete coded range response")
		return
	}
	if x.code == 200 && (x.echoesIdentity(f.job) || f.gzipFile(x) != nil) {
		f.report.gap(f.scope, id, "inapplicable", "Origin ignored Range")
		return
	}
	if a.limitedRequest(id, x.code) {
		return
	}
	if rejectedVariant(x.code) || x.code == 416 {
		a.check(id, "Accept byte zero", strconv.Itoa(x.code), false)
		return
	}
	if x.code != 206 {
		return
	}
	if len(x.fields.Values(contentEncoding)) == 0 {
		plain, _ := hex.DecodeString(f.job.Fixture.IdentityHex)
		f.rangeResult(a, id, x, plain, 0, 0)
	} else if slices.Equal(list(x.fields, contentEncoding), []string{"gzip"}) && !validatorsChanged(c, x) {
		a.check(id, "Byte zero of the gzip representation with matching Content-Range", fmt.Sprintf("206 with %d Content-Range fields and %d body octets", len(x.fields.Values(contentRange)), len(x.body)), validRange(x, data, 0, 0))
	}
}

func (f *fileChecks) aliasResult(b audit, x observation, value, id, seen string) {
	// RFC 9110 section 12.5.3 permits identity without proving
	// recognition of the requested coding.
	if x.code == 200 && f.gzipFile(x) == nil {
		b.uncertain(id, "No verified gzip response for this spelling")
		return
	}
	if !rejectedVariant(x.code) && x.code != 406 && x.code != 200 {
		return
	}
	if value == "GZIP" {
		b.check(id, "Accept uppercase GZIP", seen, x.code == 200)
	} else {
		b.recommend(id, "Accept x-gzip", seen, x.code == 200)
	}
}
