package verify

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"strconv"
	"strings"

	"github.com/SuppieRK/rfc-tests/contracts"
)

const (
	contentType       = "Content-Type"
	multipartOverhead = 64 << 10
	byteRanges        = "multipart/byteranges"
	multipartBodyRule = "R9110-15.3.7.2-01.01"
)

// RFC 9110 section 15.3.7.2 forbids multipart for a single requested range.
func (a audit) singlePart(x observation) bool {
	value := x.fields.Get(contentType)
	kind, _, _ := mime.ParseMediaType(value)
	ok := kind != byteRanges
	a.check("R9110-15.3.7.2-04.01", "No multipart/byteranges for a single requested range", strconv.Quote(value), ok)
	return ok
}

// RFC 9110 section 15.3.7.2. Request two separated bytes. The origin may
// ignore the request or coalesce both ranges into a single part.
func (f *fileChecks) checkMultipart(ctx context.Context) {
	size := len(f.job.Fixture.IdentityHex) / 2
	if size < 3 {
		return
	}
	value := fmt.Sprintf("bytes=0-0,%d-%d", size-1, size-1)
	a := f.audit("multi-range", "GET with Range "+value)
	x := f.get(ctx, a, wireField{"range", value})
	if x.err != nil {
		a.block(multipartBodyRule, x.err.Error())
		return
	}
	if x.code != 206 {
		return
	}
	coding := x.fields.Get("Content-Encoding")
	if validatorsChanged(f.control, x) || (coding != "" && !strings.EqualFold(coding, "identity")) {
		a.block(multipartBodyRule, "No comparable multipart representation")
		return
	}
	mediaType := x.fields.Get(contentType)
	kind, params, err := mime.ParseMediaType(mediaType)
	if kind != byteRanges && x.fields.Get(contentRange) != "" {
		return
	}
	boundary := params["boundary"]
	valid := kind == byteRanges && err == nil && boundary != "" && len(x.fields.Values(contentType)) == 1
	a.check("R9110-15.3.7.2-01.02", "multipart/byteranges with boundary", strconv.Quote(mediaType), valid)
	if kind == byteRanges {
		a.check("R9110-15.3.7.2-01.03", "Omit top-level Content-Range", fmt.Sprint(x.fields.Values(contentRange)), x.fields.Values(contentRange) == nil)
	}
	if !valid {
		return
	}
	a.multipartBody(x, f.job, boundary, f.control.fields.Get(contentType) != "")
}

func (a audit) multipartBody(x observation, j contracts.Job, boundary string, hasType bool) {
	const completeBody = "Complete multipart body"
	want, _ := hex.DecodeString(j.Fixture.IdentityHex)
	limit := len(want) + multipartOverhead
	body, err := x.content(limit)
	if err != nil || len(body) > limit || (!x.framedStream() && !x.delimited("GET")) {
		a.block(multipartBodyRule, "Incomplete or oversized multipart response")
		return
	}
	parts := multipart.NewReader(bytes.NewReader(body), boundary)
	count := 0
	matches := true
	typed := true
	for {
		part, err := parts.NextRawPart()
		// NextRawPart returns literal EOF only for the closing boundary.
		// A wrapped EOF means that the delimiter was truncated.
		if errors.Is(err, io.EOF) && errors.Unwrap(err) == nil {
			a.check(multipartBodyRule, completeBody, fmt.Sprintf("%d parts", count), count > 0)
			a.multipartPartFields(count, hasType, typed, matches)
			return
		}
		if err != nil {
			a.check(multipartBodyRule, completeBody, err.Error(), false)
			return
		}
		data, err := io.ReadAll(part)
		if err != nil {
			a.check(multipartBodyRule, completeBody, err.Error(), false)
			return
		}
		count++
		typed = typed && part.Header.Get(contentType) != ""
		matches = matches && partMatches(part.Header.Values(contentRange), data, want)
	}
}

func (a audit) multipartPartFields(count int, hasType, typed, matches bool) {
	if count == 0 {
		return
	}
	if hasType {
		a.recommend("R9110-15.3.7.2-02.02", "Content-Type in each part", fmt.Sprintf("All typed: %t", typed), typed)
	}
	a.check("R9110-15.3.7.2-01.04", "Content-Range matching the enclosed bytes in every part", fmt.Sprintf("%d parts, all match %t", count, matches), matches)
}

func partMatches(values []string, data, want []byte) bool {
	if len(values) != 1 {
		return false
	}
	parts := byteRange.FindStringSubmatch(values[0])
	if parts == nil {
		return false
	}
	start, e1 := strconv.Atoi(parts[1])
	end, e2 := strconv.Atoi(parts[2])
	if e1 != nil || e2 != nil || start > end || end >= len(want) {
		return false
	}
	if parts[3] != "*" {
		n, err := strconv.Atoi(parts[3])
		if err != nil || n != len(want) {
			return false
		}
	}
	return bytes.Equal(data, want[start:end+1])
}
