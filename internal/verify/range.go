package verify

import (
	"context"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/SuppieRK/rfc-tests/contracts"
)

const (
	singleRangeRule      = "R9110-15.3.7.1-01.01"
	unsatisfiedRangeRule = "R9110-14.2-07.01"
)

// RFC 9110 sections 14.2, 14.4 and 15.3.7.1. Range support is optional.
// The declared representation is nonempty, so byte 0 always exists.
var byteRange = regexp.MustCompile(`(?i)^bytes ([0-9]+)-([0-9]+)/([0-9]+|\*)$`)

func (r *Report) checkRange(ctx context.Context, o Options, i int, j contracts.Job, get observation) {
	a := audit{r, i, "single-range", "GET with Range bytes=0-0 after matching identity GET"}
	x := o.observe(ctx, j, requestLine(j, "GET", j.Fixture.Path, "Range: bytes=0-0\r\n"), false)
	if x.err != nil {
		a.block(singleRangeRule, x.err.Error())
		return
	}
	if x.code == 200 && x.echoesIdentity(j) {
		r.gap(i, singleRangeRule, "inapplicable", "Origin returned the full representation as permitted by RFC 9110 section 14.2")
		return
	}
	if x.code != 206 || !comparableRepresentation(get, x) {
		a.block(singleRangeRule, "No comparable single-range response")
		return
	}
	r.checkUnsatisfiedRange(ctx, o, i, j)
	a.response(x, "GET", false)
	a.requiredMetadata(get, x)
	field := x.fields.Get(contentRange)
	a.check(singleRangeRule, "Content-Range present", strconv.Quote(field), x.fields.Values(contentRange) != nil)
	want, _ := hex.DecodeString(j.Fixture.IdentityHex)
	body, err := x.content(len(want))
	if err != nil {
		a.block("R9110-15.3.7.1-01.02", err.Error())
		return
	}
	if cl := x.fields.Get(contentLength); digits(cl) {
		n, err := strconv.ParseUint(cl, 10, 64)
		a.check("R9110-15.3.7-03.01", "Length of actual partial content", fmt.Sprintf("%s declared, %d read", cl, len(body)), err == nil && n == uint64(len(body)))
	}
	if field == "" {
		return
	}
	a.rangeBounds(field, x, body, want)
}

// RFC 9110 sections 14.2 and 14.4. Exercise only after a 206.
// Returning the whole representation remains a permitted choice.
func (r *Report) checkUnsatisfiedRange(ctx context.Context, o Options, i int, j contracts.Job) {
	size := len(j.Fixture.IdentityHex) / 2
	field := fmt.Sprintf("Range: bytes=%d-\r\n", size)
	a := audit{r, i, "unsatisfied-range", "GET starting one byte beyond the last byte"}
	x := o.observe(ctx, j, requestLine(j, "GET", j.Fixture.Path, field), false)
	if x.echoesIdentity(j) {
		r.gap(i, unsatisfiedRangeRule, "inapplicable", "Origin ignored Range")
		return
	}
	if x.err != nil || (x.code != 206 && x.code != 416) {
		a.block(unsatisfiedRangeRule, "No attributable range response")
		return
	}
	a.recommend(unsatisfiedRangeRule, "416 when applying an unsatisfiable range", strconv.Itoa(x.code), x.code == 416)
	if x.code != 416 {
		return
	}
	cr := x.fields.Get(contentRange)
	unit, total, ok := strings.Cut(cr, " */")
	n, err := strconv.ParseUint(total, 10, 64)
	a.recommend("R9110-14.4-03.02", fmt.Sprintf("bytes */%d", size), strconv.Quote(cr), ok && strings.EqualFold(unit, "bytes") && digits(total) && err == nil && n == uint64(size))
}

// RFC 9110 section 14.4.
func (a audit) rangeBounds(field string, x observation, body, want []byte) {
	parts := byteRange.FindStringSubmatch(field)
	a.check("R9110-14.4-02.01", "bytes first-last/length or bytes first-last/*", field, parts != nil && len(x.fields.Values(contentRange)) == 1)
	if parts == nil {
		return
	}
	start, e1 := strconv.ParseUint(parts[1], 10, 64)
	end, e2 := strconv.ParseUint(parts[2], 10, 64)
	if e1 != nil || e2 != nil {
		a.block("R9110-14.4-02.02", "Bounds exceed local integer range")
		return
	}
	a.check("R9110-14.4-02.02", "Last byte is at least the first", field, end >= start)
	if parts[3] != "*" {
		total, e := strconv.ParseUint(parts[3], 10, 64)
		if e == nil {
			a.check("R9110-14.4-02.03", "Complete length exceeds last byte", field, total > end)
		}
	}
	a.check("R9110-15.3.7.1-01.02", "Byte zero of the known representation", fmt.Sprintf("%s with %d content octets", field, len(body)), start == 0 && end == 0 && len(body) == 1 && body[0] == want[0])
}
