package verify

import (
	"context"
	"strconv"
	"strings"

	"github.com/SuppieRK/rfc-tests/contracts"
)

// RFC 9110 section 5.4. Exercise each shape once, after a matching GET.
// A limit announced by a framed peer applies to the uncompressed field list.
func (r *Report) fieldSizes(ctx context.Context, o Options, i int, j contracts.Job, limit *uint64) {
	const id = "R9110-5.4-02.01"
	for _, tc := range []struct {
		name        string
		count, size int
	}{{"large-field", 1, 64 << 10}, {"many-fields", 200, 256}} {
		a := audit{r, i, tc.name, "GET with additional X-Rfc-Tests fields"}
		fields := sizeFields(j, tc.count, tc.size, limit)
		x := a.fileRequest(ctx, o, j, "GET", fields...)
		switch {
		case x.err != nil || x.code == 503:
			a.uncertain(id, "No attributable response to larger fields")
		case x.code >= 400 && x.code < 500 || x.echoesIdentity(j):
			a.check(id, "Accept the request or send a client error", strconv.Itoa(x.code), true)
		case x.code >= 300 && x.code < 400 || x.code >= 500 && x.code < 600:
			a.check(id, "Reject excess field size with a client error", strconv.Itoa(x.code), false)
		default:
			a.uncertain(id, "No comparable file response")
		}
	}
}

func sizeFields(j contracts.Job, count, size int, limit *uint64) []wireField {
	if limit != nil && *limit < 1<<20 {
		available := int(*limit)
		if req, err := request(context.Background(), j.Binding, "GET", j.Fixture.Path); err == nil {
			for _, f := range requestFields(req) {
				available -= len(f.name) + len(f.value) + 32
			}
		}
		if count*(size+len(testExtensionField)+32) > available {
			size = max(1, available-len(testExtensionField)-32+1)
			count = 1
		}
	}
	fields := make([]wireField, count)
	value := strings.Repeat("a", size)
	for i := range fields {
		fields[i] = wireField{testExtensionField, value}
	}
	return fields
}
