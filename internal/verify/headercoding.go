package verify

import (
	"context"
	"errors"
	"slices"
	"strconv"
)

func (f *fileChecks) codingFields(ctx context.Context) {
	j := f.job
	req, err := request(ctx, j.Binding, "GET", j.Fixture.Path)
	if err != nil {
		return
	}
	for _, tc := range []struct{ name, h2, h3 string }{
		{"te-trailers", "R9113-8.2.2-02.02", "R9114-4.2-04.02"},
		{"host-only", "R9113-8.3.1-02.03", "R9114-4.3.1-04.01"},
	} {
		fields := requestFields(req)
		if tc.name == "host-only" {
			fields = slices.DeleteFunc(fields, func(v wireField) bool { return v.name == ":authority" })
			fields = append(fields, wireField{"host", j.Binding.Authority})
		} else {
			fields = append(fields, wireField{"te", "trailers"})
		}
		id := tc.h2
		if j.Category == "http3" {
			id = tc.h3
		}
		a := f.audit(tc.name, "GET with "+tc.name+" on "+j.Binding.Protocol)
		x, err := f.options.streamExchange(ctx, j, streamRequest{fields: fields, limit: len(j.Fixture.IdentityHex) / 2})
		a.responseFrames(x, err)
		if a.limitedRequest(id, x.status) {
			continue
		}
		if err == nil && x.identity(j) {
			a.check(id, "200 and the known file", "200 and matching content", true)
		} else if id != "R9113-8.3.1-02.03" && x.rejectedFieldVariant() {
			a.check(id, "Accept the request", strconv.Itoa(x.status)+" "+x.peerError, false)
		} else {
			a.uncertain(id, "Acceptance not established")
		}
	}
}

func (x exchange) rejectedFieldVariant() bool {
	return x.status >= 400 && x.status <= 500 || x.peerError == "PROTOCOL_ERROR" || x.peerError == "H3_MESSAGE_ERROR"
}

// Distinguish loss of a known conditional field from a server that
// does not evaluate conditions even on the ordinary request.
func (f *fileChecks) conditionalCoding(ctx context.Context, tag string, ok bool) {
	j := f.job
	req, err := request(ctx, j.Binding, "GET", j.Fixture.Path)
	if err != nil {
		return
	}
	fields := append(requestFields(req), wireField{ifNoneMatch, tag})
	type codingCase struct{ name, id string }
	cases := []codingCase{
		{"hpack-dynamic", "R7541-6.1-01.01"},
		{"hpack-incremental", "R7541-6.2.1-01.01"},
		{"hpack-literal", "R7541-6.2.2-01.01"},
		{"hpack-never", "R7541-6.2.3-01.01"},
		{"hpack-huffman", "R7541-5.2-04.01"},
		{"hpack-zero", "R7541-6.3-02.01"},
		{"hpack-continuation", "R9113-6.10-02.01"},
		{"hpack-padded-priority", "R9113-6.2-03.01"},
	}
	if j.Category == "http3" {
		cases = []codingCase{
			{"qpack-static", "R9204-4.5.2-01.01"},
			{dynamicQPACK, "R9204-4.5.2-01.01"},
			{"qpack-name", "R9204-4.5.4-01.01"},
			{"qpack-literal", "R9204-4.5.6-01.01"},
			{"qpack-huffman", "R9204-4.5.6-01.01"},
		}
	}
	for _, tc := range cases {
		a := f.audit(tc.name, "GET with current If-None-Match using "+tc.name)
		if !ok {
			a.uncertain(tc.id, "Conditional controls did not distinguish the current tag")
			continue
		}
		x, err := f.options.streamExchange(ctx, j, streamRequest{fields: fields, coding: tc.name, limit: len(j.Fixture.IdentityHex) / 2})
		if errors.Is(err, errNoDynamicQPACK) {
			f.report.gap(f.scope, tc.id, "inapplicable", tc.name+" - "+err.Error())
			continue
		}
		a.responseFrames(x, err)
		if a.limitedRequest(tc.id, x.status) {
			continue
		}
		switch {
		case headerCodingRefused(x.peerError):
			a.check(tc.id, "Decode the conditional field", x.peerError, false)
		case err != nil || validatorsChanged(f.control, observation{fields: x.fields}):
			a.uncertain(tc.id, "No comparable conditional response")
		case x.status == 304 || x.identity(j) || rejectedVariant(x.status):
			a.check(tc.id, "304 as for the original conditional request", strconv.Itoa(x.status), x.status == 304)
		default:
			a.uncertain(tc.id, "Unexpected response status "+strconv.Itoa(x.status))
		}
	}
}

func headerCodingRefused(code string) bool {
	switch code {
	case "COMPRESSION_ERROR", "PROTOCOL_ERROR", "H3_MESSAGE_ERROR", "QPACK_DECOMPRESSION_FAILED":
		return true
	}
	return false
}
