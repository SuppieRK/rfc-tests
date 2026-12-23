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
		a.responseFrames(x, err, j.Fixture.HasClock)
		if a.unavailableVariant(id, x, err) {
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

func (a audit) unavailableVariant(id string, x exchange, err error) bool {
	if errors.Is(err, errNoDynamicHPACK) {
		a.uncertain(id, err.Error())
		return true
	}
	if err != nil && x.status == 0 && x.peerError == "" {
		a.block(id, "No response to the request")
		return true
	}
	return a.limitedRequest(id, x.status)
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
		{dynamicHPACK, "R7541-6.1-01.01"},
		{"hpack-incremental", "R7541-6.2.1-01.01"},
		{literalHPACK, "R7541-6.2.2-01.01"},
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
			{literalQPACK, "R9204-4.5.6-01.01"},
			{"qpack-huffman", "R9204-4.5.6-01.01"},
		}
	}
	for _, tc := range cases {
		a := f.audit(tc.name, "GET with current If-None-Match using "+tc.name)
		if !ok {
			a.uncertain(tc.id, "Conditional controls did not distinguish the current tag")
			continue
		}
		req := streamRequest{fields: fields, coding: tc.name, limit: len(j.Fixture.IdentityHex) / 2}
		f.codingVerdict(ctx, a, tc.id, req)
	}
}

const (
	literalHPACK  = "hpack-literal"
	literalQPACK  = "qpack-literal"
	dynamicHPACK  = "hpack-dynamic"
	repeatLiteral = "hpack-repeat-literal"
)

func (f *fileChecks) codedRequest(ctx context.Context, a audit, req streamRequest) (exchange, error) {
	if req.coding == dynamicHPACK || req.coding == repeatLiteral {
		first := f.audit(a.scenario+"-first", "First conditional GET on HTTP/2 stream 1")
		req.first = func(x exchange, err error) { f.auditCoded(first, x, err) }
	}
	x, err := f.options.streamExchange(ctx, f.job, req)
	if x.protocol != "" {
		f.auditCoded(a, x, err)
	}
	return x, err
}

func (f *fileChecks) auditCoded(a audit, x exchange, err error) {
	a.responseFrames(x, err, f.job.Fixture.HasClock)
	f.notModified(a, f.control, x.observation(err, f.job.Fixture.HasClock), true)
}

func (f *fileChecks) codingVerdict(ctx context.Context, a audit, id string, req streamRequest) {
	x, err := f.codedRequest(ctx, a, req)
	switch {
	case errors.Is(err, errNoDynamicQPACK):
		f.report.gap(f.scope, id, "inapplicable", req.coding+" - "+err.Error())
	case a.unavailableVariant(id, x, err):
		return
	case headerCodingRefused(x.peerError):
		f.checkCodingDifference(ctx, a, id, req, x.peerError)
	case err != nil || validatorsChanged(f.control, observation{fields: x.fields}):
		a.uncertain(id, "No comparable conditional response")
	case x.status == 304:
		a.check(id, "304 as for the original conditional request", "304", true)
	case x.identity(f.job) || rejectedVariant(x.status):
		f.checkCodingDifference(ctx, a, id, req, strconv.Itoa(x.status))
	default:
		a.uncertain(id, "Unexpected response status "+strconv.Itoa(x.status))
	}
}

// RFC 7541 section 6 and RFC 9204 section 4.5. Keep the pseudo-fields
// literal when testing a single coding feature. A dynamic HPACK index
// needs the same insertion and stream number on both connections.
func (f *fileChecks) checkCodingDifference(ctx context.Context, a audit, id string, req streamRequest, seen string) {
	control := f.audit(req.coding+"-control", "Repeat the matching If-None-Match without the coding variant")
	switch req.coding {
	case dynamicHPACK:
		req.coding = repeatLiteral
	case literalHPACK, literalQPACK:
		req.coding = ""
	default:
		if f.job.Category == "http2" {
			req.coding = literalHPACK
		} else {
			req.coding = literalQPACK
		}
	}
	x, err := f.codedRequest(ctx, control, req)
	if control.unavailableVariant(id, x, err) {
		return
	}
	if err == nil && !validatorsChanged(f.control, observation{fields: x.fields}) {
		if x.status == 304 {
			a.check(id, "304 as for the repeated conditional request", seen, false)
			return
		}
		if x.identity(f.job) {
			control.check(ifNoneMatchRule, "304 for the matching tag", strconv.Itoa(x.status), false)
		}
	}
	a.uncertain(id, "Repeated control did not establish a coding difference")
}

func headerCodingRefused(code string) bool {
	switch code {
	case "COMPRESSION_ERROR", "PROTOCOL_ERROR", "H3_MESSAGE_ERROR", "QPACK_DECOMPRESSION_FAILED":
		return true
	}
	return false
}
