package verify

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"

	"github.com/SuppieRK/rfc-tests/contracts"
)

const (
	malformedRule       = "R9113-8.1.1-02.01"
	connectionFieldRule = "R9113-8.2.2-02.01"
)

// A malformedRequest differs from the successful control GET in one respect.
type malformedRequest struct {
	name, id, evidence string
	change             func([]wireField) []wireField
}

var malformedRequests = []malformedRequest{
	{"connection-field", connectionFieldRule, "connection: keep-alive", withField("connection", "keep-alive")},
	{"transfer-encoding-field", connectionFieldRule, "transfer-encoding: chunked", withField("transfer-encoding", "chunked")},
	{"te-field", connectionFieldRule, "te: gzip", withField("te", "gzip")},
	{"uppercase-name", "R9113-8.2.1-02.01", "the field name X-Example", withField("X-Example", "value")},
	{"missing-path", "R9113-8.3.1-02.01", "no :path", withoutField(":path")},
	{"late-pseudo-field", "R9113-8.3-02.01", ":path after a regular field", lateField(":path")},
	{"content-length-mismatch", "R9113-8.1.1-01.01", "content-length: 5 and no content", withField("content-length", "5")},
}

func withField(name, value string) func([]wireField) []wireField {
	return func(fields []wireField) []wireField { return append(fields, wireField{name, value}) }
}

func withoutField(name string) func([]wireField) []wireField {
	return func(fields []wireField) []wireField {
		return slices.DeleteFunc(fields, func(f wireField) bool { return f.name == name })
	}
}

func lateField(name string) func([]wireField) []wireField {
	return func(fields []wireField) []wireField {
		i := slices.IndexFunc(fields, func(f wireField) bool { return f.name == name })
		return append(slices.Delete(slices.Clone(fields), i, i+1), fields[i])
	}
}

// RFC 9113 sections 8.1.1 to 8.3. Each malformed GET uses a fresh connection
// after an ordinary GET for the same file has succeeded.
func (r *Report) checkMalformed(ctx context.Context, o Options, i int, j contracts.Job) {
	for _, tc := range malformedRequests {
		a := audit{r, i, tc.name, "HTTP/2 GET " + j.Fixture.Path + " with " + tc.evidence}
		req, err := request(ctx, j.Binding, "GET", j.Fixture.Path)
		if err != nil {
			a.block(tc.id, err.Error())
			continue
		}
		x, err := o.exchange2(ctx, j, request2{fields: tc.change(requestFields(req)), limit: contentLimit(j, "GET", nil)})
		a.malformedReply(tc.id, x, err)
	}
}

// RFC 9113 section 8.1.1 permits a response before the stream error, and
// section 5.4.1 permits a connection error instead. A success shows that the
// server processed the request. Other statuses do not reveal the reason.
func (a audit) malformedReply(id string, x exchange, err error) {
	const want = "Treat the request as malformed"
	// These codes can describe load or shutdown instead of the request.
	unrelated := []string{"NO_ERROR", "REFUSED_STREAM", "CANCEL", "ENHANCE_YOUR_CALM", "HTTP_1_1_REQUIRED"}
	switch {
	case x.peerError != "" && !slices.Contains(unrelated, x.peerError):
		a.check(id, want, "Stream or connection error "+x.peerError, true)
		a.check(malformedRule, "PROTOCOL_ERROR", x.peerError, x.peerError == "PROTOCOL_ERROR")
	case x.status >= 200 && x.status < 300:
		a.check(id, want, strconv.Itoa(x.status), false)
	case x.status == http.StatusBadRequest:
		a.check(id, want, "400", true)
	case x.status != 0:
		a.r.gap(a.i, id, "unobservable", a.scenario+" - Status "+strconv.Itoa(x.status)+" does not reveal why the request was refused")
	case x.peerError != "" || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || connectionReset(err):
		a.r.gap(a.i, id, "unobservable", a.scenario+" - The stream ended without a response or a related error")
	default:
		a.block(id, "No response or stream error")
	}
}
