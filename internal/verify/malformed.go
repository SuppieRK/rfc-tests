package verify

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/http2"

	"github.com/SuppieRK/rfc-tests/contracts"
)

const (
	pseudoMethod    = ":method"
	pseudoScheme    = ":scheme"
	pseudoAuthority = ":authority"
	pseudoPath      = ":path"
)

// The suffix names the protocol version.
const (
	emptyNameRule2       = "R9113-8.2.1-06.01"
	keepAlive            = "keep-alive"
	requiredPseudoRule2  = "R9113-8.3.1-02.01"
	requiredPseudoRule3  = "R9114-4.3.1-01.01"
	pseudoFieldRule2     = "R9113-8.3-02.01"
	pseudoFieldRule3     = "R9114-4.3-03.01"
	connectionFieldRule2 = "R9113-8.2.2-02.01"
	connectionFieldRule3 = "R9114-4.2-04.01"
	fieldValueRule2      = "R9113-8.2.1-03.01"
	fieldValueRule3      = "R9114-10.3-01.01"
	exampleField         = "x-example"
)

// A malformedRequest differs from the successful control GET in one respect.
type malformedRequest struct {
	name, id2, id3, evidence string
	change                   func([]wireField) []wireField
	// Only a server that reads the content can detect the error. The RFCs
	// require a stream error for malformed requests that are detected.
	undetected bool
	warnOn     string
	trailers   []wireField
}

// RFC 9113 sections 8.1.1 to 8.3.1. RFC 9114 sections 4.1.2 to 4.3.1 and 10.3.
var malformedRequests = []malformedRequest{
	connectionField(keepAlive, "timeout=5"),
	connectionField("upgrade", "websocket"),
	connectionField("proxy-connection", keepAlive),
	{name: "connection-field", id2: connectionFieldRule2, id3: connectionFieldRule3, evidence: "connection: keep-alive", change: withField("connection", keepAlive)},
	{name: "transfer-encoding-field", id2: connectionFieldRule2, id3: connectionFieldRule3, evidence: "transfer-encoding: chunked", change: withField("transfer-encoding", "chunked")},
	{name: "te-field", id2: connectionFieldRule2, id3: connectionFieldRule3, evidence: "te: gzip", change: withField("te", "gzip")},
	badFieldName("space-name", "bad name"),
	badFieldName("colon-name", "bad:name"),
	badFieldName("nul-name", "bad\x00name"),
	badFieldName("empty-name", ""),
	paddedFieldValue("leading-space", " value"),
	paddedFieldValue("leading-tab", "\tvalue"),
	paddedFieldValue("trailing-space", "value "),
	paddedFieldValue("trailing-tab", "value\t"),
	{name: "uppercase-name", id2: "R9113-8.2.1-02.01", id3: "R9114-4.2-03.01", evidence: "the field name X-Example", change: withField("X-Example", "value")},
	{name: "cr-in-value", id2: fieldValueRule2, id3: fieldValueRule3, evidence: "CR inside a field value", change: withField(exampleField, "a\rb")},
	{name: "lf-in-value", id2: fieldValueRule2, id3: fieldValueRule3, evidence: "LF inside a field value", change: withField(exampleField, "a\nb")},
	{name: "nul-in-value", id2: fieldValueRule2, id3: fieldValueRule3, evidence: "NUL inside a field value", change: withField(exampleField, "a\x00b")},
	duplicatePseudoField(pseudoMethod),
	duplicatePseudoField(pseudoScheme),
	duplicatePseudoField(pseudoPath),
	{name: "missing-method", id2: requiredPseudoRule2, id3: requiredPseudoRule3, evidence: "no :method", change: withoutField(pseudoMethod)},
	{name: "missing-scheme", id2: requiredPseudoRule2, id3: requiredPseudoRule3, evidence: "no :scheme", change: withoutField(pseudoScheme)},
	badPseudo("empty-path", pseudoPath, ""),
	badPseudo("empty-method", pseudoMethod, ""),
	badPseudo("invalid-method", pseudoMethod, "G ET"),
	badPseudo("empty-scheme", pseudoScheme, ""),
	badPseudo("invalid-scheme", pseudoScheme, "1http"),
	badPseudo("authority-space", pseudoAuthority, "bad host"),
	// RFC 9113 section 8.3.1 recommends rejection. RFC 9114 section 4.3.1
	// requires matching values. Only the Host field changes, never the dial target.
	{name: "host-mismatch", id2: "R9113-8.3.1-03.01", id3: "R9114-4.3.1-05.01", warnOn: "http2",
		evidence: "Host and :authority identify different hosts", change: conflictingHost},
	{name: "authority-userinfo", id2: requiredPseudoRule2, id3: requiredPseudoRule3, evidence: "userinfo in :authority",
		change: changePseudo(pseudoAuthority, func(host string) string { return "example@" + host })},
	{name: "path-fragment", id2: requiredPseudoRule2, id3: requiredPseudoRule3, evidence: "fragment in :path",
		change: changePseudo(pseudoPath, func(path string) string { return path + "#x" })},
	{name: "path-relative", id2: requiredPseudoRule2, id3: requiredPseudoRule3, evidence: "no leading slash in :path",
		change: changePseudo(pseudoPath, func(path string) string {
			relative := strings.TrimLeft(path, "/")
			if relative == "" || strings.HasPrefix(relative, "?") {
				return "." + relative
			}
			return relative
		})},
	badQuery("path-space", "a b"),
	badQuery("path-control", "\x01"),
	// RFC 9113 section 8.5 and RFC 9114 section 4.4. Plain CONNECT omits both fields.
	{name: "connect-scheme-path", id2: "R9113-8.5-01.01", id3: "R9114-4.4-01.01", evidence: "CONNECT with :scheme and :path",
		change: changePseudo(pseudoMethod, func(string) string { return "CONNECT" })},
	// RFC 9113 section 8.3 and RFC 9114 section 4.3 reserve :status for responses.
	{name: "request-status", id2: pseudoFieldRule2, id3: pseudoFieldRule3, evidence: "response-only :status in request", change: func(fields []wireField) []wireField {
		return append([]wireField{{":status", "200"}}, fields...)
	}},
	{name: "unknown-pseudo", id2: pseudoFieldRule2, id3: pseudoFieldRule3, evidence: "undefined :unknown", change: func(fields []wireField) []wireField {
		return append([]wireField{{":unknown", "value"}}, fields...)
	}},
	{name: "missing-path", id2: requiredPseudoRule2, id3: requiredPseudoRule3, evidence: "no :path", change: withoutField(pseudoPath)},
	{name: "late-pseudo-field", id2: pseudoFieldRule2, id3: pseudoFieldRule3, evidence: ":path after a regular field", change: lateField(pseudoPath)},
	{name: "pseudo-trailer", id2: "R9113-8.3-03.01", id3: "R9114-4.3-04.01", evidence: ":path in trailers", trailers: []wireField{{pseudoPath, "/"}}, undetected: true},
	{name: "content-length-mismatch", id2: "R9113-8.1.1-01.01", id3: "R9114-4.1.2-02.01", evidence: "content-length: 5 and no content", change: withField("content-length", "5"), undetected: true},
}

func (m malformedRequest) rule(category string) string {
	if category == "http3" {
		return m.id3
	}
	return m.id2
}

// These codes can describe load or shutdown instead of the request.
var unrelatedErrors = []string{
	"NO_ERROR", "REFUSED_STREAM", "CANCEL", "ENHANCE_YOUR_CALM", "HTTP_1_1_REQUIRED",
	"H3_NO_ERROR", "H3_REQUEST_REJECTED", "H3_REQUEST_CANCELLED", "H3_EXCESSIVE_LOAD", "H3_VERSION_FALLBACK",
}

// RFC 9113 section 8.3.1 and RFC 9114 section 4.3.1 require one of each.
// Keep the two identical values adjacent, before the regular fields.
func duplicatePseudoField(name string) malformedRequest {
	return malformedRequest{name: "duplicate-" + name[1:], id2: requiredPseudoRule2, id3: requiredPseudoRule3, evidence: "two " + name + " fields",
		change: func(fields []wireField) []wireField {
			i := slices.IndexFunc(fields, func(f wireField) bool { return f.name == name })
			return slices.Insert(fields, i, fields[i])
		}}
}

// RFC 9113 section 8.3.1 and RFC 9114 section 4.3.1. Preserve field order
// and cardinality so that only the value under test changes.
func changePseudo(field string, change func(string) string) func([]wireField) []wireField {
	return func(fields []wireField) []wireField {
		i := slices.IndexFunc(fields, func(f wireField) bool { return f.name == field })
		fields[i].value = change(fields[i].value)
		return fields
	}
}

// Keep the known file and its query so a missing route cannot mask acceptance.
func badQuery(name, value string) malformedRequest {
	return malformedRequest{name: name, id2: requiredPseudoRule2, id3: requiredPseudoRule3, evidence: "raw query value " + strconv.Quote(value) + " in :path",
		change: changePseudo(pseudoPath, func(path string) string {
			if strings.Contains(path, "?") {
				return path + "&q=" + value
			}
			return path + "?q=" + value
		})}
}

func badPseudo(name, field, value string) malformedRequest {
	return malformedRequest{name: name, id2: requiredPseudoRule2, id3: requiredPseudoRule3, evidence: field + " set to " + strconv.Quote(value),
		change: changePseudo(field, func(string) string { return value })}
}

func connectionField(name, value string) malformedRequest {
	return malformedRequest{name: name, id2: connectionFieldRule2, id3: connectionFieldRule3, evidence: name + ": " + value, change: withField(name, value)}
}

func badFieldName(name, value string) malformedRequest {
	// RFC 9113 section 8.2.1 recommends full token validation beyond the
	// required octet checks. RFC 9114 section 10.3 requires valid names.
	id, warnOn := "R9113-8.2.1-05.01", ""
	if value == "" {
		id, warnOn = emptyNameRule2, "http2"
	}
	return malformedRequest{name: name, warnOn: warnOn, id2: id, id3: "R9114-10.3-03.01", evidence: "field name " + strconv.Quote(value), change: withField(value, "test")}
}

func paddedFieldValue(name, value string) malformedRequest {
	return malformedRequest{name: name, warnOn: "http3", id2: fieldValueRule2, id3: fieldValueRule3, evidence: "field value " + strconv.Quote(value), change: withField(exampleField, value)}
}

func conflictingHost(fields []wireField) []wireField {
	host := "other.invalid"
	for _, field := range fields {
		if field.name == pseudoAuthority && strings.HasPrefix(strings.ToLower(field.value), host) {
			host = "alternate.invalid"
		}
	}
	return append(fields, wireField{"host", host})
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

// RFC 9113 section 8.3 forbids repeating any pseudo-field. RFC 9114
// section 4.3.1 requires :authority or Host for an HTTPS request.
func malformedFor(category string) []malformedRequest {
	if category == "http3" {
		return append([]malformedRequest{
			{name: "missing-authority", id3: requiredPseudoRule3, evidence: "neither :authority nor Host", change: withoutField(pseudoAuthority)},
			badPseudo("empty-authority", pseudoAuthority, ""),
			// RFC 9114 section 4.3.1. Use Host alone to avoid a second
			// violation for conflicting Host and :authority values.
			{name: "empty-host", id3: requiredPseudoRule3, evidence: "empty Host without :authority", change: func(fields []wireField) []wireField {
				return append(withoutField(pseudoAuthority)(fields), wireField{"host", ""})
			}},
		}, malformedRequests...)
	}
	duplicate := duplicatePseudoField(pseudoAuthority)
	duplicate.id2 = pseudoFieldRule2
	return append([]malformedRequest{duplicate}, malformedRequests...)
}

// Each malformed request uses a fresh connection after an ordinary GET for the
// same file has succeeded.
func (r *Report) checkMalformed(ctx context.Context, o Options, i int, j contracts.Job) {
	for _, tc := range malformedFor(j.Category) {
		a := audit{r, i, tc.name, j.Binding.Protocol + " request with " + tc.evidence}
		req, err := request(ctx, j.Binding, "GET", j.Fixture.Path)
		if err != nil {
			a.block(tc.rule(j.Category), err.Error())
			continue
		}
		fields := requestFields(req)
		if tc.change != nil {
			fields = tc.change(fields)
		}
		// RFC 9110 section 9.3.6. Isolate the forbidden pseudo-fields
		// from a port error. Use the declared endpoint port if omitted.
		connect := slices.Contains(fields, wireField{pseudoMethod, http.MethodConnect})
		if connect {
			authority, ok := connectAuthority(req, j.Binding.Destination)
			if !ok {
				a.uncertain(tc.rule(j.Category), "CONNECT needs a valid authority port")
				continue
			}
			fields = changePseudo(pseudoAuthority, func(string) string { return authority })(fields)
		}
		// An error page can be longer than the control file. Both transports
		// keep one extra octet when they stop before the end of the body.
		limit := max(contentLimit(j, "GET", nil), 64<<10)
		x, err := o.streamExchange(ctx, j, streamRequest{malformed: true, fields: fields, trailers: tc.trailers, limit: limit})
		// RFC 9110 section 15.5.6. A matching path alone cannot establish
		// GET support for another origin or for a plain CONNECT target.
		if !slices.Contains(fields, wireField{pseudoScheme, req.URL.Scheme}) ||
			!slices.Contains(fields, wireField{pseudoAuthority, req.Host}) ||
			connect || tc.name == "host-mismatch" {
			x.target = ""
		}
		a.responseFrames(x, err, j.Fixture.HasClock)
		a.malformedReply(tc, j.Category, x, err)
	}
}

func connectAuthority(req *http.Request, destination string) (string, bool) {
	port := req.URL.Port()
	if port == "" {
		_, port, _ = net.SplitHostPort(destination)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return net.JoinHostPort(req.URL.Hostname(), port), err == nil && n > 0
}

// RFC 9114 section 10.3 prohibits invalid characters. Unlike RFC 9113
// section 8.2.1, it does not explicitly prohibit SP or HTAB at the edges.
func (tc malformedRequest) warningOnly(category string) bool {
	return tc.undetected || category == tc.warnOn
}

// The RFCs permit a response before the stream error. A connection error can
// replace a stream error. A success shows that the server processed the
// request. Other statuses do not reveal the reason.
func (a audit) malformedReply(tc malformedRequest, category string, x exchange, err error) {
	const want = "Treat the request as malformed"
	id := tc.rule(category)
	decide := a.check
	if tc.warningOnly(category) {
		decide = a.recommend
	}
	switch {
	case tc.stoppedBeforeTrailers(x):
		// RFC 9113 section 8.1 allows an early response without consuming trailers.
		a.r.gap(a.i, id, "unobservable", a.scenario+" - NO_ERROR after the response does not show whether trailers were read")
	case x.idleReset != 0 && x.peerError == "":
		a.r.gap(a.i, id, "unobservable", a.scenario+" - Reset referred to an idle stream")
	case x.peerError != "" && !slices.Contains(unrelatedErrors, x.peerError):
		a.check(id, want, "Stream or connection error "+x.peerError, true)
		if category == "http2" {
			a.errorCode2("R9113-8.1.1-02.01", http2.ErrCodeProtocol, x.peerError, errorScope2{})
		} else {
			a.errorCode3("R9114-4.1.2-03.01", "H3_MESSAGE_ERROR", x.peerError)
		}
	case x.status >= 200 && x.status < 300:
		decide(id, want, strconv.Itoa(x.status), false)
	case x.status == http.StatusBadRequest:
		a.check(id, want, "400", true)
	case x.status != 0:
		a.r.gap(a.i, id, "unobservable", a.scenario+" - Status "+strconv.Itoa(x.status)+" does not reveal why the request was refused")
	case x.peerError != "" || endedWithoutResponse(err):
		a.r.gap(a.i, id, "unobservable", a.scenario+" - The stream ended without a response or a related error")
	default:
		a.block(id, "No response or stream error")
	}
}

func (tc malformedRequest) stoppedBeforeTrailers(x exchange) bool {
	return len(tc.trailers) > 0 && x.requestReset && x.peerError == "NO_ERROR" && x.status >= 200 && x.status < 300
}

func endedWithoutResponse(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || connectionReset(err)
}
