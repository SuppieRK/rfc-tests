package verify

import (
	"context"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/SuppieRK/rfc-tests/contracts"
)

func contentLimit(j contracts.Job, method string, extra []wireField) int {
	if method == "HEAD" {
		return 0
	}
	size := len(j.Fixture.IdentityHex) / 2
	if method == "GET" && len(extra) == 0 {
		return max(size, 64<<10)
	}
	for _, f := range extra {
		if f.name == "range" && strings.Contains(f.value, ",") {
			return size + multipartOverhead
		}
	}
	return size
}

func (x exchange) observation(err error, clock *bool) observation {
	return observation{version: x.protocol, code: x.status, fields: x.fields, body: x.data, err: err, hasClock: clock}
}

func (x exchange) identity(j contracts.Job) bool {
	coding := x.fields.Get("Content-Encoding")
	return x.status == 200 && x.readErr == nil && (coding == "" || strings.EqualFold(coding, "identity")) && strings.EqualFold(hex.EncodeToString(x.data), j.Fixture.IdentityHex)
}

// One request on a fresh HTTP/2 or HTTP/3 connection. For extended CONNECT,
// use runs while the negotiated stream is open.
type streamRequest struct {
	first     func(exchange, error) // First response of a two-stream HPACK comparison.
	coding    string                // Explicit HPACK or QPACK representation for a conditional GET.
	body      [][]byte              // Each slice is one small DATA frame before any trailers.
	malformed bool
	trailers  []wireField
	fields    []wireField
	limit     int
	// Check a connection duty after the response, PING on HTTP/2 and the
	// control stream on HTTP/3.
	connection bool
	use        func(socket) error
}

func (o Options) frames(ctx context.Context, j contracts.Job, method string, use func(socket) error, extra ...wireField) (exchange, error) {
	req, err := request(ctx, j.Binding, method, j.Fixture.Path)
	if err != nil {
		return exchange{}, err
	}
	return o.streamExchange(ctx, j, streamRequest{
		fields:     append(requestFields(req), extra...),
		limit:      contentLimit(j, method, extra),
		connection: method == "HEAD",
		use:        use,
	})
}

func (o Options) streamExchange(ctx context.Context, j contracts.Job, r streamRequest) (exchange, error) {
	var x exchange
	var err error
	if j.Binding.Protocol == protocolHTTP2 {
		x, err = o.exchange2(ctx, j, r)
	} else {
		x, err = o.exchange3(ctx, j, r)
	}
	x.finishResponse(r, err)
	return x, err
}

// Attach the same request evidence to each stream before auditing it.
func (x *exchange) finishResponse(r streamRequest, err error) {
	// Both readers retain one extra octet when the capture limit is exceeded.
	x.bodyComplete = err == nil && x.streamFIN && len(x.data) <= r.limit
	for _, field := range r.fields {
		switch field.name {
		case ":method":
			x.method = field.value
		case ":path":
			x.target = field.value
		}
	}
}

func (o Options) httpExchange(ctx context.Context, j contracts.Job, method string, extra ...wireField) (exchange, error) {
	return o.frames(ctx, j, method, nil, extra...)
}

// RFC 9110 sections 8.6 and 9.3.2 apply on each declared HTTP transport.
func (r *Report) multiplexed(ctx context.Context, o Options, i int, j contracts.Job, sample exchange) {
	a := audit{r, i, "get", j.Binding.Protocol + " GET " + j.Fixture.Path + " during readiness"}
	a.responseFrames(sample, sample.readErr, j.Fixture.HasClock)
	a.framedContent(sample, j)
	get, err := sample, sample.readErr
	if err == nil && sample.identity(j) {
		get, err = o.httpExchange(ctx, j, "GET")
		a.evidence = j.Binding.Protocol + " GET " + j.Fixture.Path
		a.responseFrames(get, err, j.Fixture.HasClock)
	}
	if err != nil || !get.identity(j) {
		reason := "GET no longer matches the known representation"
		if err != nil {
			reason = err.Error()
		}
		for _, id := range []string{"R9110-9.1-05.01", noBody, headLength} {
			r.gap(i, id, "blocked", reason)
		}
		return
	}
	a = audit{r, i, "get", fmt.Sprintf("%s GET %s matched %d known bytes", get.protocol, j.Fixture.Path, len(get.data))}
	a.check("R9110-9.1-05.01", "Support GET", "200 and matching content", true)
	if j.Binding.Protocol == protocolHTTP2 && j.Binding.Transport == "tls/tcp" {
		a.check("R9113-3.3-01.02", "Negotiate h2 through TLS ALPN", "h2", true)
	}
	if j.Binding.Protocol == protocolHTTP3 {
		a.check("R9114-3.2-01.01", "Use QUIC v1", "QUIC v1", true)
		a.check("R9114-3.2-01.02", "Negotiate h3 through TLS ALPN", "h3", true)
	}
	r.multiplexedHead(ctx, o, i, j, get)
	r.checkFile(ctx, o, i, j, get.observation(err, j.Fixture.HasClock))
	r.checkMalformed(ctx, o, i, j)
	switch j.Category {
	case "http2":
		r.checkFrameErrors2(ctx, o, i, j)
		r.checkLimits2(ctx, o, i, j)
	case "http3":
		r.checkFrameErrors3(ctx, o, i, j)
	}
}

// RFC 9113 section 8.1.1 and RFC 9114 section 4.1.2. The stream ends the
// content. A different Content-Length makes the response malformed.
func (a audit) contentLength(x exchange) {
	lengths := x.fields.Values(contentLength)
	if len(lengths) != 1 || !digits(lengths[0]) {
		return // The grammar check covers these values.
	}
	id := "R9113-8.1.1-01.02"
	if x.protocol == protocolHTTP3 {
		id = "R9114-4.1.2-01.01"
	}
	n, err := strconv.ParseUint(lengths[0], 10, 64)
	a.check(id, fmt.Sprintf("Content-Length %d", len(x.data)), fmt.Sprintf("%d octets in DATA frames", len(x.data)), err == nil && n == uint64(len(x.data)))
}

func (r *Report) multiplexedHead(ctx context.Context, o Options, i int, j contracts.Job, get exchange) {
	a := audit{r, i, "head", j.Binding.Protocol + " HEAD " + j.Fixture.Path}
	head, err := o.httpExchange(ctx, j, "HEAD")
	a.responseFrames(head, err, j.Fixture.HasClock)
	limit := head.fieldLimit
	if head.control != nil {
		limit = head.control.fieldLimit
	}
	r.fieldSizes(ctx, o, i, j, limit)
	if head.control != nil {
		a.controlStream(head.control)
	}
	if head.ping != nil {
		a.pingReply(head.ping)
	}
	if err != nil {
		a.block(headLength, err.Error())
		a.block(noBody, err.Error())
		return
	}
	a.headContent(head.data, head.readErr == nil)
	if head.status == 200 {
		a.headRange(ctx, o, j, head.fields)
		a.headFields(get.fields, head.fields)
		if comparableFields(get.fields, head.fields) {
			a.digests(headerFields(head.fields), []byte{}, get.data)
		}
	}
	a.headSupport(head.status, len(head.data) == 0 && head.readErr == nil)
	lengths := head.fields.Values(contentLength)
	if len(lengths) == 0 {
		r.gap(i, headLength, "inapplicable", "HEAD omitted Content-Length")
		return
	}
	if !comparableFields(get.fields, head.fields) || head.status != 200 {
		a.block(headLength, "Could not identify the GET representation")
		return
	}
	n, e := strconv.ParseUint(lengths[0], 10, 64)
	if e != nil || len(lengths) != 1 {
		a.block(headLength, "Cannot establish numeric Content-Length")
		return
	}
	a.check(headLength, fmt.Sprintf("Corresponding GET length %d", len(get.data)), "Compared HEAD Content-Length", n == uint64(len(get.data)))
}

func (a audit) framedContent(x exchange, j contracts.Job) {
	if x.bodyComplete && x.status == 200 {
		a.knownContent(x.observation(x.readErr, j.Fixture.HasClock), x.responseTrailers()...)
	}
}
