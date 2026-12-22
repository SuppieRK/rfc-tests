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
	for _, f := range extra {
		if f.name == "range" && strings.Contains(f.value, ",") {
			return size + multipartOverhead
		}
	}
	return size
}

func (x exchange) identity(j contracts.Job) bool {
	coding := x.fields.Get("Content-Encoding")
	return x.status == 200 && x.readErr == nil && (coding == "" || strings.EqualFold(coding, "identity")) && strings.EqualFold(hex.EncodeToString(x.data), j.Fixture.IdentityHex)
}

func (o Options) httpExchange(ctx context.Context, j contracts.Job, method string, extra ...wireField) (exchange, error) {
	if j.Category == "http2" {
		return o.frames2(ctx, j, method, nil, extra...)
	}
	return o.frames3(ctx, j, method, nil, extra...)
}

// RFC 9110 sections 8.6 and 9.3.2 apply on each declared HTTP transport.
func (r *Report) multiplexed(ctx context.Context, o Options, i int, j contracts.Job, sample exchange) {
	a := audit{r, i, "get", j.Binding.Protocol + " GET " + j.Fixture.Path + " during readiness"}
	a.responseFrames(sample, sample.readErr)
	get, err := sample, sample.readErr
	if err == nil && sample.identity(j) {
		get, err = o.httpExchange(ctx, j, "GET")
		a.evidence = j.Binding.Protocol + " GET " + j.Fixture.Path
		a.responseFrames(get, err)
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
	a.metadata(message{code: get.status, fields: get.fields}, j.Fixture.HasClock)
	if j.Binding.Protocol == protocolHTTP2 && j.Binding.Transport == "tls/tcp" {
		a.check("R9113-3.3-01.02", "Negotiate h2 through TLS ALPN", "h2", true)
	}
	if j.Binding.Protocol == protocolHTTP3 {
		a.check("R9114-3.2-01.01", "Use QUIC v1", "QUIC v1", true)
		a.check("R9114-3.2-01.02", "Negotiate h3 through TLS ALPN", "h3", true)
	}
	r.multiplexedHead(ctx, o, i, j, get)
	r.checkFile(ctx, o, i, j, observation{version: get.protocol, code: get.status, fields: get.fields})
	if j.Category == "http2" {
		r.checkMalformed(ctx, o, i, j)
	}
}

func (r *Report) multiplexedHead(ctx context.Context, o Options, i int, j contracts.Job, get exchange) {
	a := audit{r, i, "head", j.Binding.Protocol + " HEAD " + j.Fixture.Path}
	head, err := o.httpExchange(ctx, j, "HEAD")
	a.responseFrames(head, err)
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
	a.metadata(message{code: head.status, fields: head.fields}, j.Fixture.HasClock)
	if head.readErr != nil && len(head.data) == 0 {
		a.block(noBody, head.readErr.Error())
	} else {
		a.check(noBody, "No content on the HEAD stream", fmt.Sprintf("Content observed: %t", len(head.data) > 0), len(head.data) == 0)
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
	a.check(headLength, fmt.Sprintf("Corresponding GET length %d", len(get.data)), fmt.Sprint(lengths), n == uint64(len(get.data)))
}
