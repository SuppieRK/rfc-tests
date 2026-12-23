package verify

import (
	"context"

	"github.com/SuppieRK/rfc-tests/contracts"
)

// A sample can have any final status. Reuse its one GET without following redirects.
func (o Options) sampleReadiness(ctx context.Context, j contracts.Job, s *Scope, x *exchange) {
	s.Reason = "No final response on sample route"
	if j.Category == "http1" {
		res := o.capture(ctx, j, requestLine(j, "GET", j.Fixture.Path, ""), false)
		if res.err != nil || res.version != http11 || res.code < 200 {
			return
		}
		x.firstHTTP1 = &res
	} else {
		res, err := o.httpExchange(ctx, j, "GET")
		if res.status < 200 {
			return
		}
		*x = res
		x.readErr = err
	}
	s.Gate = "ready"
	s.Observed = &s.Protocol
	s.Evidence = []string{"GET " + j.Fixture.Path}
	s.Reason = "Sample response available"
}
func (r *Report) sampleHeaders(i int, j contracts.Job, x exchange) {
	a := audit{r, i, "sample", "GET " + j.Fixture.Path}
	if res := x.firstHTTP1; res != nil {
		a.interimResponses(*res)
		a.headers(res.message, j.Fixture.HasClock)
		// RFC 9110 sections 15.3.5, 15.3.6 and 15.4.5.
		switch res.code {
		case 204, 304:
			a.bodylessGET(*res)
		case 205:
			a.resetContent(*res)
		}
		a.knownContent(*res)
		return
	}
	a.responseFrames(x, x.readErr, j.Fixture.HasClock)
	a.framedContent(x, j)
}

const cookieValue = "a=1; b=2"

func (o Options) reflected(ctx context.Context, j contracts.Job, fields, trailers []wireField) (exchange, error) {
	req, err := request(ctx, j.Binding, "GET", j.Fixture.Path)
	if err != nil {
		return exchange{}, err
	}
	return o.streamExchange(ctx, j, streamRequest{fields: append(requestFields(req), fields...), trailers: trailers, limit: 4096})
}

func (o Options) reflectReady(ctx context.Context, j contracts.Job, s *Scope) {
	field := wireField{exampleField, "normal"}
	if j.Fixture.Mode == "cookie" {
		field = wireField{"cookie", cookieValue}
	}
	x, err := o.reflected(ctx, j, []wireField{field}, nil)
	s.Reason = "Expected public field echo unavailable"
	if err == nil && x.status == 200 && string(x.data) == field.value {
		s.Gate = "ready"
		s.Observed = &s.Protocol
		s.Reason = "Field echo control matched"
		s.Evidence = []string{"GET " + j.Fixture.Path}
	}
}

// RFC 9113 section 8.2.3 and RFC 9114 section 4.2.1. The route exposes
// the single value passed to the application, using synthetic cookies.
func (r *Report) checkCookie(ctx context.Context, o Options, i int, j contracts.Job) {
	a := audit{r, i, "split-cookie", "Two Cookie fields on the echo route"}
	id := "R9113-8.2.3-02.01"
	if j.Category == "http3" {
		id = "R9114-4.2.1-02.01"
	}
	x, err := o.reflected(ctx, j, []wireField{{"cookie", "a=1"}, {"cookie", "b=2"}}, nil)
	a.responseFrames(x, err, j.Fixture.HasClock)
	if err != nil {
		a.block(id, "No complete field echo")
		return
	}
	if x.status != 200 {
		r.gap(i, id, "unobservable", "Field echo unavailable")
		return
	}
	a.check(id, "Join Cookie fields with a semicolon and space", "Compared with single-field control", string(x.data) == cookieValue)
}

// RFC 9110 sections 5.5 and 6.5.1. Use the same field-echo contract on each transport.
func (r *Report) checkFramedField(ctx context.Context, o Options, i int, j contracts.Job) {
	for _, tc := range []struct {
		name, id, want   string
		fields, trailers []wireField
	}{
		{"opaque-field", "R9112-1.2-02.01", "\x80", []wireField{{exampleField, "\x80"}}, nil},
		{"trailer-as-header", "R9112-7.1.2-01.01", "", []wireField{{"trailer", exampleField}}, []wireField{{exampleField, "trailer-only"}}},
	} {
		a := audit{r, i, tc.name, "X-Example on the field echo route"}
		x, err := o.reflected(ctx, j, tc.fields, tc.trailers)
		a.responseFrames(x, err, j.Fixture.HasClock)
		if err != nil {
			a.block(tc.id, "Echo unavailable")
			continue
		}
		if x.status != 200 || tc.name == "trailer-as-header" && len(x.data) > 0 && string(x.data) != "trailer-only" {
			r.gap(i, tc.id, "unobservable", "No comparable field echo")
			continue
		}
		a.check(tc.id, "Preserve the header value separately from trailers", "Compared the echoed bytes", string(x.data) == tc.want)
	}
}
