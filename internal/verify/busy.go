package verify

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"slices"

	"github.com/SuppieRK/rfc-tests/contracts"
)

// RFC 9112 section 9.5. A configured 503 simulates temporary overload.
// The two ordinary requests exercise persistence without generating load.
// Neither timing nor transport flow-control internals are assessed.
func (r *Report) checkBusy(ctx context.Context, o Options, i int, j contracts.Job) {
	const rule = "R9112-9.5-04.01"
	a := audit{r, i, "temporary-busy", "Configured 503 followed by OPTIONS * on one connection"}
	first := "GET " + j.Fixture.Path + " HTTP/1.1\r\nHost: " + j.Binding.Authority + "\r\nAccept-Encoding: identity\r\n\r\n"
	x := o.observe(ctx, j, a, first+requestLine(j, "OPTIONS", "*", ""), false)
	if x.err != nil || x.version != "HTTP/1.1" || x.code != 503 {
		a.block(rule, "Simulated temporary unavailability no longer established")
		return
	}
	if slices.Contains(list(x.fields, "Connection"), "close") {
		a.recommend(rule, "Sustain persistence when possible", "503 explicitly closes connection", false)
		return
	}
	reader := bufio.NewReader(bytes.NewReader(x.raw))
	res, err := finalResponse(reader, "GET")
	if err != nil || res.Close {
		a.block(rule, "No independently delimited 503")
		return
	}
	if _, err = io.Copy(io.Discard, res.Body); err != nil {
		a.block(rule, "Incomplete 503")
		return
	}
	next, err := finalResponse(reader, "OPTIONS")
	if err != nil || next.Proto != "HTTP/1.1" || next.StatusCode > 599 {
		a.block(rule, "No second final HTTP/1.1 response")
		return
	}
	a.recommend(rule, "Sustain persistence when possible", "HTTP/1.1 connection reused after simulated 503", true)
}
