package verify

import (
	"context"
	"fmt"
	"strings"

	"github.com/SuppieRK/rfc-tests/contracts"
)

// RFC 9112 section 10.1. The fold is inside the representation.
// The enclosing POST always has ordinary, unfolded fields.
func (o Options) enclosedField(ctx context.Context, j contracts.Job, value string) observation {
	body := "HTTP/1.1 204 No Content\r\nX-Example: " + value + "\r\n\r\n"
	fields := fmt.Sprintf("Content-Type: message/http; msgtype=response\r\nContent-Length: %d\r\n", len(body))
	return o.capture(ctx, j, requestLine(j, "POST", j.Fixture.Path, fields)+body, false)
}

func (r *Report) checkMessage(ctx context.Context, o Options, i int, j contracts.Job) {
	a := audit{r, i, "embedded-fold", "Consume message/http with a folded X-Example value"}
	x := a.checkedStatus(o.enclosedField(ctx, j, "a\r\n b"))
	value, err := x.content(4096)
	if x.err != nil || x.code != 200 || err != nil || len(value) > 4096 {
		a.block("R9112-10.1-01.03", "No observable consumed value")
		return
	}
	match := len(value) >= 3 && value[0] == 'a' && value[len(value)-1] == 'b' && strings.Trim(string(value[1:len(value)-1]), " ") == ""
	a.check("R9112-10.1-01.03", "One or more spaces in place of the fold", fmt.Sprintf("%d bytes, normalized %t", len(value), match), match)
}
