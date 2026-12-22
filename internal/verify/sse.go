package verify

import (
	"bytes"
	"fmt"
	"mime"
	"strconv"
	"strings"
	"unicode/utf8"
)

type eventAudit struct {
	audit
	sample exchange
}

// WHATWG HTML 9.2. Buffer one bounded sample during readiness. Evaluating
// that same response avoids opening a one-use event stream twice.
func (r *Report) events(i int, x exchange) {
	s := r.Scopes[i]
	a := eventAudit{audit{r, i, "event-stream", fmt.Sprintf("%s GET %s, status %d, %d representation bytes", x.protocol, s.Path, x.status, len(x.data))}, x}
	// SSE-01 and SSE-02 describe browser acceptance, not sender violations.
	a.emit("SSE-01", "EventSource opens on 200", strconv.Itoa(x.status), "info")
	types := x.fields.Values("Content-Type")
	_, params, _ := mime.ParseMediaType(x.fields.Get("Content-Type"))
	a.emit("SSE-02", "EventSource requires text/event-stream", fmt.Sprintf("%q", types), "info")
	if s.Mode == "capacity" {
		if x.fields.Get("X-Example-Capacity") != "exhausted" {
			r.gap(i, "SSE-07", "unobservable", "No public capacity indication")
			a.gap(3, "inapplicable", "Capacity sample only")
			return
		}
		result := "warning"
		if x.status/100 == 5 {
			result = "pass"
		}
		a.emit("SSE-07", "A declared capacity response should use 5xx", strconv.Itoa(x.status), result)
		a.gap(3, "inapplicable", "Capacity sample only")
		return
	}
	if cs, ok := params["charset"]; ok {
		result := "fail"
		if strings.EqualFold(cs, "utf-8") {
			result = "pass"
		}
		a.emit("SSE-03", "Declared charset must be UTF-8", fmt.Sprintf("%q", cs), result)
	} else {
		r.gap(i, "SSE-03", "inapplicable", "No charset declared")
	}
	if enc := x.fields.Values("Content-Encoding"); len(enc) > 0 && (len(enc) != 1 || !strings.EqualFold(enc[0], "identity")) {
		a.gap(4, "blocked", "Identity representation unavailable")
		return
	}
	if a.validEncoding() {
		a.checkBlocks()
	}
}

func (a eventAudit) emit(id, want, seen, result string) {
	x := a.sample
	evidence := []string{a.evidence}
	if id == "SSE-02" && len(x.data) > 0 {
		end := "EOF"
		if x.readErr != nil {
			end = x.readErr.Error()
		}
		evidence = append(evidence, fmt.Sprintf("Read end offsets %v, end %s", x.readEnds, end))
	}
	a.r.Findings = append(a.r.Findings, Finding{Scope: a.i, Standard: "WHATWG-HTML", Rule: id, Scenario: a.scenario, Expected: want, Observed: seen, Producer: "rfc-tests/" + inventoryRevision, Case: a.r.Scopes[a.i].Mode, Evidence: evidence, Outcome: result, Reason: want})
}

func (a eventAudit) gap(start int, state, reason string) {
	for n := start; n <= 6; n++ {
		a.r.gap(a.i, fmt.Sprintf("SSE-%02d", n), state, reason)
	}
}

// SSE-04. Only a complete response can establish a truncated final scalar.
func (a eventAudit) validEncoding() bool {
	x := a.sample
	data := x.data
	for len(data) > 0 {
		if x.readErr != nil && !utf8.FullRune(data) {
			break
		}
		scalar, n := utf8.DecodeRune(data)
		if scalar == utf8.RuneError && n == 1 {
			a.emit("SSE-04", "Encode the stream as UTF-8", fmt.Sprintf("Invalid UTF-8 at byte %d", len(x.data)-len(data)), "fail")
			a.gap(5, "inapplicable", "Invalid encoding prevents grammar checks")
			return false
		}
		data = data[n:]
	}
	if x.readErr != nil {
		state := "blocked"
		if x.prefixStop {
			state = "unobservable"
		}
		a.gap(4, state, x.readErr.Error())
		return false
	}
	a.emit("SSE-04", "Encode the stream as UTF-8", "Valid UTF-8", "pass")
	return true
}

// SSE-05 and SSE-06. Ignore a single leading BOM. CRLF counts as one
// terminator even when it arrived across two different network reads.
func (a eventAudit) checkBlocks() {
	data := bytes.TrimPrefix(a.sample.data, []byte("\uFEFF"))
	boundary := true
	lines, comments := 0, 0
	for len(data) > 0 {
		n := bytes.IndexAny(data, "\r\n")
		if n < 0 {
			boundary = false
			break
		}
		boundary = n == 0
		if data[0] == ':' {
			comments++
		}
		lines++
		if data[n] == '\r' && n+1 < len(data) && data[n+1] == '\n' {
			n++
		}
		data = data[n+1:]
	}
	if len(data) > 0 {
		a.r.gap(a.i, "SSE-05", "unobservable", "Unterminated line at the end of the last block")
	} else {
		a.emit("SSE-05", "Separate stream lines with CR, LF or CRLF", fmt.Sprintf("%d lines including %d comments", lines, comments), "pass")
	}
	result := "fail"
	if boundary {
		result = "pass"
	}
	a.emit("SSE-06", "End each block with an empty line", fmt.Sprintf("At block boundary: %t", boundary), result)
}
