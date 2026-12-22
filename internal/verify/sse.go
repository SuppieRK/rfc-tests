package verify

import (
	"bytes"
	"fmt"
	"mime"
	"strings"
	"unicode/utf8"
)

const eventSource = "https://html.spec.whatwg.org/multipage/server-sent-events.html#the-eventsource-interface"
const eventGrammar = "https://html.spec.whatwg.org/multipage/server-sent-events.html#parsing-an-event-stream"
const eventType = "https://html.spec.whatwg.org/multipage/iana.html#text/event-stream"

// WHATWG HTML 9.2. Buffer one bounded sample during readiness. Evaluating
// that same response avoids opening a one-use event stream twice.
func (r *Report) events(i int, x exchange) {
	s := r.Scopes[i]
	a := audit{r, i, "event-stream", fmt.Sprintf("%s GET %s, status %d, %d representation bytes", x.protocol, s.Path, x.status, len(x.data))}
	emit := func(id, src, want, seen, result string) {
		evidence := []string{a.evidence}
		if id == "SSE-02" && len(x.data) > 0 {
			end := "EOF"
			if x.readErr != nil {
				end = x.readErr.Error()
			}
			evidence = append(evidence, fmt.Sprintf("Read end offsets %v, end %s", x.readEnds, end))
		}
		r.Findings = append(r.Findings, Finding{Scope: i, Standard: "WHATWG-HTML", Rule: id, Source: src, Scenario: a.scenario, Expected: want, Observed: seen, Producer: "rfc-tests/" + inventoryRevision, Case: s.Mode, Evidence: evidence, Outcome: result, Reason: want})
	}
	gap := func(start int, state, reason string) {
		for n := start; n <= 6; n++ {
			r.gap(i, fmt.Sprintf("SSE-%02d", n), state, reason)
		}
	}
	// SSE-01 and SSE-02 describe browser acceptance, not sender violations.
	emit("SSE-01", eventSource, "EventSource opens on 200", fmt.Sprint(x.status), "info")
	types := x.fields.Values("Content-Type")
	typ, params, err := mime.ParseMediaType(x.fields.Get("Content-Type"))
	emit("SSE-02", eventSource, "EventSource requires text/event-stream", fmt.Sprintf("%q", types), "info")
	if s.Mode == "capacity" {
		if x.fields.Get("X-Example-Capacity") != "exhausted" {
			r.gap(i, "SSE-07", "unobservable", "No public capacity indication")
			gap(3, "inapplicable", "Capacity sample only")
			return
		}
		result := "warning"
		if x.status/100 == 5 {
			result = "pass"
		}
		emit("SSE-07", eventType, "A declared capacity response should use 5xx", fmt.Sprint(x.status), result)
		gap(3, "inapplicable", "Capacity sample only")
		return
	}
	if x.status == 200 && (len(types) > 1 || len(types) == 1 && err != nil) {
		gap(3, "blocked", "Ambiguous media parameters")
		return
	}
	if x.status != 200 || len(types) != 1 || typ != "text/event-stream" {
		gap(3, "inapplicable", "No EventSource opening")
		return
	}
	if cs, ok := params["charset"]; ok {
		result := "fail"
		if strings.EqualFold(cs, "utf-8") {
			result = "pass"
		}
		emit("SSE-03", eventType, "Declared charset must be UTF-8", fmt.Sprintf("%q", cs), result)
	} else {
		r.gap(i, "SSE-03", "inapplicable", "No charset declared")
	}
	if enc := x.fields.Values("Content-Encoding"); len(enc) > 0 && (len(enc) != 1 || !strings.EqualFold(enc[0], "identity")) {
		gap(4, "blocked", "Identity representation unavailable")
		return
	}
	// SSE-04. Only a complete response can establish a truncated final scalar.
	data := x.data
	for len(data) > 0 {
		if x.readErr != nil && !utf8.FullRune(data) {
			break
		}
		scalar, n := utf8.DecodeRune(data)
		if scalar == utf8.RuneError && n == 1 {
			emit("SSE-04", eventGrammar, "Encode the stream as UTF-8", fmt.Sprintf("Invalid UTF-8 at byte %d", len(x.data)-len(data)), "fail")
			gap(5, "inapplicable", "Invalid encoding prevents grammar checks")
			return
		}
		data = data[n:]
	}
	if x.readErr != nil {
		state := "blocked"
		if x.prefixStop {
			state = "unobservable"
		}
		gap(4, state, x.readErr.Error())
		return
	}
	emit("SSE-04", eventGrammar, "Encode the stream as UTF-8", "Valid UTF-8", "pass")
	// SSE-05 and SSE-06. Ignore a single leading BOM. CRLF counts as one
	// terminator even when it arrived across two different network reads.
	data = bytes.TrimPrefix(x.data, []byte("\uFEFF"))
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
		r.gap(i, "SSE-05", "unobservable", "Unterminated line at the end of the last block")
	} else {
		emit("SSE-05", eventGrammar, "Separate stream lines with CR, LF or CRLF", fmt.Sprintf("%d lines including %d comments", lines, comments), "pass")
	}
	result := "fail"
	if boundary {
		result = "pass"
	}
	emit("SSE-06", eventGrammar, "End each block with an empty line", fmt.Sprintf("At block boundary: %t", boundary), result)
}
