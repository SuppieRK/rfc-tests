package verify

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/net/http/httpguts"
)

var errFrameLimit = errors.New("frame observation limit reached")

// Preserve field order and spelling before net/http canonicalizes names.
type wireField struct{ name, value string }

type fieldSection struct {
	fields  []wireField
	trailer bool
}

func (x *exchange) addSection(fields []wireField) error {
	x.sections = append(x.sections, fieldSection{fields, x.status != 0})
	if x.status != 0 {
		return nil
	}
	h := sectionHeader(fields)
	status := h.Values(":status")
	if len(status) != 1 || len(status[0]) != 3 {
		return errors.New("missing or ambiguous :status")
	}
	code, err := strconv.Atoi(status[0])
	if err != nil || code < 100 || code > 599 {
		return errors.New("invalid :status")
	}
	if code >= 200 {
		x.status = code
		x.fields = h
	}
	return nil
}

type fieldRules struct{ prefix, order, connection, syntax, switching string }

// RFC 9113 sections 8.2 and 8.3, RFC 9114 sections 4.2 and 4.3.
func (a audit) responseFrames(x exchange, err error, hasClock *bool) {
	a.streamContent(x, err, hasClock)
	rules := fieldRules{"R9113-8", "R9113-8.3-01.04", "R9113-8.2.2-01.01", "R9113-8.2.1-04.01", "R9113-8.6-01.01"}
	if x.protocol == protocolHTTP3 {
		a.streamLimits3(x)
		rules = fieldRules{"R9114-4", "R9114-4.3-02.01", "R9114-4.2-02.01", "R9114-10.3-02.01", "R9114-4.5-01.01"}
	} else {
		a.connectionFrames2(x)
		a.responseSequence2(x)
		a.extensions2(x)
	}
	a.statusRequirements(x.status, x.fields)
	if x.fields != nil {
		a.trailers(x.fields, x.responseTrailers())
		a.metadata(message{code: x.status, fields: x.fields, target: x.target}, hasClock)
	}
	for n, section := range x.sections {
		sub := a
		sub.evidence += fmt.Sprintf(", field section %d", n+1)
		if !section.trailer {
			sub.responseValues(section.fields)
		}
		sub.fieldSyntax(section.fields, rules.syntax, x.protocol)
		sub.responseSection(section, rules, hasClock)
	}
}

func (a audit) streamContent(x exchange, err error, hasClock *bool) {
	// RFC 9110 sections 6.4.1 and 8.6. A successful CONNECT starts
	// a tunnel. Even Content-Length: 0 is forbidden.
	if x.method == http.MethodConnect && x.status >= 200 && x.status < 300 {
		lengths := x.fields.Values(contentLength)
		a.check("R9110-8.6-10.01", "Omit Content-Length on successful CONNECT", fmt.Sprintf("%d Content-Length fields", len(lengths)), len(lengths) == 0)
		return
	}
	a.bodylessStream(x, err)
	if !x.bodyComplete {
		return
	}
	if x.method != http.MethodHead && x.status >= 200 && x.status != 204 && x.status != 304 {
		a.contentLength(x)
	}
	// RFC 9530 section 2 applies to complete error responses as well.
	a.contentDigest(x.observation(err, hasClock), x.responseTrailers())
}

func (a audit) connectionFrames2(x exchange) {
	if x.firstFrame != "" {
		a.check("R9113-3.4-02.01", "SETTINGS as the server preface", x.firstFrame, x.firstFrame == "SETTINGS")
	}
	if x.ack {
		a.check("R9113-3.4-02.02", "Acknowledge the client preface SETTINGS", "SETTINGS ACK", true)
	}
	// RFC 9113 sections 6.6 and 8.4. The client sends ENABLE_PUSH=0 on every connection.
	if x.serverPush || x.status != 0 {
		a.check("R9113-6.6-01.01", "No PUSH_PROMISE with push disabled", fmt.Sprintf("PUSH_PROMISE observed: %t", x.serverPush), !x.serverPush)
	}
	// RFC 9113 section 6.5.2. Only explicit settings are observable.
	if v := x.pushSetting; v != nil {
		a.check("R9113-6.5.2-03.01", "SETTINGS_ENABLE_PUSH = 0", strconv.FormatUint(uint64(*v), 10), *v == 0)
	}
	if v := x.sizeSetting; v != nil {
		a.check("R9113-6.5.2-03.02", "SETTINGS_MAX_FRAME_SIZE from 16384 through 16777215", strconv.FormatUint(uint64(*v), 10), validFrameSize2(*v))
	}
	for _, fault := range x.faults {
		a.check(fault.rule, "Valid server frame", fault.detail, false)
	}
	if v := x.windowSetting; v != nil {
		a.check("R9113-6.5.2-03.03", "Initial stream window at most 2³¹−1", strconv.FormatUint(uint64(*v), 10), *v <= 1<<31-1)
	}
	// RFC 9113 section 6.4. A reset on the request stream cannot
	// cancel the evidence of a separate reset on an idle stream.
	const resetRule = "R9113-6.4-01.01"
	if x.idleReset != 0 {
		a.check(resetRule, "Reset on an open stream", fmt.Sprintf("Reset on idle stream %d", x.idleReset), false)
	} else if x.requestReset {
		a.check(resetRule, "Reset on an open stream", "Reset on request stream 1", true)
	}
	if x.oversized {
		a.check("R9113-4.1-02.01", "Frame payload at most 16384 octets", "Frame exceeded advertised limit", false)
	}
}

// RFC 9113 section 8.2.1 and RFC 9114 section 10.3. Check raw fields
// before converting names or trimming whitespace. Do not log field values.
func (a audit) fieldSyntax(fields []wireField, id, protocol string) {
	var invalid, padded []string
	for _, f := range fields {
		if !token(strings.TrimPrefix(f.name, ":")) || !httpguts.ValidHeaderFieldValue(f.value) {
			invalid = append(invalid, f.name)
		} else if strings.Trim(f.value, " \t") != f.value {
			padded = append(padded, f.name)
		}
	}
	// RFC 9114 section 10.3 is ambiguous about the position of legal characters.
	if len(invalid) == 0 && len(padded) > 0 && protocol == protocolHTTP3 {
		a.recommend(id, "Avoid leading or trailing SP or HTAB", fmt.Sprintf("Padded fields %q", padded), false)
		return
	}
	invalid = append(invalid, padded...)
	a.check(id, "Valid field names and values", fmt.Sprintf("Invalid fields %q", invalid), len(invalid) == 0)
}

func (a audit) responseSection(section fieldSection, rules fieldRules, hasClock *bool) {
	prefix := rules.prefix
	var connection, upper, late, other, requestOnly []string
	var status []string
	regular := false
	for _, f := range section.fields {
		name := strings.ToLower(f.name)
		if name != f.name {
			upper = append(upper, f.name)
		}
		if !strings.HasPrefix(name, ":") {
			regular = true
		} else if regular {
			late = append(late, name)
		}
		switch name {
		case ":status":
			status = append(status, f.value)
		case ":method", ":scheme", ":authority", ":path", ":protocol":
			requestOnly = append(requestOnly, name)
		case "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade", "te":
			connection = append(connection, name)
		default:
			if strings.HasPrefix(name, ":") {
				other = append(other, name)
			}
		}
	}
	a.check(prefix+".2-01.01", "Lowercase field names", fmt.Sprintf("Uppercase names %q", upper), len(upper) == 0)
	a.check(rules.connection, "Omit connection-specific response fields", fmt.Sprintf("Present %q", connection), len(connection) == 0)
	if section.trailer {
		a.check(prefix+".3-01.03", "Omit pseudo-fields in trailers", fmt.Sprintf("%d pseudo-fields", len(status)+len(other)+len(requestOnly)), len(status)+len(other)+len(requestOnly) == 0)
		return
	}
	a.check(rules.order, "Send pseudo-fields before regular fields", fmt.Sprintf("Late fields %q", late), len(late) == 0)
	a.check(prefix+".3-01.01", "Only defined pseudo-fields", fmt.Sprintf("Unknown pseudo-fields %q", other), len(other) == 0)
	a.check(prefix+".3-01.02", "Omit request pseudo-fields from responses", fmt.Sprintf("Request pseudo-fields %q", requestOnly), len(requestOnly) == 0)
	valid := len(status) == 1 && len(status[0]) == 3 && digits(status[0]) && status[0] >= "100" && status[0] <= "599"
	a.check(prefix+".3.2-01.01", "Exactly one three-digit :status", fmt.Sprintf("%q", status), valid)
	if len(status) == 1 {
		a.statusFields(status[0], valid, section.fields, rules.switching, hasClock)
	}
}

// RFC 9110 sections 8.6 and 15 apply even when a stream lacks a usable
// final response. A missing or duplicate :status has its own mapping rule.
func (a audit) statusFields(status string, valid bool, fields []wireField, switching string, hasClock *bool) {
	// RFC 9113 section 8.6 and RFC 9114 section 4.5 prohibit switching protocols.
	if valid {
		a.check(switching, "No 101 Switching Protocols", status, status != "101")
	}
	a.check("R9110-15-01.01", "Three digits in 100-599", strconv.Quote(status), valid)
	if valid && status[0] == '1' {
		code, _ := strconv.Atoi(status)
		a.metadata(message{code: code, fields: sectionHeader(fields)}, hasClock)
	}
	if !valid || (status[0] != '1' && status != "204") {
		return
	}
	id := "R9110-8.6-08.01"
	if status == "204" {
		id = "R9110-8.6-09.01"
	}
	present := false
	for _, f := range fields {
		if strings.EqualFold(f.name, contentLength) {
			present = true
		}
	}
	a.check(id, "Omit Content-Length in "+status, fmt.Sprintf("Present %t", present), !present)
}

func requestFields(req *http.Request) []wireField {
	fields := []wireField{{":method", req.Method}, {":scheme", req.URL.Scheme}, {":authority", req.Host}, {":path", req.URL.RequestURI()}, {"accept-encoding", "identity"}, {"user-agent", req.UserAgent()}}
	if req.Method == "CONNECT" {
		fields = append([]wireField{{":protocol", "websocket"}}, fields...)
		fields = append(fields, wireField{"sec-websocket-version", "13"})
	}
	return fields
}

// RFC 9113 sections 5.1 and 8.1. Only judge observed message boundaries.
func (a audit) responseSequence2(x exchange) {
	if x.earlyData || len(x.data) > 0 {
		a.check("R9113-8.1-04.01", "DATA after final response headers", fmt.Sprintf("Early DATA: %t", x.earlyData), !x.earlyData)
	}
	if x.earlyEnd || len(x.sections) > 1 && !x.sections[1].trailer {
		a.check("R9113-8.1-04.02", "Informational response without END_STREAM", fmt.Sprintf("Early END_STREAM: %t", x.earlyEnd), !x.earlyEnd)
	}
	if x.unfinishedTrailers || len(x.sections) > 0 && x.sections[len(x.sections)-1].trailer {
		a.check("R9113-8.1-04.03", "END_STREAM on trailers", fmt.Sprintf("Unfinished trailers: %t", x.unfinishedTrailers), !x.unfinishedTrailers)
	}
	if x.afterEnd {
		a.check("R9113-5.1-04.01", "No further DATA or HEADERS", "Frame on stream 1 after END_STREAM", false)
	}
}

// RFC 8441 section 3 and RFC 9218 section 7.1.
func (a audit) extensions2(x exchange) {
	if v := x.connectSetting; v != nil {
		a.check("R8441-3-01.01", "SETTINGS_ENABLE_CONNECT_PROTOCOL = 0 or 1", strconv.FormatUint(uint64(*v), 10), *v <= 1)
	}
	if x.connectEnabled {
		a.check("R8441-3-01.02", "No 0 after enabling extended CONNECT", fmt.Sprintf("Revoked: %t", x.connectRevoked), !x.connectRevoked)
	}
	if x.priorityUpdate || x.status != 0 {
		a.check("R9218-7.1-01.01", "No server PRIORITY_UPDATE", fmt.Sprintf("Observed: %t", x.priorityUpdate), !x.priorityUpdate)
	}
}

func (x exchange) responseTrailers() []wireField {
	var trailers []wireField
	for _, section := range x.sections {
		if section.trailer {
			trailers = append(trailers, section.fields...)
		}
	}
	return trailers
}

// RFC 9110 sections 15.3.5, 15.3.6 and 15.4.5. Even an empty trailer
// section is forbidden on 204 and 304. A 205 forbids only content.
func (a audit) bodylessStream(x exchange, err error) {
	trailers := len(x.sections) > 0 && x.sections[len(x.sections)-1].trailer
	if err != nil && len(x.data) == 0 && (!trailers || x.status == 205) {
		return
	}
	seen := fmt.Sprintf("%d observed bytes, trailers present %t", len(x.data), trailers)
	switch x.status {
	case 204:
		a.check("R9110-15.3.5-01.02", "No content or trailers in 204", seen, len(x.data) == 0 && !trailers)
	case 304:
		a.check("R9110-15.4.5-01.02", "No content or trailers in 304", seen, len(x.data) == 0 && !trailers)
	case 205:
		a.check("R9110-15.3.6-01.02", "No content in 205", seen, len(x.data) == 0)
	}
}

func sectionHeader(fields []wireField) http.Header {
	h := make(http.Header)
	for _, f := range fields {
		// Keep wire padding in sections for the protocol check.
		if !strings.HasPrefix(f.name, ":") {
			f.value = strings.Trim(f.value, " \t")
		}
		h.Add(f.name, f.value)
	}
	return h
}
