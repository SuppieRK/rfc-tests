package verify

import (
	"bytes"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"
)

var entityTag = regexp.MustCompile(`^(W/)?"[^\x00-\x20\x22\x7f]*"$`)

func (a audit) headers(m message, hasClock *bool) {
	a.check("R9110-15-01.01", "Three digits in 100-599", strconv.Itoa(m.code), m.code >= 100 && m.code <= 599)
	a.headerSyntax(m)
	a.rawFields(m)
	a.statusRequirements(m.code, m.fields)
	a.metadata(m, hasClock)
	a.framingFields(m)
	a.connectionFields(m)
}

// RFC 9112 sections 2, 4 and 5. Header syntax needs no status semantics.
func (a audit) headerSyntax(m message) {
	line := strconv.QuoteToASCII(m.line)
	a.check("R9112-2.1-01.01", "All response head lines terminated with CRLF", fmt.Sprintf("CRLF %t", m.crlf), m.crlf)
	a.check("R9112-2.2-03.01", "No bare CR outside content", fmt.Sprintf("Bare CR %t", m.bareCR), !m.bareCR)
	a.check("R9112-2.2-06.01", "No whitespace before first field", fmt.Sprintf("Leading space %t", m.firstSpace), !m.firstSpace)
	if m.version != "" {
		a.versionSyntax(m)
	}
	if !http1Version(m.version) {
		a.recognizeStatus(m)
	} else {
		a.check(statusLine, "Version SP status SP optional phrase and CRLF", line, m.validHTTPStatus())
		if len(m.line) == 12 || len(m.line) == 13 && m.line[12] == ' ' {
			a.check("R9112-4-02.01", "Space after code when reason is absent", line, len(m.line) == 13)
		}
	}
	a.check("R9112-5-01.01", "Token field names, colon and permitted value octets", fmt.Sprintf("Field grammar valid %t", m.goodFields), m.goodFields)
	a.check("R9112-5.2-01.01", "No obsolete folding", fmt.Sprintf("Folded %t", m.folded), !m.folded)
}

func (a audit) interimResponses(x observation) {
	for n, m := range x.interim {
		sub := a
		sub.scenario += fmt.Sprintf("-interim-%d", n+1)
		sub.headers(m, x.hasClock)
		next := x.message
		if n+1 < len(x.interim) {
			next = x.interim[n+1]
		}
		if !next.validHTTPStatus() && !next.missingFinalSpace() {
			sub.uncertain("R9112-6.3-01.02", "No recognizable next status line")
			sub.uncertain("R9110-15.2-01.02", "No recognizable next status line")
			continue
		}
		sub.check("R9112-6.3-01.02", "Next response immediately follows interim headers", "Next status line parsed", true)
		sub.check("R9110-15.2-01.02", "No content before the next response", "Next status line parsed", true)
	}
	// RFC 9112 section 9.2. A switch is not an ordinary final response.
	if len(x.interim) > 0 && x.code >= 200 && x.code <= 599 && (x.validHTTPStatus() || x.missingFinalSpace()) {
		a.check("R9112-9.2-01.01", "Interim responses precede final status", x.line, true)
	}
}

func (a audit) response(x observation, method string, legacy bool) {
	a.interimResponses(x)
	a.headers(x.message, x.hasClock)
	if legacy {
		// RFC 9112 section 9.3, final alternative. No HTTP/1.0 keep-alive was requested.
		a.closure("R9112-9.3-02.04", x, method)
		a.check("R9110-15.2-01.01", "No 1xx response to HTTP/1.0", strconv.Itoa(len(x.interim)), len(x.interim) == 0 && x.code >= 200)
		a.check("R9112-6.1-07.01", "No transfer coding sent to HTTP/1.0", fmt.Sprintf("%d Transfer-Encoding fields", len(x.fields.Values(transferEncoding))), x.fields.Values(transferEncoding) == nil)
	}
	if x.code == 101 {
		return
	}
	a.responseConnection(x, method, legacy)
	te := list(x.fields, transferEncoding)
	if !legacy {
		if len(te) == 0 {
			a.check("R9112-7.4-01.01", "No coding is acceptable", "Uncoded response", true)
		} else if len(te) == 1 && te[0] == "chunked" {
			a.check("R9112-7.4-01.02", "Chunked is acceptable on HTTP/1.1", "Chunked response", true)
		}
		a.check("R9112-7.4-01.03", "Absent TE permits only chunked or no coding", fmt.Sprintf("%d transfer codings", len(te)), len(te) == 0 || len(te) == 1 && te[0] == "chunked")
	}
	switch {
	case method == "HEAD":
		a.emptyResponse(x, method, "R9112-6.3-01.01")
	case x.code == 204 || x.code == 304:
		a.bodylessGET(x)
	default:
		a.responseBody(x, method, te)
	}
}

type chunkResult struct {
	fields                  []wireField
	positive, dataOK, endOK bool
	extension, badExt       bool
	detail                  string
}

// RFC 9112 section 7.1.1. BWS may surround the delimiters. A quoted
// semicolon is part of the value, not the next extension.
const tokenPattern = "[!#$%&'*+.^_" + string(rune(96)) + "|~0-9A-Za-z-]+"
const quotedPattern = "\"(?:[^\"\\\\\\x00-\\x08\\x0a-\\x1f\\x7f]|\\\\[^\\x00-\\x08\\x0a-\\x1f\\x7f])*\""

var extensions = regexp.MustCompile("^([ \t]*;[ \t]*" + tokenPattern + "([ \t]*=[ \t]*(" + tokenPattern + "|" + quotedPattern + "))?)+$")

func checkChunks(body []byte) chunkResult {
	c := chunkResult{dataOK: true, detail: "Missing terminal chunk"}
	for len(body) > 0 {
		line, tail, ok := bytes.Cut(body, []byte("\r\n"))
		size, _, ext := strings.Cut(string(line), ";")
		if ext {
			c.extension = true
			size = strings.TrimRight(size, " \t")
			if !extensions.Match(line[len(size):]) {
				c.badExt = true
			}
		}
		n, err := strconv.ParseUint(size, 16, 64)
		if !ok || err != nil {
			c.dataOK = false
			c.detail = "Invalid chunk size line"
			return c
		}
		if n == 0 {
			return c.trailers(tail)
		}
		c.positive = true
		if n > uint64(len(tail)) || !bytes.HasPrefix(tail[n:], []byte("\r\n")) {
			c.dataOK = false
			c.detail = "Chunk length or terminator mismatch"
			return c
		}
		body = tail[n+2:]
	}
	return c
}

// RFC 9110 sections 15.3.7 and 15.4.5 require the same six fields
// when they would have been included in the corresponding 200.
func (a audit) requiredMetadata(get, x observation) {
	for _, h := range []struct{ name, partial, unchanged string }{
		{"Date", "R9110-15.3.7-01.01", "R9110-15.4.5-05.01"},
		{"Cache-Control", "R9110-15.3.7-01.02", "R9110-15.4.5-08.01"},
		{"ETag", "R9110-15.3.7-01.03", "R9110-15.4.5-06.01"},
		{"Expires", "R9110-15.3.7-01.04", "R9110-15.4.5-09.01"},
		{"Content-Location", "R9110-15.3.7-01.05", "R9110-15.4.5-04.01"},
		{"Vary", "R9110-15.3.7-01.06", "R9110-15.4.5-07.01"},
	} {
		if get.fields.Values(h.name) == nil {
			continue
		}
		id := h.partial
		if x.code == 304 {
			id = h.unchanged
		}
		present := x.fields.Values(h.name) != nil
		a.check(id, "Include "+h.name, fmt.Sprintf("Present %t", present), present)
	}
}

func (a audit) metadata(m message, hasClock *bool) {
	// RFC 9110 section 8.8.3. Preserve case and opaque high octets.
	if tags := m.fields.Values("ETag"); len(tags) > 0 {
		a.check("R9110-8.8.3-01.01", "One quoted opaque tag with optional W/ prefix", fmt.Sprintf("%d ETag field values", len(tags)), len(tags) == 1 && entityTag.MatchString(tags[0]))
	}
	a.date(m, hasClock)
	if m.code == 405 {
		var allow []string
		for _, v := range m.fields.Values("Allow") {
			for method := range strings.SplitSeq(v, ",") {
				allow = append(allow, strings.TrimSpace(method))
			}
		}
		// RFC 9110 section 15.5.6. A file GET establishes no methods on
		// the separate missing-resource control or the server-wide target.
		scope := a.r.Scopes[a.i]
		known := scope.Mode == "http" && a.scenario != "get" && m.target != "" && m.target == scope.Path
		a.check("R9110-10.2.1-01.01", "Allow lists the supported methods on 405", fmt.Sprintf("%d methods, GET support established: %t", len(allow), known), len(allow) > 0 && (!known || slices.Contains(allow, "GET")))
	}
	a.lengthGrammar(m.fields)
}

// RFC 9110 section 8.6 applies even if the body is incomplete.
func (a audit) lengthGrammar(fields http.Header) {
	cl := fields.Values(contentLength)
	if len(cl) > 0 {
		a.check("R9110-8.6-01.01", "One nonnegative decimal length", fmt.Sprintf("%d Content-Length fields", len(cl)), len(cl) == 1 && digits(cl[0]))
	}
}

// RFC 9112 sections 6.1 and 6.2.
func (a audit) framingFields(m message) {
	cl := m.fields.Values(contentLength)
	te := list(m.fields, transferEncoding)
	if len(te) > 0 {
		a.check("R9112-6.2-01.01", "No Content-Length with Transfer-Encoding", fmt.Sprintf("%d Content-Length fields", len(cl)), len(cl) == 0)
		chunkCount := 0
		for _, coding := range te {
			if coding == "chunked" {
				chunkCount++
			}
		}
		a.check("R9112-6.1-02.01", "No repeated chunked transfer coding", fmt.Sprintf("%d transfer codings", len(te)), chunkCount <= 1)
	}
	if m.code < 200 {
		a.check("R9112-6.1-06.01", "No Transfer-Encoding in 1xx", fmt.Sprintf("%d transfer codings", len(te)), len(te) == 0)
		a.check("R9110-8.6-08.01", "No Content-Length in 1xx", fmt.Sprintf("%d Content-Length fields", len(cl)), len(cl) == 0)
	}
	if m.code == 204 {
		a.check("R9112-6.1-06.02", "No Transfer-Encoding in 204", fmt.Sprintf("%d transfer codings", len(te)), len(te) == 0)
		a.check("R9110-8.6-09.01", "No Content-Length in 204", fmt.Sprintf("%d Content-Length fields", len(cl)), len(cl) == 0)
	}
}

// RFC 9110 section 7.6.1.
func (a audit) connectionFields(m message) {
	// RFC 9110 section 15.5.22. HTTP/2 and HTTP/3 prohibit Upgrade.
	if m.code == http.StatusUpgradeRequired {
		valid := validProtocols(m.fields.Values("Upgrade"))
		a.check(upgradeRequiredRule, "Upgrade identifying a required protocol", fmt.Sprintf("Valid: %t", valid), valid)
	}
	for _, name := range []string{"Keep-Alive", "Upgrade", "TE"} {
		if m.fields.Values(name) != nil {
			a.check("R9110-7.6.1-01.01", "Nominate "+name+" in Connection", fmt.Sprintf("%d options", len(list(m.fields, "Connection"))), slices.Contains(list(m.fields, "Connection"), strings.ToLower(name)))
		}
	}
	if options := list(m.fields, "Connection"); len(options) > 0 {
		ok := true
		for _, v := range options {
			if slices.Contains([]string{"content-type", "content-encoding", "content-language", "content-location", "content-range", "cache-control", "etag"}, v) {
				ok = false
			}
		}
		a.check("R9110-7.6.1-02.01", "No end-to-end representation metadata as connection options", fmt.Sprintf("%d options", len(options)), ok)
	}
}

func (a audit) responseConnection(x observation, method string, legacy bool) {
	// RFC 9112 section 9.5. Only a peer-reported timeout is evidence.
	// A local deadline says nothing about a server timeout.
	if x.code == 408 {
		if x.end == orderlyEOF {
			a.recommend("R9112-9.5-02.01", "Gracefully close on timeout", "408 and orderly EOF", true)
		} else {
			a.block("R9112-9.5-02.01", "No graceful end established after 408")
		}
	}
	signals := slices.Contains(list(x.fields, "Connection"), "close")
	if x.nonPersistent && x.code >= 200 {
		a.check("R9112-9.3-03.01", "Include close in a nonpersistent final response", fmt.Sprintf("Close signalled: %t", signals), signals)
	}
	if !legacy {
		a.closure("R9112-9.6-02.01", x, method)
		a.recommend("R9112-9.6-03.01", "Repeat close in final Connection", fmt.Sprintf("Close signalled: %t", signals), signals)
	}
	// RFC 9112 section 9.6. A close option directly signals intent.
	// Without a signal, EOF alone cannot establish that closure was planned.
	if signals {
		a.recommend("R9112-9.6-01.01", "Signal planned closure", "Connection includes close", true)
		a.closure("R9112-9.6-04.01", x, method)
	}
	if x.ended(method) {
		if !legacy {
			a.check("R9112-9.3-02.01", "Disable persistence after close", "Connection ended", true)
		}
		if legacy {
			a.check("R9112-9.3-02.03", "No persistence without HTTP/1.0 keep-alive", "Connection ended", true)
		}
	}
}

func (a audit) bodylessGET(x observation) {
	id := "R9112-6.3-01.03"
	if x.code == 304 {
		id = "R9112-6.3-01.04"
	}
	a.emptyResponse(x, "GET", id)
}

func (a audit) emptyResponse(x observation, method, empty string) {
	if !x.ended(method) && len(x.body) == 0 {
		a.block(empty, "no final boundary")
		return
	}
	seen := fmt.Sprintf("%d octets after headers", len(x.body))
	a.check(empty, "End at header terminator", seen, len(x.body) == 0)
	a.check("R9112-6-01.02", "Honor bodyless method or status", seen, len(x.body) == 0)
	if x.code == 204 {
		a.check("R9110-15.3.5-01.02", "No content in 204", seen, len(x.body) == 0)
	}
	if x.code == 304 {
		a.check("R9110-15.4.5-01.02", "No content in 304", seen, len(x.body) == 0)
	}
}

// RFC 9112 section 9.8. A missing closure alert cannot establish the
// completeness of a response whose only delimiter is the connection end.
func (a audit) uncertainTLSBody(x observation, te []string) {
	if x.end != bareTLS || len(te) != 0 || x.fields.Values(contentLength) != nil {
		return
	}
	for _, id := range []string{"R9112-6.3-11.01", "R9110-6.1-01.02"} {
		a.r.gap(a.i, id, "unobservable", a.scenario+" - No independent body boundary before TCP EOF without a TLS alert")
	}
}

func (a audit) responseBody(x observation, method string, te []string) {
	// An early EOF can disprove a declared length or chunk boundary.
	if x.end != orderlyEOF && !x.ended(method) {
		a.uncertainTLSBody(x, te)
		return
	}
	if x.code == 205 {
		a.resetContent(x)
	}
	if len(te) > 0 {
		if te[len(te)-1] == "chunked" {
			a.chunkedResponse(x, len(te) == 1)
		} else {
			a.check("R9112-6.1-03.01", "Final chunked coding or close", "Connection closed", true)
			a.check("R9112-6.3-06.01", "Non-chunked final coding delimited by closure", "EOF", true)
		}
		return
	}
	if x.fields.Values(contentLength) == nil {
		a.check("R9112-6.3-11.01", "Connection closure delimits response", "Clean EOF", true)
		a.check("R9110-6.1-01.02", "Complete at clean connection close", "Clean EOF", true)
	} else if cl := x.fields.Get(contentLength); digits(cl) {
		n, err := strconv.ParseUint(cl, 10, 64)
		if err == nil && n == uint64(len(x.body)) {
			a.recommend("R9112-6.3-11.02", "Use explicit length or coding", "Delimited by Content-Length", true)
		}
		a.check("R9112-6.3-08.01", "Body length matches Content-Length", fmt.Sprintf("%d body octets", len(x.body)), err == nil && n == uint64(len(x.body)))
	}
}

// RFC 9112 sections 6.3 and 7.1.
func (a audit) chunkedResponse(x observation, singleCoding bool) {
	chunks := checkChunks(x.body)
	if singleCoding {
		a.check("R9112-6.1-01.01", "Single declared chunked coding matches message", chunks.detail, chunks.dataOK && chunks.endOK)
	}
	if chunks.dataOK && chunks.endOK {
		a.recommend("R9112-6.3-11.02", "Use explicit length or coding", "Delimited by chunked coding", true)
	}
	if chunks.extension {
		a.check("R9112-7.1.1-01.01", "Named chunk extensions with optional token or quoted values", fmt.Sprintf("Extension syntax valid %t", !chunks.badExt), !chunks.badExt)
	}
	if chunks.positive {
		a.check("R9112-7.1-01.01", "Valid chunk sizes, data and CRLF", chunks.detail, chunks.dataOK)
	}
	if chunks.dataOK {
		a.check("R9112-7.1-02.01", "Zero chunk, trailer section and final CRLF", chunks.detail, chunks.endOK)
	}
	a.check("R9112-6.3-04.01", "Complete chunked body", chunks.detail, chunks.endOK && chunks.dataOK)
}

func (c chunkResult) trailers(tail []byte) chunkResult {
	// Trailer fields terminate at the first empty line.
	for {
		field, rest, found := bytes.Cut(tail, []byte("\r\n"))
		if !found {
			c.detail = "Missing trailer terminator"
			return c
		}
		if len(field) == 0 {
			c.endOK = len(rest) == 0
			c.detail = fmt.Sprintf("Terminal chunk, %d excess octets", len(rest))
			return c
		}
		name, value, ok := strings.Cut(string(field), ":")
		if !ok || !token(name) {
			c.detail = "Invalid trailer name"
			return c
		}
		// RFC 9112 section 7.1.2. Trailers use the same field grammar as headers.
		if !httpguts.ValidHeaderFieldValue(value) {
			c.detail = "Invalid trailer value"
			return c
		}
		c.fields = append(c.fields, wireField{strings.ToLower(name), strings.Trim(value, " \t")})
		tail = rest
	}
}

func (a audit) date(m message, hasClock *bool) {
	// RFC 9110 section 6.6.1. The clock prerequisite comes from the
	// target configuration. Date syntax alone cannot establish it.
	if hasClock != nil {
		if *hasClock {
			a.modificationTime(m.fields)
		}
		present := len(m.fields.Values("Date")) != 0
		seen := fmt.Sprintf("Status %d, Date present %t", m.code, present)
		if !*hasClock {
			a.check("R9110-6.6.1-02.01", "Omit Date without a clock", seen, !present)
		} else if m.code >= 200 && m.code < 500 {
			a.check("R9110-6.6.1-01.01", "Include Date with a clock", seen, present)
		}
	}
	a.dateFormat("Date", m.fields)
	a.dateFormat(lastModified, m.fields)
}

// RFC 9110 section 8.8.2.1. Use only a single unambiguous date pair.
func (a audit) modificationTime(fields http.Header) {
	dates, modified := fields.Values("Date"), fields.Values(lastModified)
	if len(dates) != 1 || len(modified) != 1 {
		return
	}
	date, dateOK := parseHTTPDate(dates[0])
	last, lastOK := parseHTTPDate(modified[0])
	if dateOK && lastOK {
		a.check("R9110-8.8.2.1-02.01", "Last-Modified no later than Date", "Compared the two timestamps", !last.After(date))
	}
}

// RFC 9110 section 5.6.7. Judge each distinct value once.
func (a audit) dateFormat(name string, fields http.Header) {
	for _, d := range fields.Values(name) {
		seen := name + " field"
		_, valid := parseHTTPDate(d)
		a.check("R9110-5.6.7-01.01", "IMF-fixdate", seen, valid)
		// Obsolete RFC 850 dates have a different spacing pattern.
		if strings.HasSuffix(d, "GMT") && !strings.Contains(d, "-") {
			a.check("R9110-5.6.7-01.02", "No additional whitespace in date", seen, strings.Count(d, " ") <= 5 && !extraDateSpace.MatchString(d))
		}
	}
}

// RFC 9110 section 5.6.7. Look for misplaced whitespace separately
// from missing punctuation. Allow the year/time boundary, but not a
// split numeric token inside the year or time.
var extraDateSpace = regexp.MustCompile(`[\t\r\n]|  | [,:]|: |[A-Za-z] [A-Za-z]|[0-9] [0-9]+ [0-9]|:[0-9]+ [0-9]`)

// RFC 9110 section 5.6.7. HTTP dates have whole-second precision.
// Go cannot represent :60, so reserve the instant immediately before
// midnight to order the leap second after :59 and before the next day.
func parseHTTPDate(value string) (time.Time, bool) {
	prefix, leap := strings.CutSuffix(value, " 23:59:60 GMT")
	if leap {
		value = prefix + " 23:59:59 GMT"
	}
	parsed, err := time.Parse(http.TimeFormat, value)
	if err != nil || parsed.Format(http.TimeFormat) != value {
		return time.Time{}, false
	}
	if leap {
		midnight := parsed.Add(time.Second)
		return midnight.Add(-time.Nanosecond), midnight.Day() == 1
	}
	return parsed, true
}

// RFC 9110 section 5.3. Field repetition is independent of value grammar.
func (a audit) singletons(fields http.Header) {
	var repeated []string
	for _, name := range []string{
		"Deprecation", "Sunset", "Content-Disposition", "Age", contentLength, "Content-Location", contentRange, contentType, "Date",
		"ETag", "Expires", lastModified, "Location", "Retry-After", "Server",
	} {
		if len(fields.Values(name)) > 1 {
			repeated = append(repeated, name)
		}
	}
	a.check("R9110-5.3-01.01", "At most one field line for each checked non-list field", fmt.Sprintf("Repeated %q", repeated), len(repeated) == 0)
}

func (a audit) resetContent(x observation) {
	// RFC 9110 section 15.3.6 prohibits content, while a zero-length
	// chunked body still has framing octets on the wire.
	const id = "R9110-15.3.6-01.02"
	body, err := x.content(1)
	switch {
	case len(body) > 0:
		a.check(id, "No decoded content", "Content present true", false)
	case err != nil:
		a.block(id, err.Error())
	case !x.delimited("GET"):
		a.incompleteResponse(id, x, "No final boundary for the 205 response")
	default:
		a.check(id, "No decoded content", "Content present false", true)
	}
}

func (a audit) versionSyntax(m message) {
	a.check("R9112-2.3-01.01", "HTTP/ and one decimal digit each side of the period", m.version, len(m.version) == 8 && strings.HasPrefix(m.version, "HTTP/") && m.version[6] == '.' && digits(m.version[5:6]+m.version[7:]))
}
