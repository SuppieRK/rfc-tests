package verify

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxAgeDirective = "max-age"

func (a audit) extendedFields(fields []wireField, secure bool) {
	a.links(fields)
	a.transportFields(fields, secure)
	a.retirementDates(fields)
	a.structuredFields(fields)
	a.digests(fields, nil, nil)
}

func (a audit) extensionCheck(fields []wireField, id, name, reason string, ok bool) {
	if ok {
		reason = ""
	}
	a.fieldResult(id, fields, name, reason, 0, "fail")
}

// RFC 6797 section 7 distinguishes secure and cleartext responses.
// Absence of the optional policy alone says nothing about HSTS support.
func (a audit) transportFields(fields []wireField, secure bool) {
	const sts = "strict-transport-security"
	a.extensionCheck(fields, "R8470-5.1-01.01", "early-data", "request field in a response", len(fieldLines(fields, "early-data")) == 0)
	lines := fieldLines(fields, sts)
	if !secure {
		a.extensionCheck(fields, "R6797-7.2-01.01", sts, "sent over cleartext", len(lines) == 0)
		return
	}
	if len(lines) == 0 {
		return
	}
	a.extensionCheck(fields, "R6797-7.1-01.01", sts, "multiple field lines", len(lines) == 1)
	reason, offset := stsProblem(lines[0])
	a.fieldResult("R6797-6.1-01.01", fields, sts, reason, offset, "fail")
}

// The RFC 2616 grammar inherited by RFC 6797 permits implied whitespace
// between words and separators, empty directives and a quoted max-age.
func stsProblem(value string) (string, int) {
	p := fieldCursor{value: value}
	seen := map[string]bool{}
	for !p.done() {
		p.ows()
		if p.take(';') {
			continue
		}
		start := p.pos
		key := strings.ToLower(p.token())
		if key == "" || seen[key] {
			return "missing or repeated directive name", start
		}
		seen[key] = true
		p.ows()
		if !stsValue(&p, key) {
			return "invalid directive value", p.pos
		}
		p.ows()
		if !p.done() && !p.take(';') {
			return "expected semicolon", p.pos
		}
	}
	if !seen[maxAgeDirective] {
		return "missing max-age", 0
	}
	return "", 0
}

func stsValue(p *fieldCursor, key string) bool {
	if !p.take('=') {
		return key != maxAgeDirective
	}
	p.ows()
	v, ok := p.parameterValue()
	return ok && key != "includesubdomains" && (key != maxAgeDirective || digits(v))
}

// RFC 5789 section 3.1 requires at least one media type.
func (f responseField) acceptPatch(value string) {
	offset := 0
	for _, item := range splitFieldList(value) {
		offset += strings.Index(value[offset:], item)
		if reason, pos := mediaTypeProblem(item); reason != "" {
			f.result(reason, offset+pos)
			return
		}
		offset += len(item)
	}
	f.result("", 0)
}

// RFC 7240 section 3 excludes parameters, even for preferences that
// had parameters in the corresponding request.
func (f responseField) preferences(value string) {
	if value == "" {
		f.result("missing applied preference", 0)
		return
	}
	f.simpleList(value, appliedPreference, "invalid applied preference")
}

func appliedPreference(value string) bool {
	p := fieldCursor{value: value}
	if p.token() == "" {
		return false
	}
	if p.take('=') {
		if _, ok := p.parameterValue(); !ok {
			return false
		}
	}
	return p.done()
}

// RFC 7838 section 3. The clear keyword is case-sensitive and stands alone.
func (f responseField) altSvc(value string) {
	switch value {
	case "clear":
		f.result("", 0)
	case "":
		f.result("missing alternative service", 0)
	default:
		f.simpleList(value, validAlternative, "invalid alternative service")
	}
}

func validAlternative(value string) bool {
	p := fieldCursor{value: value}
	if !validALPNName(p.token()) || !p.take('=') {
		return false
	}
	authority, ok := p.quoted()
	colon := strings.LastIndexByte(authority, ':')
	if !ok || colon < 0 || !digits(authority[colon+1:]) || strings.Contains(authority, "@") || !validURIAuthority(authority) {
		return false
	}
	for !p.done() {
		p.ows()
		if !p.take(';') {
			return false
		}
		p.ows()
		if !serviceParameter(&p) {
			return false
		}
	}
	return true
}

func serviceParameter(p *fieldCursor) bool {
	name := p.token()
	if name == "" || !p.take('=') {
		return false
	}
	value, ok := p.parameterValue()
	switch strings.ToLower(name) {
	case "ma":
		return ok && digits(value)
	case "persist":
		return ok && value == "1"
	default:
		return ok
	}
}

func validALPNName(name string) bool {
	if name == "" {
		return false
	}
	for {
		_, rest, escaped := strings.Cut(name, "%")
		if !escaped {
			return true
		}
		if len(rest) < 2 || rest[:2] != strings.ToUpper(rest[:2]) {
			return false
		}
		b, err := strconv.ParseUint(rest[:2], 16, 8)
		if err != nil || b != '%' && token(string(byte(b))) {
			return false
		}
		name = rest[2:]
	}
}

// RFC 6266 section 4.1 allows implied whitespace around separators.
// filename and filename* are distinct, but parameter names ignore case.
func (f responseField) disposition(value string) {
	p := fieldCursor{value: value}
	if p.token() == "" {
		f.result("missing disposition type", 0)
		return
	}
	seen := map[string]bool{}
	for !p.done() {
		p.ows()
		if !p.take(';') {
			f.result("expected semicolon", p.pos)
			return
		}
		p.ows()
		start := p.pos
		key := strings.ToLower(p.token())
		if key == "" || seen[key] {
			f.result("missing or repeated parameter name", start)
			return
		}
		seen[key] = true
		p.ows()
		if !p.take('=') {
			f.result("expected equals sign", p.pos)
			return
		}
		p.ows()
		start = p.pos
		val, ok := p.parameterValue()
		if !ok || key == "filename*" && (value[start] == '"' || !extendedFilename(val)) {
			f.result("invalid disposition parameter value", start)
			return
		}
	}
	f.result("", 0)
}

// RFC 5987 section 3.2, as referenced by RFC 6266. Validate the declared
// syntax without requiring knowledge of every registered character set.
var filenameCharset = regexp.MustCompile("^[A-Za-z0-9!#$%&+^_`{}~-]+$")

func extendedFilename(raw string) bool {
	charset, rest, _ := strings.Cut(raw, "'")
	language, value, ok := strings.Cut(rest, "'")
	if !ok || !filenameCharset.MatchString(charset) || strings.ContainsAny(value, "*'") {
		return false
	}
	if language != "" && !validLanguageTag(language) {
		return false
	}
	decoded, err := url.PathUnescape(value)
	return err == nil && (!strings.EqualFold(charset, "utf-8") || utf8.ValidString(decoded))
}

// RFC 8288 section 3. A comma in a target URI or quoted parameter is data.
// Parse each link before looking for the next separator.
func (a audit) links(fields []wireField) {
	const grammar = "R8288-3-01.01"
	lines := fieldLines(fields, "link")
	if len(lines) == 0 {
		return
	}
	p := fieldCursor{value: strings.Join(lines, ", ")}
	firstBadRelation := -1
	for !p.done() {
		start := p.pos
		valid, rel := linkValue(&p)
		if !valid {
			a.fieldResult(grammar, fields, "link", "invalid link target or parameter", p.pos, "fail")
			return
		}
		if !rel && firstBadRelation < 0 {
			firstBadRelation = start
		}
		if p.done() {
			break
		}
		if !nextLink(&p) {
			a.fieldResult(grammar, fields, "link", "expected a comma followed by another link", p.pos, "fail")
			return
		}
	}
	a.fieldResult(grammar, fields, "link", "", 0, "fail")
	if p.pos > 0 {
		reason := ""
		if firstBadRelation >= 0 {
			reason = "expected one rel parameter with relation types"
		}
		a.fieldResult("R8288-3.3-01.01", fields, "link", reason, max(firstBadRelation, 0), "fail")
	}
}

func nextLink(p *fieldCursor) bool {
	if !p.take(',') {
		return false
	}
	p.ows()
	return !p.done()
}

func linkValue(p *fieldCursor) (bool, bool) {
	if !p.take('<') {
		return false, false
	}
	target, _, closed := strings.Cut(p.value[p.pos:], ">")
	if !closed || !validURIReference(target, true) {
		return false, false
	}
	p.pos += len(target) + 1
	p.ows()
	count := 0
	var relation string
	for p.take(';') {
		p.ows()
		key := p.token()
		if key == "" {
			return false, false
		}
		var val string
		if p.take('=') {
			var ok bool
			val, ok = p.parameterValue()
			if !ok {
				return false, false
			}
		}
		if strings.EqualFold(key, "rel") {
			count++
			relation = val
		}
		p.ows()
	}
	return true, count == 1 && relationTypes(relation)
}

var registeredRelation = regexp.MustCompile("^[a-z][a-z0-9.-]*$")

func relationTypes(value string) bool {
	if value == "" || strings.Trim(value, " ") != value {
		return false
	}
	for part := range strings.SplitSeq(value, " ") {
		if part != "" && !registeredRelation.MatchString(part) && (!uriScheme.MatchString(part) || !validURIReference(part, true)) {
			return false
		}
	}
	return true
}
