package verify

import "strings"

type responseField struct {
	audit
	fields   []wireField
	name, id string
}

func (f responseField) result(reason string, offset int) {
	f.record(f.id, reason, offset, "fail")
}

var responseFieldRules = []struct {
	name, id string
	list     bool
	check    func(responseField, string)
}{
	{"content-type", "R9110-8.3-02.01", false, responseField.mediaType},
	{"accept-patch", "R5789-3.1-01.01", true, responseField.acceptPatch},
	{"preference-applied", "R7240-3-01.01", true, responseField.preferences},
	{"alt-svc", "R7838-3-01.01", true, responseField.altSvc},
	{"content-disposition", "R6266-4.1-01.01", false, responseField.disposition},
	{"vary", "R9110-12.5.5-02.01", true, responseField.tokens},
	{"accept-ranges", "R9110-14.3-02.01", true, responseField.tokens},
	{"allow", "R9110-10.2.1-02.01", true, responseField.tokens},
	{"content-encoding", "R9110-8.4-02.01", true, responseField.tokens},
	{"trailer", "R9110-6.6.2-02.01", true, responseField.tokens},
	{"connection", "R9110-7.6.1-02.02", true, responseField.tokens},
	{"content-language", "R9110-8.5-02.01", true, responseField.languages},
	{"location", "R9110-10.2.2-02.01", false, responseField.uriReference},
	{"content-location", "R9110-8.7-02.01", false, responseField.uriReference},
	{"retry-after", "R9110-10.2.3-03.01", false, responseField.timeValue},
	{"expires", "R9111-5.3-04.01", false, responseField.timeValue},
	{"age", "R9111-5.1-02.01", false, responseField.timeValue},
	{"server", "R9110-10.2.4-02.01", false, responseField.server},
	{"upgrade", "R9110-7.8-03.01", true, responseField.upgrade},
	{"accept-encoding", "R9110-12.5.3-05.01", true, responseField.acceptedCodings},
	{"cache-control", "R9111-5.2-05.01", true, responseField.cacheControl},
	{"set-cookie", "R6265-4.1.1-01.01", false, responseField.cookies},
	{"authentication-info", "R9110-11.6.3-03.01", true, responseField.authenticationInfo},
	{"www-authenticate", "R9110-11.6.1-02.01", true, responseField.challenges},
}

func (a audit) fieldValues(fields []wireField) {
	for _, rule := range responseFieldRules {
		lines := fieldLines(fields, rule.name)
		if len(lines) == 0 {
			continue
		}
		value := lines[0]
		if rule.list {
			value = strings.Join(lines, ", ")
		}
		if (rule.name == "upgrade" || rule.name == "connection") && a.r.Scopes[a.i].Protocol != http11 {
			continue
		}
		f := responseField{a, fields, rule.name, rule.id}
		if !rule.list || f.members(value) {
			rule.check(f, value)
		}
	}
}

func (f responseField) members(value string) bool {
	reason, offset := "", 0
	if value != "" {
		for _, item := range splitFieldList(value) {
			if item == "" {
				reason = "empty list member"
				break
			}
			offset += strings.Index(value[offset:], item) + len(item)
			if offset < len(value) {
				p := fieldCursor{value: value, pos: offset}
				p.ows()
				p.take(',')
				p.ows()
				f.spacing(p, 0)
				offset = p.pos
			}
		}
	}
	f.record("R9110-5.6.1.1-01.01", reason, offset, "fail")
	return reason == ""
}

func (f responseField) mediaType(value string) {
	p := mediaCursor{value: value, boundaryOffset: len(value)}
	reason, offset := p.parse()
	f.result(reason, offset)
	if reason == "" {
		f.spacing(p.fieldCursor, 0)
	}
	if reason != "" || !strings.HasPrefix(strings.ToLower(value), "multipart/") {
		return
	}
	if !multipartBoundary.MatchString(p.boundary) {
		reason = "missing or invalid multipart boundary"
	}
	f.record("R2046-5.1-01.01", reason, p.boundaryOffset, "fail")
}

func (f responseField) tokens(value string) {
	if value == "" && f.name == "accept-ranges" {
		f.result("missing range unit", 0)
		return
	}
	if f.simpleList(value, token, "expected token") && f.name == "content-encoding" {
		reason, offset := "", 0
		for _, item := range splitFieldList(value) {
			offset += strings.Index(value[offset:], item)
			if strings.EqualFold(item, "identity") {
				reason = "reserved identity coding"
				break
			}
			offset += len(item)
		}
		f.record("R9110-8.4-05.02", reason, offset, "warning")
	}
}

func (f responseField) simpleList(value string, valid func(string) bool, problem string) bool {
	offset := 0
	if value != "" {
		for _, item := range splitFieldList(value) {
			offset += strings.Index(value[offset:], item)
			if !valid(item) {
				f.result(problem, offset)
				return false
			}
			offset += len(item)
		}
	}
	f.result("", 0)
	return true
}

func (f responseField) languages(value string) {
	f.simpleList(value, validLanguageTag, "malformed language tag")
}

func (f responseField) uriReference(value string) {
	if !validURIReference(value, f.name == "location") {
		offset := max(0, strings.IndexAny(value, " \t#%"))
		f.result("invalid URI reference", offset)
		return
	}
	f.result("", 0)
}

func (f responseField) timeValue(value string) {
	if f.name != "expires" && digits(value) {
		f.result("", 0)
		return
	}
	if f.name != "age" {
		if _, ok := parseHTTPDate(value); ok {
			f.result("", 0)
			return
		}
	}
	switch f.name {
	case "age":
		f.result("expected decimal seconds", 0)
	case "expires":
		f.result("expected IMF-fixdate", 0)
	default:
		f.result("expected decimal seconds or IMF-fixdate", 0)
	}
}

func (f responseField) upgrade(value string) {
	f.simpleList(value, func(item string) bool { p := fieldCursor{value: item}; return p.product() && p.done() }, "invalid protocol name or version")
}

func (f responseField) server(value string) {
	p := fieldCursor{value: value}
	if !p.product() {
		f.result("expected product", p.pos)
		return
	}
	for !p.done() {
		start := p.pos
		p.ows()
		if p.pos == start || (!p.comment() && !p.product()) {
			f.result("expected whitespace and product or closed comment", p.pos)
			return
		}
	}
	f.result("", 0)
	if p.wideOWS != 0 {
		f.record("R9110-5.6.3-03.01", "expected single space", p.wideOWS-1, "warning")
	} else if strings.ContainsAny(value, " \t") {
		f.record("R9110-5.6.3-03.01", "", 0, "warning")
	}
}

func (f responseField) spacing(p fieldCursor, base int) {
	if p.wideOWS > 0 {
		f.record("R9110-5.6.3-02.01", "extra optional whitespace", base+p.wideOWS-1, "warning")
	}
	if p.unusualEscape > 0 {
		f.record("R9110-5.6.4-05.01", "unnecessary quoted pair", base+p.unusualEscape-1, "warning")
	} else if p.quotedPair {
		f.record("R9110-5.6.4-05.01", "", 0, "warning")
	}
}

func (f responseField) acceptedCodings(value string) {
	const precision = "R9110-12.4.2-04.01"
	offset := 0
	for _, item := range splitFieldList(value) {
		offset += strings.Index(value[offset:], item)
		p := fieldCursor{value: item}
		if value != "" && p.token() == "" {
			f.result("expected content coding", offset)
			return
		}
		if !p.done() {
			decimals, ok := p.weight()
			if !ok {
				f.result("invalid coding weight", offset+p.pos)
				return
			}
			f.spacing(p, offset)
			if decimals > 3 {
				f.record(precision, "more than three fractional digits", offset+p.pos+5, "fail")
				return
			}
			f.record(precision, "", 0, "fail")
		}
		offset += len(item)
	}
	f.result("", 0)
}
func (p *fieldCursor) weight() (int, bool) {
	p.ows()
	if !p.take(';') {
		return 0, false
	}
	p.ows()
	if !p.take('q') && !p.take('Q') || !p.take('=') {
		return 0, false
	}
	whole, fraction, _ := strings.Cut(p.value[p.pos:], ".")
	valid := whole == "0" || whole == "1" && strings.Trim(fraction, "0") == ""
	return len(fraction), valid && (fraction == "" || digits(fraction))
}

func (f responseField) record(id, problem string, offset int, severity string) {
	f.fieldResult(id, f.fields, f.name, problem, offset, severity)
}
