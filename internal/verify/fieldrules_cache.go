package verify

import "strings"

// RFC 9111 section 5.2. Unknown directives are extension points.
func (f responseField) cacheControl(value string) {
	offset := 0
	seen := map[string]int{}
	if value == "" {
		f.result("", 0)
		return
	}
	for _, item := range splitFieldList(value) {
		offset += strings.Index(value[offset:], item)
		p := fieldCursor{value: item}
		name := strings.ToLower(p.token())
		if name == "" {
			f.result("expected cache directive", offset)
			return
		}
		var argument string
		if p.take('=') {
			argument = item[p.pos:]
			if _, ok := p.parameterValue(); !ok {
				f.result("invalid directive argument", offset+p.pos)
				return
			}
		}
		if !p.done() {
			f.result("unexpected directive characters", offset+p.pos)
			return
		}
		seen[name] = offset
		f.spacing(p, offset)
		f.cacheArgument(name, argument, offset+len(item)-len(argument))
		offset += len(item)
	}
	f.result("", 0)
	if pos, ok := seen["must-understand"]; ok {
		reason := ""
		if _, present := seen["no-store"]; !present {
			reason = "must-understand without no-store"
		}
		f.record("R9111-5.2.2.3-02.01", reason, pos, "warning")
	}
}

func (f responseField) cacheArgument(name, argument string, offset int) {
	var id, problem string
	severity := "fail"
	switch name {
	case "max-age", "s-maxage":
		id = "R9111-5.2.2.1-04.01"
		if name == "s-maxage" {
			id = "R9111-5.2.2.10-05.01"
		}
		if !digits(argument) {
			problem = "expected unquoted decimal seconds"
		}
	case "private", "no-cache":
		if argument == "" {
			return
		}
		severity = "warning"
		id = "R9111-5.2.2.7-06.01"
		if name == "no-cache" {
			id = "R9111-5.2.2.4-07.01"
		}
		if !quotedFieldNames(argument) {
			problem = "expected quoted list of field names"
		}
	case "must-revalidate", "must-understand", "no-store", "no-transform", "proxy-revalidate", "public":
		id = "R9111-5.2-06.01"
		if argument != "" {
			problem = "unexpected cache directive argument"
		}
	default:
		return
	}
	f.record(id, problem, offset, severity)
}

func quotedFieldNames(argument string) bool {
	p := fieldCursor{value: argument}
	value, ok := p.quoted()
	if !ok {
		return false
	}
	if value == "" {
		return true
	}
	for _, item := range splitFieldList(value) {
		if !token(item) {
			return false
		}
	}
	return true
}
