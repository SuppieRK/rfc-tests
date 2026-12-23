package verify

import (
	"regexp"
	"strings"
)

// RFC 6265 section 4.1.1. Each field line carries one cookie. In
// particular, the comma in an Expires attribute is never a separator.
func (f responseField) cookies(_ string) {
	names := map[string]bool{}
	duplicate := ""
	for _, line := range fieldLines(f.fields, f.name) {
		problem, offset := cookieProblem(line)
		fields := []wireField{{f.name, line}}
		f.fieldResult(f.id, fields, f.name, problem, offset, "warning")
		if problem != "" {
			continue
		}
		name, _, _ := strings.Cut(line, "=")
		if names[name] {
			duplicate = "repeated cookie name"
		}
		names[name] = true
		reason, pos := duplicateAttribute(line)
		f.fieldResult("R6265-4.1.1-02.01", fields, f.name, reason, pos, "warning")
	}
	if len(names) > 0 {
		f.record("R6265-4.1.1-03.01", duplicate, 0, "warning")
	}
}

var cookieOctets = regexp.MustCompile(`^[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]*$`)
var attributeOctets = regexp.MustCompile(`^[\x20-\x7e]+$`)

func cookieProblem(line string) (string, int) {
	parts := strings.Split(line, ";")
	name, value, ok := strings.Cut(parts[0], "=")
	if !ok || !token(name) {
		return "invalid cookie name or missing equals sign", 0
	}
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		value = value[1 : len(value)-1]
	}
	if !cookieOctets.MatchString(value) {
		return "invalid cookie octet", len(name) + 1
	}
	offset := len(parts[0]) + 1
	for _, part := range parts[1:] {
		attr, ok := strings.CutPrefix(part, " ")
		if !ok || !attributeOctets.MatchString(attr) {
			return "expected space and cookie attribute", offset
		}
		if problem := cookieLifetime(attr); problem != "" {
			return problem, offset + 1
		}
		offset += len(part) + 1
	}
	return "", 0
}

// RFC 6265 section 4.1.1. Warn on malformed lifetime attributes because
// the extension-av grammar also admits their text.
func cookieLifetime(attr string) string {
	key, arg, _ := strings.Cut(attr, "=")
	switch strings.ToLower(key) {
	case "expires":
		if _, ok := parseHTTPDate(arg); !ok {
			return "expected an RFC 1123 date for Expires"
		}
	case "max-age":
		if !digits(arg) || arg[0] == '0' {
			return "expected positive Max-Age without leading zeros"
		}
	}
	return ""
}

func duplicateAttribute(line string) (string, int) {
	attrs := map[string]bool{}
	parts := strings.Split(line, ";")
	offset := len(parts[0]) + 1
	for _, part := range parts[1:] {
		name, _, _ := strings.Cut(part, "=")
		key := strings.ToLower(strings.TrimSpace(name))
		if attrs[key] {
			return "repeated cookie attribute", offset + 1
		}
		attrs[key] = true
		offset += len(part) + 1
	}
	return "", 0
}
