package verify

import (
	"net/netip"
	"regexp"
	"strings"
)

var multipartBoundary = regexp.MustCompile("^[A-Za-z0-9'()+_,./:=? -]{0,69}[A-Za-z0-9'()+_,./:=?-]$")

type fieldCursor struct {
	value                  string
	pos                    int
	wideOWS, unusualEscape int
	quotedPair             bool
}

func (p *fieldCursor) done() bool { return p.pos == len(p.value) }

func (p *fieldCursor) take(b byte) bool {
	if p.done() || p.value[p.pos] != b {
		return false
	}
	p.pos++
	return true
}

func (p *fieldCursor) token() string {
	start := p.pos
	for !p.done() && token(p.value[p.pos:p.pos+1]) {
		p.pos++
	}
	return p.value[start:p.pos]
}

func mediaTypeProblem(s string) (string, int) {
	p := mediaCursor{value: s}
	return p.parse()
}

type mediaCursor struct {
	fieldCursor
	boundary       string
	boundaryOffset int
}

func (p *mediaCursor) parse() (string, int) {
	if p.token() == "" || !p.take('/') || p.token() == "" {
		return "expected type/subtype", p.pos
	}
	for !p.done() {
		p.ows()
		if !p.take(';') {
			return "expected semicolon", p.pos
		}
		p.ows()
		if p.done() || p.value[p.pos] == ';' {
			continue
		}
		name := p.token()
		if name == "" || !p.take('=') {
			return "expected parameter name immediately followed by =", p.pos
		}
		start := p.pos
		v, ok := p.parameterValue()
		if !ok {
			return "expected token or closed quoted string", p.pos
		}
		if strings.EqualFold(name, "boundary") {
			p.boundary = v
			p.boundaryOffset = start
		}
	}
	return "", 0
}

func (p *fieldCursor) ows() {
	start := p.pos
	for p.take(' ') || p.take('\t') {
	}
	if p.wideOWS == 0 && p.pos > start && p.value[start:p.pos] != " " {
		p.wideOWS = start + 1
	}
}

// RFC 9110 sections 5.6.4 and 5.6.6. The outer field checks already
// exclude control octets. Decode quoted pairs without interpreting UTF-8.
func (p *fieldCursor) quoted() (string, bool) {
	if !p.take('"') {
		return "", false
	}
	var decoded strings.Builder
	for !p.done() {
		if p.take('"') {
			return decoded.String(), true
		}
		if p.take('\\') {
			p.quotedPair = true
			if p.done() {
				return "", false
			}
			if p.unusualEscape == 0 && !strings.ContainsRune("\"\\", rune(p.value[p.pos])) {
				p.unusualEscape = p.pos
			}
		}
		decoded.WriteByte(p.value[p.pos])
		p.pos++
	}
	return "", false
}

func (p *fieldCursor) parameterValue() (string, bool) {
	if t := p.token(); t != "" {
		return t, true
	}
	return p.quoted()
}

// RFC 9110 sections 5.6.1, 5.6.4 and 5.6.5. Preserve empty members for
// the sender rule. Each field grammar separately checks its delimiters.
func splitFieldList(value string) []string {
	var items []string
	start, depth := 0, 0
	quoted := false
	for i := 0; i < len(value); i++ {
		switch b := value[i]; {
		case b == '\\' && (quoted || depth > 0):
			i++
		case b == '"' && depth == 0:
			quoted = !quoted
		case b == '(' && !quoted:
			depth++
		case b == ')' && depth > 0:
			depth--
		case b == ',' && !quoted && depth == 0:
			items = append(items, strings.Trim(value[start:i], " \t"))
			start = i + 1
		}
	}
	return append(items, strings.Trim(value[start:], " \t"))
}

// RFC 5646 section 2.1. The regular grandfathered tags already match
// langtag. Check syntax alone, without consulting the subtag registry.
const privateUse = "x(-[a-z0-9]{1,8})+"

var languageTag = regexp.MustCompile("^(" +
	"en-gb-oed|i-(ami|bnn|default|enochian|hak|klingon|lux|mingo|navajo|pwn|tao|tay|tsu)|sgn-(be-fr|be-nl|ch-de)|" +
	privateUse + "|" +
	"([a-z]{2,3}(-[a-z]{3}){0,3}|[a-z]{4,8})" +
	"(-[a-z]{4})?(-([a-z]{2}|[0-9]{3}))?" +
	"(-([a-z0-9]{5,8}|[0-9][a-z0-9]{3}))*" +
	"(-[a-wy-z0-9](-[a-z0-9]{2,8})+)*" +
	"(-" + privateUse + ")?)$")

func validLanguageTag(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] >= 128 {
			return false
		}
	}
	return languageTag.MatchString(strings.ToLower(value))
}

// RFC 3986 sections 3 and 4.1. net/url accepts raw spaces and bad escapes
// in queries, and rejects some legal percent-encoded host characters.
const uriChars = "[a-zA-Z0-9._~!$&'()*+,;=-]"
const escapedByte = "%[a-fA-F0-9]{2}"

var (
	uriScheme       = regexp.MustCompile("^[A-Za-z][A-Za-z0-9+.-]*:")
	uriPathAndQuery = regexp.MustCompile("^(" + uriChars + "|" + escapedByte + "|[:@/?])*$")
	uriAuthority    = regexp.MustCompile("^((?:" + uriChars + "|" + escapedByte + "|:)*@)?(?:" + uriChars + "|" + escapedByte + ")*(:[0-9]*)?$")
	ipvFuture       = regexp.MustCompile("^[Vv][0-9a-fA-F]+[.](" + uriChars + "|:)+$")
)

// RFC 3986 section 3.2. Keep percent-encoded host octets intact.
func splitAuthority(rest string) (string, string, bool) {
	authority, ok := strings.CutPrefix(rest, "//")
	if !ok {
		return "", rest, false
	}
	if end := strings.IndexAny(authority, "/?#"); end >= 0 {
		return authority[:end], authority[end:], true
	}
	return authority, "", true
}

func validURIReference(value string, fragment bool) bool {
	base, frag, has := strings.Cut(value, "#")
	if has && (!fragment || !uriPathAndQuery.MatchString(frag)) {
		return false
	}
	scheme := uriScheme.FindString(base)
	rest := base[len(scheme):]
	if authority, path, ok := splitAuthority(rest); ok {
		if !validURIAuthority(authority) {
			return false
		}
		rest = path
	} else if scheme == "" && strings.IndexAny(rest, "/:?") == strings.IndexByte(rest, ':') && strings.Contains(rest, ":") {
		return false
	}
	return uriPathAndQuery.MatchString(rest)
}

func validURIAuthority(authority string) bool {
	prefix, literal, ok := strings.Cut(authority, "[")
	if !ok {
		return uriAuthority.MatchString(authority)
	}
	if prefix != "" && !strings.HasSuffix(prefix, "@") {
		return false
	}
	host, port, ok := strings.Cut(literal, "]")
	if !ok || (port != "" && !strings.HasPrefix(port, ":")) || !uriAuthority.MatchString(prefix+port) {
		return false
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Is6() && addr.Zone() == "" || ipvFuture.MatchString(host)
}

func (p *fieldCursor) product() bool {
	return p.token() != "" && (!p.take('/') || p.token() != "")
}

// RFC 9110 section 5.6.5. Count nesting without recursion, including
// escaped parentheses as literal data.
func (p *fieldCursor) comment() bool {
	if !p.take('(') {
		return false
	}
	depth := 1
	for !p.done() {
		switch {
		case p.take('\\'):
			if p.done() {
				return false
			}
			p.pos++
		case p.take('('):
			depth++
		case p.take(')'):
			depth--
			if depth == 0 {
				return true
			}
		default:
			p.pos++
		}
	}
	return false
}
