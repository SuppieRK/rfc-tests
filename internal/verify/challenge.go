package verify

import (
	"regexp"
	"strings"
)

type authParameter struct {
	name, value string
	quoted      bool
	offset      int
}

func (f responseField) authParam(p *fieldCursor, base int) (authParameter, bool) {
	param := authParameter{offset: base + p.pos, name: strings.ToLower(p.token())}
	before := p.pos
	p.ows()
	if param.name == "" || !p.take('=') {
		return param, false
	}
	p.ows()
	problem := ""
	if p.pos != before+1 {
		problem = "whitespace around equals sign"
	}
	param.quoted = !p.done() && p.value[p.pos] == '"'
	var ok bool
	param.value, ok = p.parameterValue()
	if !ok || !p.done() {
		return param, false
	}
	f.record("R9110-5.6.3-05.01", problem, base+before, "fail")
	if p.quotedPair {
		p.wideOWS = 0
		f.spacing(*p, base)
	}
	return param, true
}

func (f responseField) authenticationInfo(value string) {
	offset := 0
	if value != "" {
		for _, item := range splitFieldList(value) {
			offset += strings.Index(value[offset:], item)
			p := fieldCursor{value: item}
			if _, ok := f.authParam(&p, offset); !ok {
				f.result("invalid authentication parameter", offset+p.pos)
				return
			}
			offset += len(item)
		}
	}
	f.result("", 0)
}

// RFC 9110 sections 11.2 and 11.3. After the first parameter, a comma
// can introduce another parameter or a new challenge. Only the former
// follows its first token with an equals sign.
var token68 = regexp.MustCompile("^[A-Za-z0-9._~+/-]+=*$")

func (f responseField) challenges(value string) {
	offset := 0
	var current authChallenge
	algorithms := map[string]bool{}
	if value == "" {
		f.result("", 0)
		return
	}
	for _, item := range splitFieldList(value) {
		offset += strings.Index(value[offset:], item)
		p := fieldCursor{value: item}
		newScheme := len(current.params) == 0 || !p.startsParameter()
		if newScheme {
			f.challengeScheme(current, algorithms)
			current = p.startChallenge(offset)
			if current.scheme == "" {
				f.result("invalid authentication scheme", offset+p.pos)
				return
			}
		}
		if !p.done() && (!newScheme || !token68.MatchString(p.value[p.pos:])) {
			param, ok := f.authParam(&p, offset)
			if !ok {
				f.result("invalid challenge parameter or token68", offset+p.pos)
				return
			}
			f.checkParameter(current.params, param)
		}
		offset += len(item)
	}
	f.challengeScheme(current, algorithms)
	f.result("", 0)
}

type authChallenge struct {
	scheme string
	offset int
	params map[string]authParameter
}

func (f responseField) challengeScheme(c authChallenge, algorithms map[string]bool) {
	if c.scheme == "digest" {
		f.digestAlgorithm(c, algorithms)
		problem, offset := c.digestParameters()
		f.record("R7616-3.3-01.01", problem, offset, "fail")
	}
	if c.scheme == "basic" {
		reason := ""
		offset := c.offset
		if _, has := c.params["realm"]; !has {
			reason = "missing Basic realm"
		} else if charset, ok := c.params["charset"]; ok && !strings.EqualFold(charset.value, "UTF-8") {
			reason = "invalid Basic charset"
			offset = charset.offset
		}
		f.record("R7617-2-01.01", reason, offset, "fail")
	}
}

func (p fieldCursor) startsParameter() bool {
	p.token()
	p.ows()
	return p.take('=')
}

func (f responseField) checkParameter(params map[string]authParameter, param authParameter) {
	reason := ""
	if _, seen := params[param.name]; seen {
		reason = "repeated challenge parameter"
	}
	f.record("R9110-11.2-04.01", reason, param.offset, "fail")
	params[param.name] = param
	if param.name == "realm" {
		reason = ""
		if !param.quoted {
			reason = "expected quoted realm"
		}
		f.record("R9110-11.5-05.01", reason, param.offset, "fail")
	}
}

// RFC 7616 section 3.3 requires qop in each challenge and permits only UTF-8.
func (c authChallenge) digestParameters() (string, int) {
	qop, present := c.params["qop"]
	if !present {
		return "missing Digest qop options", c.offset
	}
	for option := range strings.SplitSeq(qop.value, ",") {
		if !token(strings.Trim(option, " \t")) {
			return "invalid Digest qop option", qop.offset
		}
	}
	if hash, ok := c.params["userhash"]; ok && !strings.EqualFold(hash.value, "true") && !strings.EqualFold(hash.value, "false") {
		return "invalid Digest userhash", hash.offset
	}
	if charset, ok := c.params["charset"]; ok && !strings.EqualFold(charset.value, "UTF-8") {
		return "invalid Digest charset", charset.offset
	}
	for _, key := range []string{"realm", "domain", "nonce", "opaque", "qop", "stale", "algorithm"} {
		param, present := c.params[key]
		quoted := key != "stale" && key != "algorithm"
		if present && param.quoted != quoted {
			return "incorrect Digest parameter quoting", param.offset
		}
	}
	return "", 0
}

// RFC 7616 sections 3.3 and 3.7. An absent algorithm denotes MD5.
// Only the algorithm names matter here, never a credential or a digest.
func (f responseField) digestAlgorithm(c authChallenge, algorithms map[string]bool) {
	algorithm := "md5"
	if p, has := c.params["algorithm"]; has {
		algorithm = strings.ToLower(p.value)
	}
	if len(algorithms) != 0 {
		problem := ""
		if algorithms[algorithm] {
			problem = "repeated Digest algorithm"
		}
		f.record("R7616-3.7-01.01", problem, c.offset, "fail")
	}
	algorithms[algorithm] = true
}

func (p *fieldCursor) startChallenge(offset int) authChallenge {
	scheme := strings.ToLower(p.token())
	if !p.done() && !p.take(' ') {
		return authChallenge{}
	}
	for p.take(' ') {
	}
	return authChallenge{scheme, offset, map[string]authParameter{}}
}
