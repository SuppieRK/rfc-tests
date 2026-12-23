package verify

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/sha256"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"slices"
	"strings"

	"golang.org/x/net/http/httpguts"
)

const (
	contentEncoding  = "Content-Encoding"
	encodingWireName = "content-encoding"
)

type fieldObservation struct {
	scopeRule
	digest [32]byte
}

func fieldLines(fields []wireField, name string) []string {
	var values []string
	for _, f := range fields {
		if strings.EqualFold(name, f.name) {
			values = append(values, f.value)
		}
	}
	return values
}

func (a audit) fieldResult(id string, fields []wireField, name, problem string, offset int, severity string) {
	k := fieldObservation{scopeRule: scopeRule{a.i, id}}
	if problem != "" {
		k.digest = sha256.Sum256([]byte(name + "\x00" + strings.Join(fieldLines(fields, name), "\x00")))
	}
	if a.r.fieldSeen == nil {
		a.r.fieldSeen = map[fieldObservation]bool{}
	}
	if a.r.fieldSeen[k] {
		return
	}
	a.r.fieldSeen[k] = true
	detail := name + " conforms"
	if problem != "" {
		detail = fmt.Sprintf("%s: %s at byte %d", name, problem, offset)
	}
	a.decide(id, "Conformant "+name, detail, problem == "", severity)
}

func (a audit) responseValues(fields []wireField) {
	var valid []wireField
	for _, f := range fields {
		if httpguts.ValidHeaderFieldName(f.name) && httpguts.ValidHeaderFieldValue(f.value) {
			f.value = strings.Trim(f.value, " \t")
			valid = append(valid, f)
		}
	}
	a.fieldValues(valid)
	a.locations(valid)
	a.extendedFields(valid, a.i < len(a.r.secure) && a.r.secure[a.i])
}
func headerFields(h http.Header) []wireField {
	var fields []wireField
	for name, values := range h {
		for _, v := range values {
			fields = append(fields, wireField{strings.ToLower(name), v})
		}
	}
	return fields
}

// RFC 9110 section 15.3.7. If-Range reverses the recommendation
// for representation fields that aren't required on every 206.
var representationFields = []string{contentType, "Content-Language", contentEncoding}

func (a audit) rangeRelations(base, x observation, ifRange bool) {
	if validatorsChanged(base, x) {
		return
	}
	var absent, repeated []string
	for _, name := range representationFields {
		if base.fields.Get(name) == "" {
			continue
		}
		if x.fields.Get(name) == "" {
			absent = append(absent, name)
		} else {
			repeated = append(repeated, name)
		}
	}
	if len(absent)+len(repeated) > 0 {
		if ifRange {
			a.recommend("R9110-15.3.7-06.02", "Omit extra representation fields after If-Range", fmt.Sprintf("Repeated: %q", repeated), len(repeated) == 0)
		} else {
			a.check("R9110-15.3.7-06.01", "Retain representation fields on 206", fmt.Sprintf("Missing: %q", absent), len(absent) == 0)
		}
	}
	a.rangeDigests(base, x)
}

// RFC 9530 sections 2 and 3. A range carries only part of the representation.
func (a audit) rangeDigests(base, x observation) {
	if x.fields.Get(contentEncoding) != "" || (!x.framedStream() && !x.delimited("GET")) {
		return
	}
	partial, err := x.content(1 << 20)
	full, fullErr := base.content(1 << 20)
	if err == nil && fullErr == nil && len(partial) <= len(full) && len(full) <= 1<<20 {
		a.digests(headerFields(x.fields), partial, full)
	}
}

// RFC 9110 section 9.3.2. Compare stable representation metadata only.
func (a audit) headFields(get, head http.Header) {
	const id = "R9110-9.3.2-02.01"
	if validatorsChanged(observation{fields: get}, observation{fields: head}) {
		a.uncertain(id, "GET and HEAD validators differ")
		return
	}
	var changed, omitted []string
	for _, name := range append(slices.Clone(representationFields), "Content-Location", "ETag", lastModified, "Accept-Ranges") {
		before, after := get.Get(name), head.Get(name)
		if before == "" {
			continue
		}
		if after == "" {
			omitted = append(omitted, name)
			continue
		}
		if !sameField(get, head, name) {
			changed = append(changed, name)
		}
	}
	if len(changed) > 0 || len(omitted) == 0 {
		a.recommend(id, "Same representation fields on HEAD", fmt.Sprintf("Changed: %q", changed), len(changed) == 0)
	}
	if len(omitted) > 0 {
		a.decide(id, "GET fields on HEAD", fmt.Sprintf("Omitted: %q", omitted), false, "info")
	}

}

// RFC 9110 section 8.4. Decode in reverse application order. Truncation,
// unsupported codings and local size limits cannot establish corruption.
func (a audit) knownContent(x observation, trailers ...wireField) {
	if !x.framedStream() {
		trailers = x.responseTrailers()
	}
	if x.code != http.StatusOK {
		a.contentDigest(x, trailers)
		return
	}
	content := x.completeContent()
	if content == nil {
		return
	}
	fields := headerFields(x.fields)
	var err error
	a.digests(append(fields, trailers...), content, content)
	codings := list(x.fields, contentEncoding)
	for _, coding := range slices.Backward(codings) {
		var supported bool
		content, supported, err = decodeContent(coding, content)
		if !supported || len(content) > 1<<20 {
			return
		}
		if err != nil {
			a.fieldResult("R9110-8.4-05.01", fields, encodingWireName, "content cannot be decoded", 0, "fail")
			return
		}
	}
	if len(codings) > 0 {
		a.fieldResult("R9110-8.4-05.01", fields, encodingWireName, "", 0, "fail")
	}
}

// RFC 9110 sections 11.6.1 and 15.4.
func (a audit) statusRequirements(code int, h http.Header) {
	switch code {
	case 401:
		present := strings.Trim(h.Get("WWW-Authenticate"), " \t,") != ""
		a.check("R9110-11.6.1-03.01", "WWW-Authenticate challenge on 401", fmt.Sprintf("Present: %t", present), present)
	case 415:
		// RFC 9110 section 12.5.3. None of the observed requests use Content-Encoding.
		a.check("R9110-12.5.3-15.01", "No Accept-Encoding without a rejected content coding", "415 to uncoded request", h.Values("Accept-Encoding") == nil)
	case 301, 302, 307, 308:
		id := map[int]string{301: "R9110-15.4.2-02.01", 302: "R9110-15.4.3-02.01", 307: "R9110-15.4.8-02.01", 308: "R9110-15.4.9-02.01"}
		a.recommend(id[code], "Location on redirect", fmt.Sprintf("Present: %t", h.Values("Location") != nil), h.Values("Location") != nil)
	}
}

// RFC 9110 sections 4.2.1, 4.2.2 and 4.2.4. The value parser checks
// URI syntax separately. Network-path references inherit the HTTP(S) request scheme.
func (a audit) locations(fields []wireField) {
	for _, name := range []string{"location", "content-location"} {
		lines := fieldLines(fields, name)
		if len(lines) == 0 {
			continue
		}
		scheme := strings.ToLower(uriScheme.FindString(lines[0]))
		authority, _, present := splitAuthority(lines[0][len(scheme):])
		if scheme != "http:" && scheme != "https:" && (scheme != "" || !present) {
			continue
		}
		offset := len(scheme) + 2
		host, user := "", ""
		if _, rest, hasUser := strings.Cut(authority, "@"); hasUser {
			user = "userinfo in authority"
			authority = rest
		}
		if authority == "" || strings.HasPrefix(authority, ":") {
			host = "empty host"
		}
		a.fieldResult("R9110-4.2.1-04.01", fields, name, host, offset, "fail")
		a.fieldResult("R9110-4.2.4-03.01", fields, name, user, offset, "fail")
	}
}
func (m message) responseTrailers() []wireField {
	var trailers []wireField
	if coding := list(m.fields, transferEncoding); len(coding) > 0 && coding[len(coding)-1] == "chunked" {
		trailers = checkChunks(m.body).fields
	}
	return trailers
}

func (a audit) rawFields(m message) {
	a.trailers(m.fields, m.responseTrailers())
	a.responseValues(m.wireFields)
	if m.extraSpace != "" {
		a.fieldResult("R9110-5.6.3-02.01", m.wireFields, m.extraSpace, "extra optional whitespace", 0, "warning")
	}
}

// RFC 9110 sections 5.3, 6.5.1 and 6.6.2. The combined view is for
// duplicate detection only. Never use trailers as response metadata.
func (a audit) trailers(h http.Header, trailers []wireField) {
	if len(trailers) == 0 {
		a.singletons(h)
		return
	}
	combined := h.Clone()
	announced := list(h, "Trailer")
	var forbidden, missing []string
	for _, f := range trailers {
		name := strings.ToLower(f.name)
		combined.Add(name, f.value)
		switch name {
		case "content-length", "transfer-encoding", "host", "authorization", "www-authenticate", "content-type", encodingWireName, "content-language", "content-range", "cache-control", "location", "retry-after", "vary", "age", "expires", "date", "trailer", "connection", "upgrade":
			forbidden = append(forbidden, name)
		}
		if !slices.Contains(announced, name) {
			missing = append(missing, name)
		}
	}
	a.singletons(combined)
	a.check("R9110-6.5.1-02.01", "No fields requiring header processing in trailers", fmt.Sprintf("Forbidden: %q", forbidden), len(forbidden) == 0)
	a.recommend("R9110-6.6.2-04.01", "Declare expected trailers", fmt.Sprintf("Undeclared: %q", missing), len(missing) == 0)
	a.metadata(message{fields: sectionHeader(trailers)}, nil)
	a.responseValues(trailers)
}

func decodeContent(coding string, content []byte) ([]byte, bool, error) {
	var err error
	var reader io.ReadCloser
	switch coding {
	case "gzip", gzipAlias:
		reader, err = gzip.NewReader(bytes.NewReader(content))
	case "deflate":
		reader, err = zlib.NewReader(bytes.NewReader(content))
	default:
		return nil, false, nil
	}
	if err == nil {
		content, err = io.ReadAll(io.LimitReader(reader, 1<<20+1))
		_ = reader.Close()
	}
	return content, true, err
}

// RFC 9110 sections 5.3 and 8.3.1. Compare complete lists and media
// parameters. Only the charset parameter is case-insensitive here.
func sameField(a, b http.Header, name string) bool {
	switch name {
	case "Content-Language", contentEncoding, "Accept-Ranges":
		return slices.Equal(list(a, name), list(b, name))
	case contentType:
		if a.Get(name) != b.Get(name) {
			left, leftParams, leftErr := mime.ParseMediaType(a.Get(name))
			right, rightParams, rightErr := mime.ParseMediaType(b.Get(name))
			if leftErr != nil || rightErr != nil || left != right || !strings.EqualFold(leftParams["charset"], rightParams["charset"]) {
				return false
			}
			delete(leftParams, "charset")
			delete(rightParams, "charset")
			return maps.Equal(leftParams, rightParams)
		}
	}
	return a.Get(name) == b.Get(name)
}

// RFC 9530 section 2. A complete message suffices for Content-Digest.
// Repr-Digest needs independent evidence of the full representation.
func (a audit) contentDigest(x observation, trailers []wireField) {
	if x.fields.Get("Content-Digest") == "" && len(fieldLines(trailers, "content-digest")) == 0 {
		return
	}
	if content := x.completeContent(); content != nil {
		a.digests(append(headerFields(x.fields), trailers...), content, nil)
	}
}

// A nil result means that the full content is unavailable. An empty
// message still has a digest.
func (x observation) completeContent() []byte {
	if x.code < 200 || !x.framedStream() && !x.delimited("GET") {
		return nil
	}
	content, err := x.content(1 << 20)
	if err != nil || len(content) > 1<<20 {
		return nil
	}
	if content == nil {
		return []byte{}
	}
	return content
}
