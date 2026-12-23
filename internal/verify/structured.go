package verify

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"strconv"
	"strings"
	"time"

	"github.com/dunglas/httpsfv"
)

// httpsfv's UnmarshalError includes the scanner position in the diagnostic.
// Keep only that number. Parser messages can include input from the wire.
func structuredOffset(err error) int {
	if err == nil {
		return 0
	}
	_, position, _ := strings.Cut(err.Error(), ": character ")
	n, _ := strconv.Atoi(position)
	return n
}

// RFC 9745 section 2.1 uses a Structured Field Date, unlike Sunset.
func (a audit) retirementDates(fields []wireField) {
	var deprecated time.Time
	var hasDeprecation bool
	if lines := fieldLines(fields, "deprecation"); len(lines) > 0 {
		item, err := httpsfv.UnmarshalItem(lines[:1])
		deprecated, hasDeprecation = item.Value.(time.Time)
		problem := ""
		if !hasDeprecation || err != nil {
			problem = "expected a structured date"
		}
		a.fieldResult("R9745-2.1-01.01", fields, "deprecation", problem, structuredOffset(err), "fail")
		hasDeprecation = problem == "" && len(lines) == 1
	}
	sunset := fieldLines(fields, "sunset")
	if len(sunset) == 0 {
		return
	}
	end, ok := parseHTTPDate(sunset[0])
	a.extensionCheck(fields, "R8594-3-01.01", "sunset", "expected an HTTP date", ok)
	if !ok || len(sunset) > 1 {
		return
	}
	if hasDeprecation {
		a.extensionCheck(fields, "R9745-4-01.01", "sunset", "earlier than Deprecation", !end.Before(deprecated))
	}
	date := fieldLines(fields, "date")
	if len(date) == 1 {
		if sent, valid := parseHTTPDate(date[0]); valid {
			problem := ""
			if !end.After(sent) {
				problem = "not later than Date"
			}
			a.fieldResult("R8594-3-02.01", fields, "sunset", problem, 0, "warning")
		}
	}
}

// RFC 9218 section 4 allows unknown parameters, types and out-of-range values.
// RFC 9211 section 2 constrains the type of each member, including repeated lines.
func (a audit) structuredFields(fields []wireField) {
	if lines := fieldLines(fields, "priority"); len(lines) > 0 {
		_, err := httpsfv.UnmarshalDictionary(lines)
		reason := ""
		if err != nil {
			reason = "expected a structured dictionary"
		}
		a.fieldResult("R9218-5-01.01", fields, "priority", reason, structuredOffset(err), "fail")
	}
	if lines := fieldLines(fields, "cache-status"); len(lines) > 0 {
		list, err := httpsfv.UnmarshalList(lines)
		reason := ""
		if err != nil {
			reason = "expected a structured list"
		} else if !cacheIdentifiers(list) {
			reason = "cache identifier must be a string or token"
		}
		a.fieldResult("R9211-2-01.01", fields, "cache-status", reason, structuredOffset(err), "fail")
	}
}

func cacheIdentifiers(list httpsfv.List) bool {
	for _, member := range list {
		item, _ := member.(httpsfv.Item)
		switch item.Value.(type) {
		case string, httpsfv.Token:
		default:
			return false
		}
	}
	return true
}

// RFC 9530 sections 2 and 3. Every section supplies syntax evidence.
// Only a complete message or a known representation supports comparison.
// A nil slice denotes unavailable bytes, distinct from an empty HEAD body.
func (a audit) digests(fields []wireField, content, representation []byte) {
	for _, d := range []struct {
		name, id string
		data     []byte
	}{
		{"content-digest", "R9530-2-01.01", content},
		{"repr-digest", "R9530-3-01.01", representation},
	} {
		lines := fieldLines(fields, d.name)
		if len(lines) == 0 {
			continue
		}
		dict, err := httpsfv.UnmarshalDictionary(lines)
		if err != nil {
			a.fieldResult(d.id, fields, d.name, "expected a digest dictionary", structuredOffset(err), "fail")
			continue
		}
		if reason, observed := digestProblem(dict, d.data); observed {
			a.fieldResult(d.id, fields, d.name, reason, 0, "fail")
		}
	}
}

func digestProblem(dict *httpsfv.Dictionary, data []byte) (string, bool) {
	observed := false
	for _, algorithm := range dict.Names() {
		member, _ := dict.Get(algorithm)
		item, _ := member.(httpsfv.Item)
		digest, ok := item.Value.([]byte)
		if !ok {
			return "expected a byte sequence", true
		}
		if data == nil {
			continue
		}
		var expected []byte
		switch algorithm {
		case "sha-256":
			sum := sha256.Sum256(data)
			expected = sum[:]
		case "sha-512":
			sum := sha512.Sum512(data)
			expected = sum[:]
		default:
			continue
		}
		if !bytes.Equal(digest, expected) {
			return "digest does not match the observed bytes", true
		}
		observed = true
	}
	return "", observed
}
