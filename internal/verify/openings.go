package verify

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"slices"
	"strconv"
	"strings"

	"github.com/SuppieRK/rfc-tests/contracts"
)

const (
	upgradeConnectionRule = "R9110-7.8-01.01"
	upgradeRequiredRule   = "R9110-15.5.22-01.01"
	openingRule           = "R6455-4.2.1-01.01"
	openingVersionRule    = "R6455-4.2.2-04.01"
	supportedVersionRule  = "R6455-4.2.2-04.02"
	webSocketKey          = "Sec-WebSocket-Key"
	webSocketVersion      = "Sec-WebSocket-Version"
)

// RFC 6455 sections 4.2.1 and 4.2.2. Each request differs from the accepted
// opening in one field and uses a fresh connection.
func (r *Report) checkOpenings(ctx context.Context, o Options, i int, j contracts.Job) {
	for _, tc := range []struct {
		name, method, version string
		host, key             bool
	}{
		{"missing-key", "GET", http11, true, false},
		{"opening-no-host", "GET", http11, false, true},
		{"opening-http10", "GET", "HTTP/1.0", true, true},
		{"opening-post", "POST", http11, true, true},
	} {
		a := audit{r, i, tc.name, "Invalid WebSocket opening: " + tc.name}
		res, err := o.opening(ctx, j, a, tc.method, tc.version, func(h http.Header) {
			if !tc.host {
				h.Del("Host")
			}
			if !tc.key {
				h.Del(webSocketKey)
			}
		})
		a.refusedOpening(openingRule, "Refuse an invalid opening", res, err)
	}
	r.openingSelectors(ctx, o, i, j)
	r.checkEncodedKeys(ctx, o, i, j)
	version := audit{r, i, "unsupported-version", "Opening with " + webSocketVersion + " 99"}
	res, err := o.opening(ctx, j, version, "GET", http11, func(h http.Header) { h.Set(webSocketVersion, "99") })
	if version.refusedOpening(openingVersionRule, "Refuse an unsupported version", res, err) {
		versions := list(res.Header, webSocketVersion)
		version.check(supportedVersionRule, "List version 13 in "+webSocketVersion, strconv.Quote(res.Header.Get(webSocketVersion)), slices.Contains(versions, "13"))
	}
}

func (r *Report) checkEncodedKeys(ctx context.Context, o Options, i int, j contracts.Job) {
	// Both keys have the usual encoded width. The second decodes to 17 bytes.
	for _, tc := range []struct{ name, value string }{
		{"invalid-base64-key", "!AAAAAAAAAAAAAAAAAAAAA=="},
		{"wrong-key-length", base64.StdEncoding.EncodeToString(make([]byte, 17))},
	} {
		a := audit{r, i, tc.name, webSocketKey + " " + tc.value}
		res, err := o.opening(ctx, j, a, "GET", http11, func(h http.Header) { h.Set(webSocketKey, tc.value) })
		// Section 4.2.2 permits processing the encoded string without decoding.
		if err == nil && res.StatusCode == http.StatusSwitchingProtocols {
			a.upgradeFields(res)
			a.negotiation(res.Header)
			a.classicOpening(res.StatusCode, res.Header, tc.value)
			r.gap(i, openingRule, "unobservable", tc.name+" - 101 does not establish key decoding")
			continue
		}
		a.refusedOpening(openingRule, "Refuse a key that is not Base64 for 16 bytes", res, err)
	}

}

// Send one opening and read its response header. The connection then closes,
// so an accepted opening never carries a frame.
func (o Options) opening(ctx context.Context, j contracts.Job, a audit, method, version string, change func(http.Header)) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	req, err := request(ctx, j.Binding, method, j.Fixture.Path)
	if err != nil {
		return nil, err
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set(webSocketKey, base64.StdEncoding.EncodeToString(nonce[:]))
	req.Header.Set(webSocketVersion, "13")
	req.Header.Set("Host", j.Binding.Authority)
	if method == "POST" {
		req.Header.Set("Content-Length", "0")
	}
	change(req.Header)
	c, release, err := o.open(ctx, j)
	if err != nil {
		return nil, err
	}
	defer release()
	// net/http.Request.Write would restore Host and force HTTP/1.1.
	if _, err = fmt.Fprintf(c, "%s %s %s\r\n", method, req.URL.RequestURI(), version); err != nil {
		return nil, err
	}
	if err = req.Header.Write(c); err != nil {
		return nil, err
	}
	if _, err = io.WriteString(c, "\r\n"); err != nil {
		return nil, err
	}
	return a.openingResponse(c)
}

// RFC 9110 section 7.8. Keep the original Connection options. Reading
// through http.ReadResponse removes the field when it contains close.
func (a audit) openingResponse(c io.Reader) (*http.Response, error) {
	in := bufio.NewReader(io.LimitReader(c, 64<<10))
	var header []byte
	for {
		line, err := in.ReadBytes('\n')
		if err != nil {
			return nil, err
		}
		header = append(header, line...)
		if string(line) != "\r\n" && string(line) != "\n" {
			continue
		}
		m, err := a.openingFields(header)
		if err != nil {
			return nil, err
		}
		if m.code == http.StatusSwitchingProtocols || m.code >= 200 {
			return &http.Response{StatusCode: m.code, Header: m.fields}, nil
		}
		header = header[:0]
	}
}

// Report whether a client error refused the opening. Another status can come
// from ordinary handling of the GET or from an unrelated failure.
func (a audit) refusedOpening(id, want string, res *http.Response, err error) bool {
	if err != nil {
		a.block(id, err.Error())
		return false
	}
	seen := strconv.Itoa(res.StatusCode)
	a.upgradeFields(res)
	switch {
	case res.StatusCode == http.StatusSwitchingProtocols:
		a.negotiation(res.Header)
		a.check(id, want, seen, false)
	case res.StatusCode >= 400 && res.StatusCode < 500:
		a.check(id, want, seen, true)
		return true
	default:
		a.r.gap(a.i, id, "unobservable", a.scenario+" - Status "+seen+" does not show how the opening was handled")
	}
	return false
}

// RFC 9110 sections 5.6.1 and 7.8. A 426 must identify at least one
// protocol. Each protocol is a token with an optional slash and version.
func validProtocols(lines []string) bool {
	for _, line := range lines {
		for item := range strings.SplitSeq(line, ",") {
			name, version, hasVersion := strings.Cut(strings.Trim(item, " \t"), "/")
			if !token(name) || (hasVersion && !token(version)) {
				return false
			}
		}
	}
	return len(lines) > 0
}

func (a audit) upgradeFields(res *http.Response) {
	// RFC 9110 section 15.5.22 applies to every 426, even if a version is listed.
	upgrades := res.Header.Values("Upgrade")
	if res.StatusCode == http.StatusUpgradeRequired {
		a.check(upgradeRequiredRule, "Upgrade identifying a required protocol", fmt.Sprintf("%d Upgrade lines", len(upgrades)), validProtocols(upgrades))
	}
	// RFC 9110 section 7.8 applies even when the opening was refused.
	if len(upgrades) > 0 {
		options := list(res.Header, "Connection")
		a.check(upgradeConnectionRule, "Connection includes Upgrade", fmt.Sprintf("%d options", len(options)), slices.Contains(options, "upgrade"))
	}

}

func (a audit) openingFields(header []byte) (message, error) {
	m, _, err := lines(header)
	if err != nil && !errors.Is(err, errInvalidStatus) {
		return message{}, err
	}
	if !a.recognizeStatus(m) {
		return message{}, errInvalidStatus
	}
	if m.validHTTPStatus() {
		a.check(statusLine, "HTTP status line", strconv.QuoteToASCII(m.line), true)
	}
	if m.code >= 100 && m.code <= 599 {
		a.check("R9110-15-01.01", "Three digits in 100-599", strconv.Itoa(m.code), true)
	}
	// RFC 9112 section 5.2. Retain the sender violation and interpret
	// continuations as whitespace, including original Connection fields.
	a.check("R9112-5.2-01.01", "No obsolete folding", fmt.Sprintf("Folded %t", m.folded), !m.folded)
	if m.folded {
		_, fields, _ := bytes.Cut(header, []byte("\n"))
		unfolded, err := textproto.NewReader(bufio.NewReader(bytes.NewReader(fields))).ReadMIMEHeader()
		if err != nil {
			return message{}, err
		}
		m.fields = http.Header(unfolded)
	}
	return m, nil
}

// RFC 6455 section 4.2.1. Test the two upgrade selectors independently.
func (r *Report) openingSelectors(ctx context.Context, o Options, i int, j contracts.Job) {
	for _, tc := range []struct{ name, id, field, value string }{
		{"opening-upgrade-case", "R6455-4.2.1-03.01", "Upgrade", "WebSocket"},
		{"opening-connection-list", "R6455-4.2.1-04.01", "Connection", "keep-alive, upgrade"},
		{"opening-connection-lower", "R6455-4.2.1-04.01", "Connection", "upgrade"},
		{"opening-no-upgrade", openingRule, "Upgrade", ""},
		{"opening-no-connection", openingRule, "Connection", ""},
	} {
		a := audit{r, i, tc.name, "WebSocket opening with " + tc.field + " " + strconv.Quote(tc.value)}
		var key string
		res, err := o.opening(ctx, j, a, "GET", http11, func(h http.Header) {
			key = h.Get(webSocketKey)
			if tc.value == "" {
				h.Del(tc.field)
			} else {
				h.Set(tc.field, tc.value)
			}
		})
		if err == nil && a.limitedRequest(tc.id, res.StatusCode) {
			continue
		}
		if tc.value == "" {
			a.refusedOpening(tc.id, "Refuse an opening without "+tc.field, res, err)
			continue
		}
		if err != nil {
			a.uncertain(tc.id, "Opening response unavailable")
			continue
		}
		a.upgradeFields(res)
		switch {
		case res.StatusCode == 101:
			a.negotiation(res.Header)
			a.classicOpening(res.StatusCode, res.Header, key)
			a.check(tc.id, "101", "101", true)
		case res.StatusCode >= 400 && res.StatusCode <= 500:
			a.check(tc.id, "101", strconv.Itoa(res.StatusCode), false)
		default:
			a.uncertain(tc.id, "Opening support not established")
		}
	}
}
