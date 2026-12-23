package verify

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"slices"
	"strconv"

	"github.com/SuppieRK/rfc-tests/contracts"
)

const (
	openingRule          = "R6455-4.2.1-01.01"
	openingVersionRule   = "R6455-4.2.2-04.01"
	supportedVersionRule = "R6455-4.2.2-04.02"
	webSocketKey         = "Sec-WebSocket-Key"
	webSocketVersion     = "Sec-WebSocket-Version"
)

// RFC 6455 sections 4.2.1 and 4.2.2. Each request differs from the accepted
// opening in one field and uses a fresh connection.
func (r *Report) checkOpenings(ctx context.Context, o Options, i int, j contracts.Job) {
	key := audit{r, i, "missing-key", "Opening without " + webSocketKey}
	res, err := o.opening(ctx, j, func(h http.Header) { h.Del(webSocketKey) })
	key.refusedOpening(openingRule, "Refuse an incomplete opening", res, err)

	// Both keys have the usual encoded width. The second decodes to 17 bytes.
	for _, tc := range []struct{ name, value string }{
		{"invalid-base64-key", "!AAAAAAAAAAAAAAAAAAAAA=="},
		{"wrong-key-length", base64.StdEncoding.EncodeToString(make([]byte, 17))},
	} {
		a := audit{r, i, tc.name, webSocketKey + " " + tc.value}
		res, err := o.opening(ctx, j, func(h http.Header) { h.Set(webSocketKey, tc.value) })
		a.refusedOpening(openingRule, "Refuse a key that is not Base64 for 16 bytes", res, err)
	}

	version := audit{r, i, "unsupported-version", "Opening with " + webSocketVersion + " 99"}
	res, err = o.opening(ctx, j, func(h http.Header) { h.Set(webSocketVersion, "99") })
	if version.refusedOpening(openingVersionRule, "Refuse an unsupported version", res, err) {
		versions := list(res.Header, webSocketVersion)
		version.check(supportedVersionRule, "List version 13 in "+webSocketVersion, strconv.Quote(res.Header.Get(webSocketVersion)), slices.Contains(versions, "13"))
	}
}

// Send one opening and read its response header. The connection then closes,
// so an accepted opening never carries a frame.
func (o Options) opening(ctx context.Context, j contracts.Job, change func(http.Header)) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	req, err := request(ctx, j.Binding, "GET", j.Fixture.Path)
	if err != nil {
		return nil, err
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set(webSocketKey, base64.StdEncoding.EncodeToString(nonce[:]))
	req.Header.Set(webSocketVersion, "13")
	change(req.Header)
	c, release, err := o.open(ctx, j)
	if err != nil {
		return nil, err
	}
	defer release()
	if err = req.Write(c); err != nil {
		return nil, err
	}
	in := bufio.NewReader(c)
	for {
		res, err := http.ReadResponse(in, req)
		if err != nil {
			return nil, err
		}
		_ = res.Body.Close()
		if res.StatusCode == http.StatusSwitchingProtocols || res.StatusCode >= 200 {
			return res, nil
		}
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
	switch {
	case res.StatusCode == http.StatusSwitchingProtocols:
		a.check(id, want, seen, false)
	case res.StatusCode >= 400 && res.StatusCode < 500:
		a.check(id, want, seen, true)
		return true
	default:
		a.r.gap(a.i, id, "unobservable", a.scenario+" - Status "+seen+" does not show how the opening was handled")
	}
	return false
}
