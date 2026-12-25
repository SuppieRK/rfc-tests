package verify

import (
	"context"
	"net/url"
	"strconv"
	"strings"

	"github.com/SuppieRK/rfc-tests/contracts"
)

const emptyAuthorityRule = "R9112-3.3-05.01"

// This optional public representation is one absolute self link.
// Readiness checks only its shape. Never follow the returned link.
func (x observation) selfLink() (*url.URL, bool) {
	if x.err != nil || x.version != http11 || x.code != 200 {
		return nil, false
	}
	data, err := x.content(8192)
	if err != nil || len(data) > 8192 {
		return nil, false
	}
	u, err := url.Parse(string(data))
	return u, err == nil && u.IsAbs() && u.Host != "" && u.User == nil && u.Fragment == ""
}

// RFC 9112 sections 3.2.2 and 3.3. All requests stay on the same
// configured socket destination. Only declared authorities are used.
func (r *Report) checkURI(ctx context.Context, o Options, i int, j contracts.Job) {
	scheme, path := uriTarget(j)
	host := j.Binding.Authority
	a := audit{r, i, "origin-uri", "Self link for " + path}
	x := o.observe(ctx, j, a, requestLine(j, "GET", path, ""), false)
	if u, ok := x.selfLink(); ok {
		a.check("R9112-3.3-02.01", "Direct binding scheme "+scheme, u.Scheme, u.Scheme == scheme)
		a.check("R9112-3.3-03.01", "Host authority "+host, u.Host, strings.EqualFold(host, u.Host))
		a.check("R9112-3.3-04.01", "Preserve "+path, u.RequestURI(), u.RequestURI() == path)
		if strings.EqualFold(u.Host, host) && u.RequestURI() == path && u.Scheme == scheme {
			a.check("R9112-3.3-05.03", "Serve the selected public resource", "200 with matching absolute self link", true)
		}
	} else {
		for _, id := range []string{"R9112-3.3-02.01", "R9112-3.3-03.01", "R9112-3.3-04.01", "R9112-3.3-05.03"} {
			a.block(id, "Requested self link unavailable")
		}
	}
	r.checkHostTrailer(ctx, o, i, j)
	empty := audit{r, i, "empty-authority", "Empty Host on the same direct connection profile"}
	blank := j
	blank.Binding.Authority = ""
	y := o.observe(ctx, j, empty, requestLine(blank, "GET", path, ""), false)
	if y.err == nil && y.code >= 400 && y.code < 500 {
		empty.check(emptyAuthorityRule, "Reject or select a consistent default", strconv.Itoa(y.code), true)
	} else if u, ok := y.selfLink(); ok && u.Scheme == scheme && strings.EqualFold(u.Host, host) && u.RequestURI() == path {
		empty.check(emptyAuthorityRule, "Reject or select a consistent default", "Known binding self link", true)
	} else {
		empty.block(emptyAuthorityRule, "No independently identifiable default")
	}
}

func uriTarget(j contracts.Job) (string, string) {
	scheme := "http"
	if j.Binding.Transport == "tls/tcp" {
		scheme = "https"
	}
	path := j.Fixture.Path
	if strings.Contains(path, "?") {
		path += "&"
	} else {
		path += "?"
	}
	return scheme, path + "part=one&part=two"
}

func (r *Report) checkAlternate(ctx context.Context, o Options, i int, j contracts.Job) {
	scheme, path := uriTarget(j)
	host := j.Binding.Authority
	absolute := scheme + "://" + host + path
	alt := j
	alt.Binding.Authority = j.Fixture.AlternateAuthority
	b := audit{r, i, "absolute-authority", "Two public authorities on the same origin"}
	z := o.observe(ctx, j, b, requestLine(alt, "GET", absolute, ""), false)
	u, ok := z.selfLink()
	if !ok || (!strings.EqualFold(u.Host, host) && !strings.EqualFold(u.Host, alt.Binding.Authority)) {
		b.block("R9112-3.2.2-02.01", "Cannot separate authority policy from target selection")
		b.block("R9112-3.3-01.01", "No comparable absolute target")
		return
	}
	same := strings.EqualFold(u.Host, host)
	b.check("R9112-3.2.2-02.01", "Use absolute target authority "+host, u.Host, same)
	b.check("R9112-3.3-01.01", "Select "+absolute, u.String(), same && u.Scheme == scheme && u.RequestURI() == path)
}
