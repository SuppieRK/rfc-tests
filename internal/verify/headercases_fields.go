package verify

import (
	"context"
	"strconv"
	"strings"

	"github.com/SuppieRK/rfc-tests/contracts"
)

const testExtensionField = "x-rfc-tests"

func (f *fileChecks) extensionCases(ctx context.Context) {
	for _, tc := range []struct{ name, id, field, value, severity string }{
		{"unknown-field", "R9110-5.1-06.01", testExtensionField, "1", "warning"},
		{"token-field", "R9110-5.1-03.01", "x!#$%&'*+-.^_\x60|~1", "1", "fail"},
		{"empty-field", "R9110-5.5-02.01", testExtensionField, "", "fail"},
		{"opaque-field", "R9110-5.5-04.01", testExtensionField, "\x80", "warning"},
		{"unknown-preference", "R7240-2-01.01", "prefer", "rfc-tests-unknown", "fail"},
	} {
		a := f.audit(tc.name, "GET with "+tc.field+" "+strconv.QuoteToASCII(tc.value))
		x := a.fileRequest(ctx, f.options, f.job, "GET", wireField{tc.field, tc.value})
		if a.missingResponse(tc.id, x) || a.limitedRequest(tc.id, x.code) {
			continue
		}
		if validatorsChanged(f.control, x) {
			a.uncertain(tc.id, "No comparable response")
			continue
		}
		if x.echoesIdentity(f.job) || rejectedVariant(x.code) || tc.name == "unknown-field" && x.code >= 200 || tc.field == "prefer" && x.code >= 400 && x.code < 500 {
			a.decide(tc.id, "Return the known file", strconv.Itoa(x.code), x.echoesIdentity(f.job), tc.severity)
		} else {
			a.uncertain(tc.id, "No comparable file response")
		}
	}
	f.authorityCase(ctx)
	if f.job.Category == "http1" {
		f.connectionFields(ctx)
	}
}
func (f *fileChecks) authorityCase(ctx context.Context) {
	const id = "R9110-4.2.3-04.01"
	j := f.job
	host := strings.ToUpper(j.Binding.Authority)
	if host != j.Binding.Authority {
		j.Binding.Authority = host
		a := f.audit("host-uppercase", "GET with upper-case host and unchanged port")
		x := a.fileRequest(ctx, f.options, j, "GET")
		if a.unavailable(id, x) {
			return
		}
		if x.echoesIdentity(j) || rejectedVariant(x.code) || x.code == 404 || x.code == 421 {
			a.check(id, "Return the known file", strconv.Itoa(x.code), x.echoesIdentity(j))
		}
	}
}

func (f *fileChecks) connectionFields(ctx context.Context) {
	j := f.job
	base := requestLine(j, "GET", j.Fixture.Path, "")
	for _, name := range []string{"host", "HOST"} {
		a := f.audit("host-name-"+name, "GET with field name "+name)
		x := f.options.observe(ctx, j, a, strings.Replace(base, "\r\nHost:", "\r\n"+name+":", 1), false)
		if a.unavailable(caseNameRule, x) {
			continue
		}
		if x.echoesIdentity(j) || rejectedVariant(x.code) || x.code == 404 || x.code == 421 {
			a.check(caseNameRule, "Recognize Host", strconv.Itoa(x.code), x.echoesIdentity(j))
		}
	}
	f.upgradeCases(ctx, base)
}

func (r *Report) closeVariants(ctx context.Context, o Options, i int, j contracts.Job, control followed) {
	const closeRule = "R9110-7.6.1-03.01"
	base := requestLine(j, "GET", j.Fixture.Path, "")
	controlClosed, _ := control.closed()
	for _, tc := range []struct{ name, id, line string }{
		{"close-mixed", closeRule, "Connection: Close"},
		{"close-list", closeRule, "Connection: x-note, close"},
		{"close-lines", closeRule, "Connection: x-note\r\nConnection: close"},
		{"close-empty", closeRule, "Connection: , close"},
		{"connection-lower", caseNameRule, "connection: close"},
		{"connection-upper", caseNameRule, "CONNECTION: close"},
	} {
		a := audit{r, i, tc.name, "GET with " + strconv.Quote(tc.line)}
		// RFC 9110 section 7.6.1 and RFC 9112 section 9.6. Test the same
		// closure and reuse obligations as for a single lowercase close.
		x := o.follow(ctx, j, a, strings.Replace(base, "Connection: close", tc.line, 1))
		if a.missingResponse(tc.id, x.observation) {
			continue
		}
		a.checkCloseResponse(x)
		if !controlClosed || !control.echoesIdentity(j) {
			a.uncertain(tc.id, "Plain close did not establish a working control")
		} else if closed, known := x.closed(); known && x.echoesIdentity(j) {
			a.check(tc.id, "Close after the file response", "Closed: "+strconv.FormatBool(closed), closed)
		} else {
			a.uncertain(tc.id, "Connection closure not established")
		}
	}
}

func (f *fileChecks) upgradeCases(ctx context.Context, base string) {
	j := f.job
	for _, tc := range []struct{ name, id, version string }{
		{"unknown-upgrade", "R9110-7.8-05.01", http11},
		{"legacy-upgrade", "R9110-7.8-14.01", "HTTP/1.0"},
	} {
		a := f.audit(tc.name, tc.version+" GET offering rfc-tests-unknown")
		req := strings.Replace(base, requestLineEnd, " "+tc.version+"\r\n", 1)
		req = strings.Replace(req, "Connection: close", "Connection: Upgrade, close\r\nUpgrade: rfc-tests-unknown", 1)
		x := f.options.observe(ctx, j, a, req, false)
		if a.missingResponse(tc.id, x) || a.limitedRequest(tc.id, x.code) || x.err != nil {
			continue
		}
		if x.code == 101 && tc.version == http11 && x.fields.Get("Upgrade") == "rfc-tests-unknown" {
			a.uncertain(tc.id, "Peer accepted the offered protocol")
		} else if x.echoesIdentity(j) || x.code == 101 || tc.version == "HTTP/1.0" && x.code == 426 {
			a.check(tc.id, "Serve the known file without switching", strconv.Itoa(x.code), x.echoesIdentity(j))
		}
	}
}
