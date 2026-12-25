package verify

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/http/httpguts"

	"github.com/SuppieRK/rfc-tests/contracts"
)

// Keep raw lines until sender grammar has been checked. In particular,
// net/http otherwise normalizes whitespace, lengths and transfer codings.
type message struct {
	target                                                   string
	wireFields                                               []wireField
	extraSpace                                               string
	line                                                     string
	code                                                     int
	version                                                  string
	fields                                                   http.Header
	statusCRLF, crlf, bareCR, firstSpace, folded, goodFields bool
	body                                                     []byte
}
type transportEnd string

const (
	orderlyEOF  transportEnd = "EOF"
	tcpReset    transportEnd = "TCP reset"
	readTimeout transportEnd = "timeout"
	bareTLS     transportEnd = "TCP EOF without TLS close_notify"

	captureStopped transportEnd = "capture limit reached"
)

type observation struct {
	raw []byte
	message
	interim       []message
	end           transportEnd
	nonPersistent bool
	hasClock      *bool
	err           error
}

func token(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && !strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)) {
			return false
		}
	}
	return true
}

func digits(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }
func lines(raw []byte) (message, []byte, error) {
	m := message{crlf: true, goodFields: true, fields: http.Header{}}
	var statusErr error
	start := len(raw)
	for n := 0; ; n++ {
		b, rest, ok := bytes.Cut(raw, []byte{'\n'})
		if !ok || start-len(rest) > 64<<10 {
			// RFC 9112 section 4. A complete invalid status line is
			// independent of a missing header terminator.
			if n > 0 && !m.validHTTPStatus() {
				m.fields = nil
				return m, nil, errInvalidStatus
			}
			return m, nil, errors.New("response header incomplete or over 64 KiB")
		}
		raw = rest
		m.crlf = m.crlf && bytes.HasSuffix(b, []byte{'\r'})
		b = bytes.TrimSuffix(b, []byte{'\r'})
		m.bareCR = m.bareCR || bytes.IndexByte(b, '\r') >= 0
		if n == 0 {
			// Preserve independent field syntax even when the status is invalid.
			statusErr = m.readStatus(b)
			continue
		}
		if len(b) == 0 {
			return m, raw, statusErr
		}
		m.addField(b, n == 1)
	}
}

func parseWire(data []byte) (x observation) {
	x.raw = data
	for {
		var m message
		m, data, x.err = lines(data)
		if errors.Is(x.err, errInvalidStatus) {
			x.message = m
		}
		if x.err != nil {
			return
		}
		if m.code >= 100 && m.code < 200 && m.code != 101 {
			if len(x.interim) >= 32 {
				x.err = errors.New("interim response limit reached")
				return
			}
			x.interim = append(x.interim, m)
			continue
		}
		x.message = m
		x.body = data
		return
	}
}

// Interrupt I/O without starting a TLS shutdown. Only release the
// connection after the caller has recorded the peer's response.
func (o Options) open(ctx context.Context, j contracts.Job) (net.Conn, func(), error) {
	c, err := o.connect(ctx, j.Binding)
	if err != nil {
		return nil, nil, err
	}
	stop, err := boundConnection(ctx, c)
	if err != nil {
		_ = c.Close()
		return nil, nil, err
	}
	return c, func() {
		stop()
		_ = c.Close()
	}, nil
}

func boundConnection(ctx context.Context, c net.Conn) (func() bool, error) {
	deadline, _ := ctx.Deadline()
	if err := c.SetDeadline(deadline); err != nil {
		return nil, err
	}
	return context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) }), nil
}

// RFC 9112 section 4. Check the status before using it as evidence.
// Readiness and complete response audits inspect the raw capture separately.
func (o Options) observe(ctx context.Context, j contracts.Job, a audit, request string, halfClose bool) observation {
	return a.checkedStatus(o.capture(ctx, j, request, halfClose))
}

func (o Options) capture(ctx context.Context, j contracts.Job, request string, halfClose bool, continued ...string) observation {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	c, release, err := o.open(ctx, j)
	if err != nil {
		return observation{err: err}
	}
	defer release()
	if _, err = io.WriteString(c, request); err != nil {
		return observation{err: err}
	}
	if len(continued) > 0 {
		return captureUpload(ctx, j, c, continued)
	}
	if halfClose {
		tcp, ok := c.(*net.TCPConn)
		if !ok {
			return observation{err: errors.New("TCP half-close unavailable")}
		}
		if err = tcp.CloseWrite(); err != nil {
			return observation{err: err}
		}
	}
	x := readCapture(ctx, j, c)
	x.target = requestTarget(request)
	return x
}

func requestTarget(request string) string {
	_, rest, _ := strings.Cut(request, " ")
	target, _, _ := strings.Cut(rest, " ")
	return target
}

func readCapture(ctx context.Context, j contracts.Job, r io.Reader) observation {
	limit := captureLimit(j)
	data, err := io.ReadAll(io.LimitReader(r, limit))
	x := parseWire(data)
	x.nonPersistent = j.Fixture.NonPersistent
	x.hasClock = j.Fixture.HasClock
	if int64(len(data)) == limit {
		x.end = captureStopped
	} else {
		x.end, err = readEnd(ctx, err)
	}
	// RFC 9112 section 4. Preserve a parsed status error independently of the connection end.
	if x.err != nil && err != nil && !errors.Is(x.err, errInvalidStatus) {
		x.err = err
	}
	return x
}

// Limit stored data independently of lengths declared by the peer.
func captureLimit(j contracts.Job) int64 {
	return int64(len(j.Fixture.IdentityHex)/2) + (256 << 10)
}

// A local deadline can interrupt a read via either SetDeadline or the context callback.
func readEnd(ctx context.Context, err error) (transportEnd, error) {
	switch {
	case ctx.Err() != nil:
		return readTimeout, ctx.Err()
	case err == nil || errors.Is(err, io.EOF):
		return orderlyEOF, nil
	case errors.Is(err, errTCPOnly):
		return bareTLS, err
	case connectionReset(err):
		return tcpReset, err
	case errors.Is(err, os.ErrDeadlineExceeded):
		return readTimeout, context.DeadlineExceeded
	default:
		return "read interrupted", err
	}
}

func connectionReset(err error) bool {
	// WSAECONNRESET has a separate errno on Windows.
	return errors.Is(err, syscall.ECONNRESET) || (runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10054)))
}

func list(h http.Header, name string) []string {
	var result []string
	for _, line := range h.Values(name) {
		for v := range strings.SplitSeq(line, ",") {
			result = append(result, strings.ToLower(strings.TrimSpace(v)))
		}
	}
	return result
}

type audit struct {
	r                  *Report
	i                  int
	scenario, evidence string
}

func (a audit) check(id, want, seen string, ok bool) {
	a.decide(id, want, seen, ok, "fail")
}

func (a audit) recommend(id, want, seen string, ok bool) {
	a.decide(id, want, seen, ok, "warning")
}

func (a audit) decide(id, want, seen string, ok bool, severity string) {
	outcome := "pass"
	reason := "Observed the expected behavior."
	if !ok {
		outcome = severity
		reason = "Observed a different outcome."
	}
	if outcome == "info" {
		reason = "Informational observation. No verdict is implied."
	}
	a.r.Findings = append(a.r.Findings, Finding{
		Scope: a.i, Standard: "RFC", Rule: id,
		Scenario: a.scenario, Expected: want, Observed: seen, Evidence: []string{a.evidence}, Producer: "rfc-tests/" + inventoryRevision, Case: a.scenario, Outcome: outcome, Reason: reason})
}

func (a audit) block(id, why string) { a.r.gap(a.i, id, "blocked", a.scenario+" - "+why) }

// RFC 9112 sections 6.3, 9.6 and 9.8. A reset or TCP EOF without a TLS
// alert can confirm the end of transport but cannot delimit HTTP content.
func (x observation) delimited(method string) bool {
	if x.err != nil || x.code < 200 {
		return false
	}
	if method == "HEAD" || x.code == 204 || x.code == 304 {
		// The message ends at the header boundary. Additional bytes are
		// a separate violation, evaluated by the bodyless checks.
		return true
	}
	lengths := x.fields.Values(contentLength)
	if te := list(x.fields, transferEncoding); len(te) > 0 {
		if len(lengths) > 0 {
			return false
		}
		if te[len(te)-1] != "chunked" {
			return x.end == orderlyEOF
		}
		chunks := checkChunks(x.body)
		return chunks.dataOK && chunks.endOK
	}
	if len(lengths) == 0 {
		return x.end == orderlyEOF
	}
	if len(lengths) != 1 || !digits(lengths[0]) {
		return false
	}
	n, err := strconv.ParseUint(lengths[0], 10, 64)
	return err == nil && n == uint64(len(x.body))
}

func (x observation) transportEOF() bool {
	return x.end == orderlyEOF || x.end == bareTLS
}

// The peer closed without sending anything.
func (x observation) silent() bool {
	return len(x.raw) == 0 && (x.transportEOF() || x.end == tcpReset)
}

func (x observation) ended(method string) bool {
	return (x.transportEOF() || x.end == tcpReset) && x.delimited(method)
}

// RFC 9112 section 9.8. A TLS close without an alert leaves the
// boundary uncertain. Keep connection errors and timeouts blocked.
func (a audit) incompleteResponse(id string, x observation, reason string) {
	if x.end == bareTLS && x.err == nil && x.code >= 200 && !x.delimited("GET") {
		a.r.gap(a.i, id, "unobservable", a.scenario+" - TCP EOF without a TLS alert cannot delimit this response")
		return
	}
	a.block(id, reason)
}

func (a audit) closure(id string, x observation, method string) {
	if !x.ended(method) {
		reason := string(x.end)
		if reason == "" && x.err != nil {
			reason = x.err.Error()
		}
		a.incompleteResponse(id, x, "Closure after the response not established: "+reason)
		return
	}
	a.check(id, "Connection closes after the response", string(x.end), true)
}

// RFC 9112 sections 5.1 and 5.2.
func (m *message) addField(b []byte, first bool) {
	if b[0] == ' ' || b[0] == '\t' {
		if first {
			m.firstSpace = true
		} else {
			m.folded = true
		}
		m.goodFields = false
	}
	name, value, ok := strings.Cut(string(b), ":")
	if !ok || !token(name) {
		m.goodFields = false
		return
	}
	if !httpguts.ValidHeaderFieldValue(value) {
		m.goodFields = false
	}
	trimmed := strings.Trim(value, " \t")
	if m.extraSpace == "" && value != trimmed && value != " "+trimmed {
		m.extraSpace = name
	}
	m.wireFields = append(m.wireFields, wireField{strings.ToLower(name), trimmed})
	m.fields.Add(name, trimmed)
}

var errInvalidStatus = errors.New("unrecognized status line")

func (m *message) readStatus(b []byte) error {
	m.statusCRLF = m.crlf
	m.line = string(b)
	parts := strings.Fields(m.line)
	if len(parts) < 2 || len(parts[1]) != 3 || !digits(parts[1]) {
		return errInvalidStatus
	}
	m.version = parts[0]
	m.code, _ = strconv.Atoi(parts[1])
	return nil
}
