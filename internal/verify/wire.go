package verify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/SuppieRK/rfc-tests/contracts"
)

// Keep raw lines until sender grammar has been checked. In particular,
// net/http otherwise normalizes whitespace, lengths and transfer codings.
type message struct {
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
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c))) {
			return false
		}
	}
	return true
}
func digits(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }
func lines(raw []byte) (message, []byte, error) {
	m := message{crlf: true, goodFields: true, fields: http.Header{}}
	start := len(raw)
	for n := 0; ; n++ {
		b, rest, ok := bytes.Cut(raw, []byte{'\n'})
		if !ok || start-len(rest) > 64<<10 {
			return m, nil, fmt.Errorf("response header incomplete or over 64 KiB")
		}
		raw = rest
		if !bytes.HasSuffix(b, []byte{'\r'}) {
			m.crlf = false
		} else {
			b = b[:len(b)-1]
		}
		if bytes.IndexByte(b, '\r') >= 0 {
			m.bareCR = true
		}
		if n == 0 {
			m.statusCRLF = m.crlf
			m.line = string(b)
			parts := strings.Fields(m.line)
			if len(parts) < 2 || len(parts[1]) != 3 || !digits(parts[1]) {
				return m, nil, fmt.Errorf("unrecognized status line")
			}
			m.version = parts[0]
			m.code, _ = strconv.Atoi(parts[1])
			continue
		}
		if len(b) == 0 {
			return m, raw, nil
		}
		if b[0] == ' ' || b[0] == '\t' {
			if n == 1 {
				m.firstSpace = true
			} else {
				m.folded = true
			}
			m.goodFields = false
		}
		name, value, ok := strings.Cut(string(b), ":")
		if !ok || !token(name) {
			m.goodFields = false
			continue
		}
		for i := 0; i < len(value); i++ {

			if value[i] < 32 && value[i] != '\t' || value[i] == 127 {
				m.goodFields = false
			}
		}
		m.fields.Add(name, strings.Trim(value, " \t"))
	}
}
func parseWire(data []byte) (x observation) {
	x.raw = data
	for {
		var m message
		m, data, x.err = lines(data)
		if x.err != nil {
			return
		}
		if m.code >= 100 && m.code < 200 && m.code != 101 {
			if len(x.interim) >= 32 {
				x.err = fmt.Errorf("interim response limit reached")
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

func (o Options) observe(ctx context.Context, j contracts.Job, request string, halfClose bool) observation {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	c, err := o.connect(ctx, j.Binding)
	if err != nil {
		return observation{err: err}
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	end, _ := ctx.Deadline()
	if err = c.SetDeadline(end); err != nil {
		return observation{err: err}
	}
	if _, err = io.WriteString(c, request); err != nil {
		return observation{err: err}
	}
	if halfClose {
		tcp, ok := c.(*net.TCPConn)
		if !ok {
			return observation{err: fmt.Errorf("TCP half-close unavailable")}
		}
		if err = tcp.CloseWrite(); err != nil {
			return observation{err: err}
		}
	}
	// Limit stored data independently of lengths declared by the peer.
	limit := int64(len(j.Fixture.IdentityHex)/2) + (256 << 10)
	data, err := io.ReadAll(io.LimitReader(c, limit))
	x := parseWire(data)
	x.nonPersistent = j.Fixture.NonPersistent
	x.hasClock = j.Fixture.HasClock
	// A local deadline can interrupt a read via either SetDeadline or the context callback.
	switch {
	case int64(len(data)) == limit:
		x.end = "capture limit reached"
	case err == nil:
		x.end = orderlyEOF
	case errors.Is(err, errTCPOnly):
		x.end = bareTLS
	case connectionReset(err):
		x.end = tcpReset
	case errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
		x.end = readTimeout
		err = context.DeadlineExceeded
	default:
		x.end = "read interrupted"
	}
	if x.err != nil && err != nil {
		x.err = err
	}
	return x
}

func connectionReset(err error) bool {
	// WSAECONNRESET has a separate errno on Windows.
	return errors.Is(err, syscall.ECONNRESET) || (runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10054)))
}

func list(h http.Header, name string) []string {
	var result []string
	for _, line := range h.Values(name) {
		for _, v := range strings.Split(line, ",") {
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
	section, _, _ := strings.Cut(id[6:], "-")
	anchor := "section-"
	if strings.HasPrefix(section, "B.") {
		anchor = "appendix-"
	}
	outcome := "pass"
	reason := "Observed the expected behavior."
	if !ok {
		outcome = severity
		reason = "Observed a different outcome."
	}
	a.r.Findings = append(a.r.Findings, Finding{
		Scope: a.i, Standard: "RFC", Rule: id, Source: "https://www.rfc-editor.org/rfc/rfc" + id[1:5] + ".html#" + anchor + section,
		Scenario: a.scenario, Expected: want, Observed: seen, Evidence: []string{a.evidence}, Producer: "rfc-tests/" + inventoryRevision, Case: a.scenario, Outcome: outcome, Reason: reason})
}
func (a audit) block(id, why string) { a.r.gap(a.i, id, "blocked", a.scenario+" - "+why) }

// RFC 9112 sections 6.3 and 9.6. A reset proves transport termination,
// but cannot delimit a response or demonstrate a graceful shutdown.
func (x observation) delimited(method string) bool {
	if x.err != nil || x.code < 200 {
		return false
	}
	if method == "HEAD" || x.code == 204 || x.code == 304 {
		// The message ends at the header boundary. Additional bytes are
		// a separate violation, evaluated by the bodyless checks.
		return true
	}
	lengths := x.fields.Values("Content-Length")
	if te := list(x.fields, "Transfer-Encoding"); len(te) > 0 {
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

func (x observation) ended(method string) bool {
	return (x.end == orderlyEOF || x.end == tcpReset) && x.delimited(method)
}

func (a audit) closure(id string, x observation, method string) {
	if !x.ended(method) {
		reason := string(x.end)
		if reason == "" && x.err != nil {
			reason = x.err.Error()
		}
		a.block(id, "Closure after the response not established: "+reason)
		return
	}
	a.check(id, "Connection closes after the response", string(x.end), true)
}
