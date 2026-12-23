package verify

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
)

// Stand in for wstest at its process boundary. Drop the local TCP connection
// after sending case 6.3.1 but before the origin returns the text.
func disconnectedClient() error {
	data, err := os.ReadFile("cases.json")
	if err != nil {
		return err
	}
	var cases struct{ Servers []struct{ URL string } }
	if err := json.Unmarshal(data, &cases); err != nil {
		return err
	}
	for _, id := range []string{"6.2.3", "6.3.1", "6.3.2"} {
		if err := sendFixtureCase(cases.Servers[0].URL, id); err != nil {
			return err
		}
	}
	if err := writeFailedCases(); err != nil {
		return err
	}
	if os.Getenv("RFC_TESTS_BAD_REPORT") == "exit" {
		return errors.New("process failed after writing reports")
	}
	return nil
}

func sendFixtureCase(url, id string) error {
	c, _, _, err := ws.Dial(context.Background(), url)
	if err != nil {
		return err
	}
	if id == "6.2.3" && os.Getenv("RFC_TESTS_BAD_REPORT") == "fragment" {
		if err = ws.WriteFrame(c, ws.MaskFrame(ws.NewFrame(ws.OpText, false, []byte("H")))); err != nil {
			return err
		}
		if err = wsutil.WriteClientText(c, []byte("unexpected")); err != nil {
			return err
		}
	}
	if id == "6.3.1" {
		if err := wsutil.WriteClientText(c, []byte(invalidText)); err != nil {
			return err
		}
		if err := resetAtOrigin(c); err != nil {
			return err
		}
	} else {
		_ = c.Close()
	}
	return nil
}

func writeFailedCases() error {
	// The tool failed both cases. Only 6.3.1 produced a local verdict.
	// Leave 6.3.2 without a report to exercise missing evidence separately.
	if err := os.Mkdir("reports", 0700); err != nil {
		return err
	}
	for _, id := range []string{"6.2.3", "6.3.1"} {
		summary := `{"id":"` + id + `","agent":"origin","behavior":"FAILED","behaviorClose":"FAILED","isServer":false}`
		if id == "6.2.3" && os.Getenv("RFC_TESTS_BAD_REPORT") == "blocked" {
			summary = strings.Replace(summary, "FAILED", "OK", 1)
		}
		if id == "6.3.1" {
			switch os.Getenv("RFC_TESTS_BAD_REPORT") {
			case "flags":
				summary = strings.Replace(summary, "}", `,"wasClean":null,"failedByMe":false}`, 1)
			case "role":
				summary = strings.Replace(summary, `,"isServer":false`, "", 1)
			case "behavior":
				summary = strings.Replace(summary, "FAILED", "BOGUS", 1)
			case "close":
				summary = strings.Replace(summary, `"behaviorClose":"FAILED"`, `"behaviorClose":"BOGUS"`, 1)
			}
		}
		name := "origin_case_" + strings.ReplaceAll(id, ".", "_") + ".json"
		if err := os.WriteFile(filepath.Join("reports", name), []byte(summary), 0600); err != nil {
			return err
		}
	}
	return nil
}

func resetAtOrigin(c net.Conn) error {
	sync, err := net.Dial("tcp", os.Getenv("RFC_TESTS_TOOL_FIXTURE"))
	if err != nil {
		return err
	}
	defer func() { _ = sync.Close() }()
	var buf [1]byte
	if _, err := sync.Read(buf[:]); err != nil {
		return err
	}
	if err := c.(*net.TCPConn).SetLinger(0); err != nil {
		return err
	}
	return c.Close()
}

// RFC 6455 section 8.1. A local tool disconnect cannot excuse an invalid echo.
func TestAutobahnDisconnectPreservesInvalidEcho(t *testing.T) {
	r := runDisconnectedClient(t)
	checkFailedCases(t, r)
}

func runDisconnectedClient(t *testing.T) Report {
	t.Helper()
	dir := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		err = os.Link(exe, filepath.Join(dir, "wstest.exe"))
	} else {
		err = os.Symlink(exe, filepath.Join(dir, "wstest"))
	}
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFixture(t, ln)
	t.Setenv("RFC_TESTS_TOOL_FIXTURE", ln.Addr().String())
	t.Setenv("PATH", dir)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		c, _, _, err := ws.UpgradeHTTP(q, w)
		if err != nil {
			return
		}
		defer closeFixture(t, c)
		replyToClientFixture(t, c, ln)
	}))
	defer srv.Close()
	r := evaluate(t, protocolTarget(t, srv, "websocket", "HTTP/1.1"), Options{})
	expectRule(t, r, "R6455-8.1-01.01", "6.3.1", "fail")
	expectScenarioGap(t, r, "Autobahn", "6.3.1", "blocked")
	return r
}

func replyToClientFixture(t *testing.T, c net.Conn, ln *net.TCPListener) {
	t.Helper()
	first, ok := readFixtureFrame(c)
	if !ok {
		return
	}
	if !first.Header.Fin {
		_ = ws.WriteFrame(c, ws.NewCloseFrame(ws.NewCloseFrameBody(1002, "")))
		return
	}
	if string(first.Payload) == validText {
		_ = wsutil.WriteServerText(c, first.Payload)
		echoMessages(c)
		return
	}
	if string(first.Payload) != invalidText {
		return
	}
	data := first.Payload
	_, _ = readFixtureFrame(c)
	_ = ln.SetDeadline(time.Now().Add(time.Second))
	signal, err := ln.Accept()
	if err != nil {
		t.Error(err)
		return
	}
	defer closeFixture(t, signal)
	_, _ = signal.Write([]byte{1})
	_, _ = signal.Read(make([]byte, 1))
	_ = wsutil.WriteServerText(c, data)
}

func checkFailedCases(t *testing.T, r Report) {
	t.Helper()
	expectCoverageGap(t, r, "Autobahn 6.2.3", "blocked")
	expectCoverageGap(t, r, "Autobahn 6.3.2", "blocked")
	for _, gap := range r.Gaps {
		if gap.Rule == "Autobahn 6.3.1" {
			t.Errorf("upstream result added a second gap despite the observed echo: %s", gap.Reason)
		}
	}
	for _, f := range r.Findings {
		if f.Rule == "R6455-8.1-01.01" && f.Scenario == "6.3.1" && !strings.Contains(strings.Join(f.Evidence, " "), `"Behavior":"FAILED"`) {
			t.Error("missing upstream failure alongside the invalid echo")
		}
	}
}

// RFC 6455 sections 7.1.7 and 8.1. The bundled client can time out
// before the verifier observes a later Close or silence.
func TestPackagedAutobahnTimeout(t *testing.T) {
	if os.Getenv("RFC_TESTS_AUTOBAHN") != "1" {
		t.Skip("run inside the validator image with the pinned wstest binary")
	}
	for _, mode := range []string{"silent", "late-close"} {
		t.Run(mode, func(t *testing.T) {
			s := httptest.NewServer(delayedRejection(t, mode))
			defer s.Close()
			target := protocolTarget(t, s, "websocket", "HTTP/1.1")
			r := evaluate(t, target, Options{Timeout: 2500 * time.Millisecond})
			if !r.Complete || r.ExitCode() != 0 {
				t.Errorf("local observation should complete, exit %d", r.ExitCode())
			}
			for _, id := range []string{"6.3.1", "6.3.2"} {
				checkTimedCase(t, r, id, mode)
			}
		})
	}
}

func checkTimedCase(t *testing.T, r Report, id, mode string) {
	t.Helper()
	const rule = "R6455-8.1-01.01"
	var evidence string
	if mode == "silent" {
		evidence = expectScenarioGap(t, r, rule, id, "unobservable")
	} else {
		expectRule(t, r, rule, id, "pass")
		for _, f := range r.Findings {
			if f.Rule == rule && f.Scenario == id {
				evidence = strings.Join(f.Evidence, " ")
			}
		}
	}
	// The upstream timer and local observation can finish in either order.
	_, summary, ok := strings.Cut(evidence, "Autobahn client ")
	var result struct{ ID, Behavior string }
	if !ok || json.Unmarshal([]byte(summary), &result) != nil || result.ID != id || result.Behavior == "" {
		t.Errorf("missing upstream result for %s: %s", id, evidence)
	}
}

func delayedRejection(t *testing.T, mode string) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, q *http.Request) {
		c, _, _, err := ws.UpgradeHTTP(q, w)
		if err != nil {
			return
		}
		defer closeFixture(t, c)
		data, op, err := wsutil.ReadClientData(c)
		if err == nil {
			_ = wsutil.WriteServerMessage(c, op, data)
			echoMessages(c)
			return
		}
		if !errors.Is(err, wsutil.ErrInvalidUTF8) {
			return
		}
		if mode == "silent" {
			waitForClientClose(t, c)
			return
		}
		time.Sleep(1400 * time.Millisecond)
		_ = ws.WriteFrame(c, ws.NewCloseFrame(ws.NewCloseFrameBody(1007, "")))
		for {
			f, ok := readFixtureFrame(c)
			if !ok || f.Header.OpCode == ws.OpClose {
				return
			}
		}
	}
}

func TestInvalidAutobahnReport(t *testing.T) {
	for _, field := range []string{"role", "behavior", "close"} {
		t.Run(field, func(t *testing.T) {
			t.Setenv("RFC_TESTS_BAD_REPORT", field)
			r := runDisconnectedClient(t)
			expectCoverageGap(t, r, "Autobahn 6.3.1", "blocked")
		})
	}
}

func TestAutobahnExitPreservesReports(t *testing.T) {
	t.Setenv("RFC_TESTS_BAD_REPORT", "exit")
	r := runDisconnectedClient(t)
	checkFailedCases(t, r)
	for _, g := range r.Gaps {
		if g.Rule == "Autobahn" && g.State == "blocked" && strings.Contains(g.Reason, "exit status") {
			return
		}
	}
	t.Error("no process failure recorded")
}

func TestMalformedClientFragment(t *testing.T) {
	t.Setenv("RFC_TESTS_BAD_REPORT", "fragment")
	r := runDisconnectedClient(t)
	expectScenarioGap(t, r, "Autobahn", "6.2.3", "blocked")
	for _, f := range r.Findings {
		if f.Rule == "R6455-5.4-01.02" && f.Scenario == "6.2.3" {
			t.Error("attributed a malformed client fragment to the server")
		}
	}
}

func TestBlockedAutobahnEvidence(t *testing.T) {
	t.Setenv("RFC_TESTS_BAD_REPORT", "blocked")
	r := runDisconnectedClient(t)
	reason := expectScenarioGap(t, r, "Autobahn", "6.2.3", "blocked")
	if !strings.Contains(reason, `"Behavior":"OK"`) || !strings.Contains(reason, `"BehaviorClose":"FAILED"`) {
		t.Fatalf("missing case report: %s", reason)
	}
}

func TestOptionalAutobahnFlags(t *testing.T) {
	t.Setenv("RFC_TESTS_BAD_REPORT", "flags")
	r := runDisconnectedClient(t)
	for _, f := range r.Findings {
		if f.Scenario == "6.3.1" && f.Rule == "R6455-8.1-01.01" {
			evidence := strings.Join(f.Evidence, " ")
			if strings.Contains(evidence, `"WasClean":false`) || !strings.Contains(evidence, `"FailedByMe":false`) {
				t.Fatalf("unexpected case flags: %s", evidence)
			}
			return
		}
	}
	t.Fatal("missing invalid echo finding")
}
