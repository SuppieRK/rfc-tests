package verify

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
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
		c, _, _, err := ws.Dial(context.Background(), cases.Servers[0].URL)
		if err != nil {
			return err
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
		data, _ := readFixtureMessage(c)
		if string(data) != invalidText {
			return
		}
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
	}))
	defer srv.Close()
	r := evaluate(t, protocolTarget(t, srv, "websocket", "HTTP/1.1"), Options{})
	expectRule(t, r, "R6455-8.1-01.01", "6.3.1", "fail")
	expectScenarioGap(t, r, "Autobahn", "6.3.1", "blocked")
}
