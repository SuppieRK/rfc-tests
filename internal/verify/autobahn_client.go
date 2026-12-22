package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/gobwas/ws"
)

// The upstream client speaks classic WebSocket. Keep its opening local.
// Go opens the actual target with the requested authority, SNI and carrier.
// Only the three fixed case messages can enter the selected stream.
type caseClient struct {
	listener *net.TCPListener
	cmd      *exec.Cmd
	cancel   context.CancelFunc
	dir      string
}

func startCases(ctx context.Context, timeout time.Duration) (*caseClient, error) {
	bin, err := exec.LookPath("wstest")
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "rfc-tests-")
	if err != nil {
		return nil, err
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, errors.Join(err, os.RemoveAll(dir))
	}
	ctx, cancel := context.WithTimeout(ctx, 4*timeout)
	spec := fmt.Sprintf(`{"outdir":"reports","servers":[{"agent":"origin","url":"ws://%s/"}],"cases":["6.2.3","6.3.1","6.3.2"],"exclude-cases":[],"exclude-agent-cases":{}}`, ln.Addr())
	cmd := exec.CommandContext(ctx, bin, "-m", "fuzzingclient", "-s", "cases.json")
	cmd.Dir = dir
	if err = os.WriteFile(filepath.Join(dir, "cases.json"), []byte(spec), 0600); err == nil {
		err = cmd.Start()
	}
	if err != nil {
		cancel()
		return nil, errors.Join(err, ln.Close(), os.RemoveAll(dir))
	}
	return &caseClient{ln, cmd, cancel, dir}, nil
}

func (client *caseClient) open(timeout time.Duration) (net.Conn, error) {
	if err := client.listener.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	conn, err := client.listener.AcceptTCP()
	if err != nil {
		return nil, err
	}
	if err = conn.SetDeadline(time.Now().Add(timeout)); err == nil {
		_, err = ws.Upgrade(conn)
	}
	if err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	return conn, nil
}

// Match each masked upstream fragment to the pinned case before writing it.
func caseFrame(peer io.Reader, dst io.Writer, op ws.OpCode, final bool, expected []byte) error {
	h, err := ws.ReadHeader(peer)
	if err != nil {
		return err
	}
	if !h.Masked || h.OpCode != op || h.Fin != final || h.Rsv != 0 || h.Length != int64(len(expected)) {
		return fmt.Errorf("unexpected Autobahn case frame (opcode %d, FIN %t, %d bytes)", h.OpCode, h.Fin, h.Length)
	}
	data := make([]byte, len(expected))
	if _, err = io.ReadFull(peer, data); err != nil {
		return err
	}
	ws.Cipher(data, h.Mask, 0)
	if !bytes.Equal(data, expected) {
		return errors.New("unexpected Autobahn case bytes")
	}
	ws.Cipher(data, h.Mask, 0)
	return ws.WriteFrame(dst, ws.Frame{Header: h, Payload: data})
}

func (client *caseClient) finish(r *Report, i int) {
	defer func() { _ = os.RemoveAll(client.dir) }()
	defer client.cancel()
	_ = client.listener.Close()
	if err := client.cmd.Wait(); err != nil {
		r.gap(i, "Autobahn", "blocked", "Autobahn client did not complete: "+err.Error())
		return
	}
	for _, tc := range autobahnCases {
		result, ok := client.caseReport(tc.id)
		if !ok {
			r.gap(i, "Autobahn "+tc.id, "blocked", "Autobahn case report missing or invalid")
			continue
		}
		// A stricter upstream close-code preference is supplemental evidence.
		// Only the directly observed RFC obligations determine violations.
		summary, _ := json.Marshal(result)
		for n, f := range r.Findings {
			if f.Scope == i && f.Case == tc.id && f.Scenario == tc.id {
				r.Findings[n].Evidence = append(f.Evidence, "Autobahn client "+string(summary))
			}
		}
		if result.Behavior != "OK" && result.Behavior != "NON-STRICT" && result.Behavior != "INFORMATIONAL" {
			r.gap(i, "Autobahn "+tc.id, "blocked", "Autobahn case requires review: "+string(summary))
		}
	}
}

type caseReport struct {
	ID, Agent, Behavior, BehaviorClose string
	IsServer, WasClean, FailedByMe     bool
	RemoteCloseCode                    *int
}

func (client *caseClient) caseReport(id string) (caseReport, bool) {
	name := "origin_case_" + strings.ReplaceAll(id, ".", "_") + ".json"
	data, err := os.ReadFile(filepath.Join(client.dir, "reports", name))
	var result caseReport
	if err != nil || json.Unmarshal(data, &result) != nil {
		return caseReport{}, false
	}
	return result, result.ID == id && result.Agent == "origin" && !result.IsServer && result.Behavior != "" && result.BehaviorClose != ""
}
