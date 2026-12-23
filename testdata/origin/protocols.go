package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"github.com/quic-go/quic-go/http3"
)

// The private key never leaves this process. The validator mounts the
// disposable fixture's public certificate read-only as a trust anchor.
func startTLS(handler http.Handler) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"app.example.test"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	if err = os.WriteFile("/trust/fixture-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
		log.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	tcp, err := net.Listen("tcp", ":8443")
	if err != nil {
		log.Fatal(err)
	}
	udp, err := net.ListenPacket("udp", ":8443")
	if err != nil {
		log.Fatal(err)
	}
	h2 := &http.Server{TLSConfig: cfg.Clone(), Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	h3 := &http3.Server{TLSConfig: cfg.Clone(), Handler: handler}
	go func() { log.Fatal(h2.ServeTLS(tcp, "", "")) }()
	go func() { log.Fatal(h3.Serve(udp)) }()
}

type stream struct {
	io.Reader
	http.ResponseWriter
}

func (s stream) Write(b []byte) (int, error) {
	n, err := s.ResponseWriter.Write(b)
	s.ResponseWriter.(http.Flusher).Flush()
	return n, err
}

const webSocketVersion = "Sec-WebSocket-Version"

func upgradeWebSocket(w http.ResponseWriter, q *http.Request) {
	// RFC 9110 section 15.5.22 and RFC 6455 section 4.2.2. The default
	// upgrader advertises the version but omits Upgrade on 426.
	if version := q.Header.Get(webSocketVersion); version != "" && version != "13" {
		w.Header().Set("Connection", "Upgrade")
		w.Header().Set("Upgrade", "websocket")
		w.Header().Set(webSocketVersion, "13")
		w.WriteHeader(http.StatusUpgradeRequired)
		return
	}
	c, _, _, err := ws.UpgradeHTTP(q, w)
	if err != nil {
		return
	}
	defer closeFixture(c)
	if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return
	}
	// RFC 6455 section 5.5.3 permits an unsolicited heartbeat.
	if ws.WriteFrame(c, ws.NewPongFrame([]byte("ready"))) != nil {
		return
	}
	echoSocket(c)
	if tcp, ok := c.(*net.TCPConn); ok {
		if err := tcp.CloseWrite(); err == nil {
			// Wait for the peer to close or for the deadline.
			_, _ = io.Copy(io.Discard, tcp)
		}
	}
}

func websocket(w http.ResponseWriter, q *http.Request) {
	if q.ProtoMajor == 1 {
		upgradeWebSocket(w, q)
		return
	}
	if q.Method != "CONNECT" || q.Header.Get(webSocketVersion) != "13" || (q.Proto != "websocket" && q.Header.Get(":protocol") != "websocket") {
		w.WriteHeader(400)
		return
	}
	w.WriteHeader(200)
	w.(http.Flusher).Flush()
	// Exercise unsolicited messages on both extended CONNECT carriers.
	// The HTTP/1.1 fixture remains the control without greetings.
	greetAndEcho(stream{q.Body, w})
}

func greetAndEcho(rw io.ReadWriter) {
	for range 2 {
		if wsutil.WriteServerText(rw, []byte("welcome")) != nil {
			return
		}
	}
	echoSocket(rw)
}
func echoSocket(rw io.ReadWriter) {
	for {
		data, op, err := wsutil.ReadClientData(rw)
		if err != nil {
			if errors.Is(err, wsutil.ErrInvalidUTF8) {
				if err := ws.WriteFrame(rw, ws.NewCloseFrame(ws.NewCloseFrameBody(ws.StatusInvalidFramePayloadData, ""))); err != nil {
					log.Printf("writing close frame: %v", err)
				}
			}
			return
		}
		if wsutil.WriteServerMessage(rw, op, data) != nil {
			return
		}
	}
}
