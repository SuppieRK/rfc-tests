// Public fixture for the two-container smoke test.
package main

import (
	"bufio"
	"io"
	"log"
	"net/http"
	"os"
	"time"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "health" {
		c := http.Client{Timeout: time.Second}
		r, err := c.Get("http://127.0.0.1:8080/static/file")
		if err != nil || r.StatusCode != 200 {
			os.Exit(1)
		}
		r.Body.Close()
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /static/file", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"demo-1"`)
		http.ServeFile(w, r, "/static/file")
	})
	echo := func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Write(body)
	}
	mux.HandleFunc("POST /echo", echo)
	mux.HandleFunc("OPTIONS /echo", echo)
	mux.HandleFunc("POST /message", func(w http.ResponseWriter, r *http.Request) {
		in := bufio.NewReader(http.MaxBytesReader(w, r.Body, 4096))
		res, err := http.ReadResponse(in, nil)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer res.Body.Close()
		io.WriteString(w, res.Header.Get("X-Example"))
	})
	// A deterministic fixture for RFC 9112 section 9.5. No load is generated.
	mux.HandleFunc("GET /busy", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	mux.HandleFunc("GET /self", func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "app.example.test:8080", "other.example.test:8080":
			io.WriteString(w, "http://"+r.Host+r.URL.RequestURI())
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	mux.HandleFunc("GET /field", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.Header.Get("X-Example"))
	})
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		io.WriteString(w, "data: hello\n\n")
	})
	mux.HandleFunc("/websocket", websocket)
	startTLS(mux)
	srv := http.Server{Addr: ":8080", Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
