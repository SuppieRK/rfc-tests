// Public fixture for the two-container smoke test.
package main

import (
	"bufio"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "health" {
		c := http.Client{Timeout: time.Second}
		r, err := c.Get("http://127.0.0.1:8080/static/file")
		if err != nil || r.StatusCode != 200 {
			os.Exit(1)
		}
		if err := r.Body.Close(); err != nil {
			os.Exit(1)
		}
		return
	}
	handler := closeCoded(routes())
	startTLS(handler)
	srv := http.Server{Addr: ":8080", Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

// RFC 9112 section 6.1. The Go server keeps a connection open after a request
// with both framing fields and hides Content-Length from the handler. Close
// after every chunked or HTTP/1.0 request instead.
func closeCoded(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// net/http accepts some malformed authorities and empty absolute URI hosts.
		authority, err := url.Parse("//" + r.Host)
		if err != nil || authority.User != nil || authority.Path != "" || (r.URL.IsAbs() && r.URL.Host == "") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.ProtoMajor >= 2 && !validFieldSpacing(r.Header) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.ProtoMajor == 1 && (r.ProtoMinor == 0 || len(r.TransferEncoding) > 0) {
			w.Header().Set("Connection", "close")
		}
		next.ServeHTTP(w, r)
	})
}

func routes() *http.ServeMux {
	mux := http.NewServeMux()
	headerRoutes(mux)
	mux.HandleFunc("GET /static/file", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"demo-1"`)
		// RFC 9110 section 14.2. ServeFile otherwise applies ranges to
		// HEAD and responds 416 for units this origin does not implement.
		normalizeConditions(r.Header)
		unit, ranges, _ := strings.Cut(r.Header.Get("Range"), "=")
		if r.Method != http.MethodGet || !strings.EqualFold(unit, "bytes") {
			r.Header.Del("Range")
		} else {
			r.Header.Set("Range", "bytes="+boundedRanges(ranges))
		}
		http.ServeFile(w, r, "static/file")
	})
	echo := func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if _, err := w.Write(body); err != nil {
			log.Printf("writing echo: %v", err)
		}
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
		defer closeFixture(res.Body)
		writeText(w, res.Header.Get("X-Example"))
	})
	// A deterministic fixture for RFC 9112 section 9.5. No load is generated.
	mux.HandleFunc("GET /busy", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	mux.HandleFunc("GET /self", func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "app.example.test:8080", "other.example.test:8080":
			// This fixture reports the requested HTTP URI without fetching it.
			origin := url.URL{Scheme: "http", Host: r.Host}
			writeText(w, origin.String()+r.URL.RequestURI())
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	mux.HandleFunc("GET /field", func(w http.ResponseWriter, r *http.Request) {
		writeText(w, r.Header.Get("X-Example"))
	})
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		writeText(w, "data: hello\n\n")
	})
	mux.HandleFunc("/websocket", websocket)
	return mux
}

func writeText(w http.ResponseWriter, text string) {
	if _, err := io.WriteString(w, text); err != nil {
		log.Printf("writing response: %v", err)
	}
}

func closeFixture(c io.Closer) {
	if err := c.Close(); err != nil {
		log.Printf("closing fixture: %v", err)
	}
}

// RFC 9113 section 8.2.1 and RFC 9114 section 10.3. Go preserves this whitespace.
func validFieldSpacing(fields http.Header) bool {
	for _, values := range fields {
		for _, value := range values {
			if strings.Trim(value, " \t") != value {
				return false
			}
		}
	}
	return true
}
