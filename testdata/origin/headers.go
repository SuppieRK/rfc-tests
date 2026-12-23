package main

import (
	"io"
	"mime/multipart"
	"net/http"
	"regexp"
	"strings"
)

func headerRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /upload", upload)
	mux.HandleFunc("GET /cookie", func(w http.ResponseWriter, q *http.Request) { writeText(w, q.Header.Get("Cookie")) })
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("WWW-Authenticate", `Basic realm="example", charset="UTF-8"`)
		w.WriteHeader(http.StatusUnauthorized)
	})
	mux.HandleFunc("GET /moved", func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Location", "/static/file")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("GET /down", func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	mux.HandleFunc("GET /headers", exampleHeaders)
}

func exampleHeaders(w http.ResponseWriter, q *http.Request) {
	h := w.Header()
	if q.TLS != nil {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
	h.Set("Content-Disposition", `inline; filename*=UTF-8''sample.txt`)
	h.Set("Link", `</static/file>; rel="next prev"`)
	h.Set("Alt-Svc", "clear")
	h.Set("Deprecation", "@1688169599")
	h.Set("Sunset", "Sat, 01 Jan 2050 00:00:00 GMT")
	h.Set("Priority", "u=3, i")
	h.Set("Cache-Status", "ExampleCache; hit")
	h.Set("Accept-Patch", "application/merge-patch+json")
	h.Set("Preference-Applied", "return=representation")
	h.Set("Set-Cookie", "example=yes; Path=/")
	h.Set("Content-Digest", "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:")
	h.Set("Repr-Digest", h.Get("Content-Digest"))
	w.WriteHeader(http.StatusOK)
}

// RFC 9110 sections 5.6.4 and 5.6.6. Consume whole quoted strings so
// a semicolon in a parameter cannot introduce a second boundary.
var formParam = regexp.MustCompile(`^;[ \t]*([^=; \t]+)=("(?:[^"\\]|\\.)*"|[^; \t]+)`)
var pair = regexp.MustCompile(`\\(.)`)

func formBoundary(media string) string {
	kind, params, _ := strings.Cut(media, ";")
	if !strings.EqualFold(strings.TrimSpace(kind), "multipart/form-data") {
		return ""
	}
	var boundary string
	for rest := ";" + params; rest != ""; {
		if strings.HasPrefix(strings.TrimSpace(rest[1:]), ";") {
			rest = strings.TrimSpace(rest[1:])
			continue
		}
		match := formParam.FindStringSubmatch(rest)
		if match == nil {
			return ""
		}
		if strings.EqualFold(match[1], "boundary") {
			if boundary != "" {
				return ""
			}
			boundary = pair.ReplaceAllString(strings.Trim(match[2], "\""), "$1")
		}
		rest = strings.TrimSpace(rest[len(match[0]):])
	}
	return boundary
}

// RFC 7578 section 4.2. Select by part name and return bytes without storing files.
func upload(w http.ResponseWriter, q *http.Request) {
	boundary := formBoundary(q.Header.Get("Content-Type"))
	if boundary == "" || len(boundary) > 70 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	reader := multipart.NewReader(http.MaxBytesReader(w, q.Body, 16<<10), boundary)
	for {
		part, err := reader.NextRawPart()
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if part.FormName() != "file" {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(part, 4097))
		if err != nil || len(data) > 4096 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		writeText(w, string(data))
		return
	}
}

// RFC 9110 sections 5.3 and 13.1. Combine entity-tag lists in wire order.
// A date condition with multiple values must be ignored.
func normalizeConditions(h http.Header) {
	for _, name := range []string{"If-Match", "If-None-Match"} {
		if fields := h.Values(name); len(fields) > 1 {
			h.Set(name, strings.Join(fields, ", "))
		}
	}
	for _, name := range []string{"If-Modified-Since", "If-Unmodified-Since"} {
		if len(h.Values(name)) > 1 {
			h.Del(name)
		}
	}
}

// RFC 9110 section 14.1.2. A decimal beyond int64 cannot be a byte
// position in a local file. Preserve its ordering for ServeFile.
var decimalRange = regexp.MustCompile(`[0-9]+`)

func boundedRanges(value string) string {
	return decimalRange.ReplaceAllStringFunc(value, func(s string) string {
		s = strings.TrimLeft(s, "0")
		if s == "" {
			return "0"
		}
		const limit = "9223372036854775807"
		if len(s) > len(limit) || len(s) == len(limit) && s > limit {
			return limit
		}
		return s
	})
}
