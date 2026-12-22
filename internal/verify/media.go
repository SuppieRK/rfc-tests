package verify

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
)

// RFC 9112 section 10 and Appendix B. Embedded messages are data.
// Only inspect the known identity GET. Never send an enclosed request.
func (a audit) media(x observation) {
	media, params, err := mime.ParseMediaType(x.fields.Get("Content-Type"))
	if err != nil {
		return
	}
	encoding := strings.ToLower(x.fields.Get("Content-Transfer-Encoding"))
	if encoding == "" {
		encoding = "7bit"
	}
	allowed := encoding == "7bit" || encoding == "8bit" || encoding == "binary"
	if media == "message/http" {
		a.check("R9112-10.1-01.02", "7bit, 8bit or binary", encoding, allowed)
		if !allowed {
			return
		}
	}
	versions := x.fields.Values("MIME-Version")
	mhtml := media == "multipart/related" && strings.EqualFold(params["type"], "text/html") && params["boundary"] != ""
	if len(versions) == 0 && !mhtml && media != "message/http" && media != "application/http" {
		return
	}
	body, err := x.content(len(x.raw))
	if err != nil {
		return
	} // The fresh GET control must already have matched.
	if len(versions) > 0 {
		switch {
		case len(versions) != 1:
			a.check("R9112-B.1-01.02", "Single MIME version", fmt.Sprintf("%d fields", len(versions)), false)
		case versions[0] != "1.0":
			a.block("R9112-B.1-01.02", "Unrecognized MIME version or version comment")
		case allowed:
			a.check("R9112-B.1-01.02", "Single 1.0 declaration with conforming transfer line boundaries", fmt.Sprintf("%s, %d octets", encoding, len(body)), mimeLines(body, encoding))
		}
	}
	if mhtml && (encoding == "7bit" || encoding == "8bit") {
		a.check("R9112-B.6-01.01", "Apply MIME line boundaries within MHTML", fmt.Sprintf("%s HTML multipart, %d octets", encoding, len(body)), mimeLines(body, encoding))
	}
	if media != "message/http" && media != "application/http" {
		return
	}
	count, mixed, err := enclosed(body)
	if media == "application/http" {
		if err != nil {
			a.block("R9112-10.2-01.01", "Embedded HTTP boundary unavailable")
			return
		}
		a.check("R9112-10.2-01.01", "One or more requests or responses, never mixed", fmt.Sprintf("%d messages, mixed %t", count, mixed), count > 0 && !mixed)
		return
	}
	if err != nil {
		a.block("R9112-10.1-01.01", "Embedded HTTP boundary unavailable")
		return
	}
	valid := count == 1 && mimeLines(body, encoding)
	a.check("R9112-10.1-01.01", "One enclosed message within applicable MIME limits", fmt.Sprintf("%d messages, encoding %s", count, encoding), valid)
}

// RFC 2045 sections 2.7-2.9. Binary data has no line limit.
func mimeLines(data []byte, encoding string) bool {
	if encoding == "binary" {
		return true
	}
	if encoding == "7bit" {
		for _, b := range data {
			if b >= 128 {
				return false
			}
		}
	}

	for len(data) > 0 {
		line, rest, _ := bytes.Cut(data, []byte("\r\n"))
		if len(line) > 998 || bytes.ContainsAny(line, "\r\n\x00") {
			return false
		}
		data = rest
	}
	return true
}

// Use the standard decoders only for bounded, in-memory media. They
// accept folding, which message/http permits inside the representation.
func enclosed(data []byte) (int, bool, error) {
	reader := bufio.NewReader(bytes.NewReader(data))
	count := 0
	var firstResponse, mixed bool
	for {
		prefix, err := reader.Peek(5)
		if len(prefix) == 0 && err == io.EOF {
			return count, mixed, nil
		}
		if err != nil {
			return count, mixed, err
		}
		response := string(prefix) == "HTTP/"
		if count == 0 {
			firstResponse = response
		} else if response != firstResponse {
			mixed = true
		}
		var body io.ReadCloser
		if response {
			res, err := http.ReadResponse(reader, nil)
			if err != nil {
				return count, mixed, err
			}
			body = res.Body
		} else {
			req, err := http.ReadRequest(reader)
			if err != nil {
				return count, mixed, err
			}
			body = req.Body
		}
		_, err = io.Copy(io.Discard, body)
		body.Close()
		if err != nil {
			return count, mixed, err
		}
		count++
	}
}
