package verify

import (
	"errors"
	"fmt"

	"golang.org/x/net/http2"
)

// RFC 9113 sections 4 and 6. Keep the decoded frame header if the
// reader rejects the payload before returning a frame.
type serverFrames2 struct {
	pushSetting, sizeSetting, windowSetting *uint32
	serverPush                              bool
	faultRule, faultDetail                  string
}

func (s serverFrames2) observedServerFrames2() bool {
	return s.serverPush || s.faultRule != "" || s.pushSetting != nil || s.sizeSetting != nil || s.windowSetting != nil
}

func (s *serverFrames2) rejected(h http2.FrameHeader, err error) {
	conn, ok := errors.AsType[http2.ConnectionError](err)
	code := http2.ErrCode(conn)
	if !ok {
		stream, isStream := errors.AsType[http2.StreamError](err)
		if !isStream {
			return
		}
		code = stream.Code
	}
	s.faultRule, s.faultDetail = rejectionRule2(h, code)
}

// RFC 9113 sections 6.5, 6.7 and 6.9. Only a typed parser error
// establishes a violation. EOF and local timeouts are inconclusive.
func rejectionRule2(h http2.FrameHeader, code http2.ErrCode) (string, string) {
	detail := fmt.Sprintf("%s on stream %d, length %d, %s", h.Type, h.StreamID, h.Length, code)
	switch {
	case h.Type == http2.FrameSettings && code == http2.ErrCodeFlowControl:
		return "R9113-6.5.2-03.03", detail + ": initial window above 2³¹−1"
	case h.Type == http2.FrameSettings && code == http2.ErrCodeFrameSize:
		return "R9113-6.5-02.01", detail
	case h.Type == http2.FramePing && code == http2.ErrCodeFrameSize:
		return "R9113-6.7-04.01", detail
	case h.Type == http2.FrameWindowUpdate && code == http2.ErrCodeProtocol:
		return "R9113-6.9-03.01", detail + ": zero increment"
	}
	return "R9113-6-01.01", detail
}

// RFC 9113 sections 5.1 and 6. Only stream 1 is open on a file
// exchange. PRIORITY can name an idle stream and extensions are ignored.
func wrongStream2(h http2.FrameHeader) bool {
	switch h.Type {
	case http2.FrameSettings, http2.FramePing, http2.FrameGoAway:
		return h.StreamID != 0
	case http2.FrameData, http2.FrameHeaders, http2.FramePushPromise:
		return h.StreamID != 1
	case http2.FramePriority, http2.FrameRSTStream:
		return h.StreamID == 0
	case http2.FrameWindowUpdate:
		return h.StreamID > 1
	}
	return false
}
