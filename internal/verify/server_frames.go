package verify

import (
	"errors"
	"fmt"

	"golang.org/x/net/http2"
)

// RFC 9113 sections 4 and 6. Keep the decoded frame header if the
// reader rejects the payload before returning a frame.
type serverFrames2 struct {
	connectSetting                                 *uint32
	connectEnabled, connectRevoked, priorityUpdate bool
	idleReset                                      uint32
	pushSetting, sizeSetting, windowSetting        *uint32
	serverPush                                     bool
	earlyEnd, unfinishedTrailers, afterEnd         bool
	faults                                         []frameFault2
}
type frameFault2 struct{ rule, detail string }

func (s *serverFrames2) fault(rule, detail string) {
	s.faults = append(s.faults, frameFault2{rule, detail})
}

func (s serverFrames2) observedServerFrames2() bool {
	return s.priorityUpdate || s.connectSetting != nil || s.idleReset != 0 || s.serverPush || len(s.faults) > 0 || s.pushSetting != nil || s.sizeSetting != nil || s.windowSetting != nil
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
	// RFC 9113 section 6.5.2. The SETTINGS payload is inspected
	// before parsing, including the initial window that caused rejection.
	if h.Type == http2.FrameSettings && code == http2.ErrCodeFlowControl {
		return
	}
	detail := fmt.Sprintf("%s on stream %d, length %d, %s", h.Type, h.StreamID, h.Length, code)
	if h.Type == http2.FrameWindowUpdate && code == http2.ErrCodeProtocol {
		s.fault("R9113-6.9-03.01", detail+": zero increment")
		return
	}
	s.fault("R9113-6-01.01", detail)
}

// RFC 9113 sections 5.1 and 6. Only one stream is open on a file
// exchange. PRIORITY can name an idle stream and extensions are ignored.
func wrongStream2(h http2.FrameHeader, streamID uint32) bool {
	switch h.Type {
	case http2.FrameSettings, http2.FramePing, http2.FrameGoAway:
		return h.StreamID != 0
	case http2.FrameData, http2.FrameHeaders, http2.FramePushPromise:
		return h.StreamID != streamID
	case http2.FramePriority, http2.FrameRSTStream:
		return h.StreamID == 0
	case http2.FrameWindowUpdate:
		return h.StreamID > streamID
	}
	return false
}

// RFC 9113 sections 5.1, 6.5 and 6.7. Stream and length are independent.
func (s *serverFrames2) checkHeader(h http2.FrameHeader, streamID uint32) error {
	detail := fmt.Sprintf("%s on stream %d, length %d", h.Type, h.StreamID, h.Length)
	// RFC 9218 section 7.1.
	if h.Type == 0x10 {
		s.priorityUpdate = true
	}
	if h.Type == http2.FramePushPromise {
		s.serverPush = true
	}
	if wrongStream2(h, streamID) {
		s.fault("R9113-5.1-04.01", detail)
	}
	switch h.Type {
	case http2.FramePing:
		if h.Length != 8 {
			s.fault("R9113-6.7-04.01", detail)
		}
	case http2.FrameSettings:
		if h.Length%6 != 0 || h.Flags.Has(http2.FlagSettingsAck) && h.Length != 0 {
			s.fault("R9113-6.5-02.01", detail)
		}
	}
	if h.Length < requiredPayload2(h) {
		s.fault("R9113-6-01.01", detail)
	}
	if len(s.faults) > 0 {
		return errors.New(detail)
	}
	return nil
}

// RFC 9113 sections 6.1, 6.2 and 6.6. A declared length too small
// for the required fields is distinct from a truncated read.
func requiredPayload2(h http2.FrameHeader) uint32 {
	var size uint32
	switch h.Type {
	case http2.FramePushPromise:
		size = 4
	case http2.FrameHeaders:
		if h.Flags.Has(http2.FlagHeadersPriority) {
			size = 5
		}
	case http2.FrameData:
	default:
		return 0
	}
	if h.Flags.Has(http2.FlagDataPadded) {
		size++
	}
	return size
}
