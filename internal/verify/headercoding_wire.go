package verify

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"

	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// RFC 7541 section 5 and RFC 9204 section 4.1 use the same integer
// continuation and Huffman coding. Only the name prefix differs in QPACK.
func codedString(dst []byte, value string, qname, huffman bool) []byte {
	mask, flag := byte(127), byte(0)
	if qname {
		mask, flag = 7, 0x20
	}
	raw := []byte(value)
	if huffman {
		flag |= mask + 1
		raw = hpack.AppendHuffmanString(nil, value)
	}
	if len(raw) < int(mask) {
		dst = append(dst, flag|byte(len(raw)))
	} else {
		dst = binary.AppendUvarint(append(dst, flag|mask), uint64(len(raw)-int(mask)))
	}
	return append(dst, raw...)
}

// RFC 9204 section 4.5 and Appendix A. The
// static table has the conditional field's name, but no entity tags.
func writeCoded3(w io.Writer, r streamRequest) error {
	block := []byte{0, 0}
	if r.coding == dynamicQPACK {
		block[0] = 2
	} // Required Insert Count 1, Delta Base 0.
	for _, v := range r.fields {
		if v.name == ifNoneMatch && r.coding == dynamicQPACK {
			block = append(block, 0x80)
			continue
		}
		if v.name == ":method" && r.coding == "qpack-static" {
			block = append(block, 0xc0|17) // :method GET
			continue
		}
		huffman := v.name == ifNoneMatch && r.coding == "qpack-huffman"
		if v.name == ifNoneMatch && r.coding == "qpack-name" {
			block = append(block, 0x50|9) // if-none-match
		} else {
			block = codedString(block, v.name, true, huffman)
		}
		block = codedString(block, v.value, false, huffman)
	}
	header := quicvarint.Append([]byte{1}, uint64(len(block)))
	_, err := w.Write(append(header, block...))
	return err
}

// RFC 7541 section 6. Only the conditional tag is eligible for insertion.
// With the static table occupying indexes 1 to 61 its new index is 62.
func hpackBlock(r streamRequest, indexed bool) []byte {
	var block []byte
	if r.coding == "hpack-zero" {
		block = append(block, 0x20)
	}
	for _, v := range r.fields {
		flag := byte(0)
		huffman := false
		if v.name == ifNoneMatch {
			if indexed {
				block = append(block, 0x80|62)
				continue
			}
			switch r.coding {
			case "hpack-incremental", dynamicHPACK, repeatLiteral:
				flag = 0x40
			case "hpack-never":
				flag = 0x10
			case "hpack-huffman":
				huffman = true
			}
		}
		block = codedString(append(block, flag), v.name, false, huffman)
		block = codedString(block, v.value, false, huffman)
	}
	return block
}

func writeCoded2(f *http2.Framer, r streamRequest, id uint32) error {
	block := hpackBlock(r, id == 3 && r.coding == dynamicHPACK)
	if len(block) > 16384-9 {
		return errors.New("field block exceeds the initial maximum frame size")
	}
	p := http2.HeadersFrameParam{StreamID: id, EndStream: true, EndHeaders: true, BlockFragment: block}
	switch r.coding {
	case "hpack-padded-priority":
		p.PadLength = 4
		p.Priority = http2.PriorityParam{Weight: 15}
	case "hpack-continuation":
		// The last field is the quoted entity tag, always at least two octets.
		p.EndHeaders = false
		p.BlockFragment = block[:len(block)/2]
		if err := f.WriteHeaders(p); err != nil {
			return err
		}
		if err := f.WriteContinuation(id, false, block[len(block)/2:len(block)-1]); err != nil {
			return err
		}
		return f.WriteContinuation(id, true, block[len(block)-1:])
	}
	return f.WriteHeaders(p)
}

var errNoDynamicHPACK = errors.New("the first conditional request did not establish a reusable dynamic index")

func codedExchange2(f *http2.Framer, input *bufio.Reader, d *hpack.Decoder, r streamRequest) (exchange, error) {
	x := response2{protocol: protocolHTTP2, input: input, frames: f, decoder: d, limit: r.limit, tableSize: 4096, sent: true}
	x.request.StreamID = 1
	if err := writeCoded2(f, r, 1); err != nil {
		return exchange{}, err
	}
	err := x.read()
	if r.coding != dynamicHPACK && r.coding != repeatLiteral {
		return x.exchange, err
	}
	if r.first != nil {
		x.bodyComplete = err == nil && x.streamFIN && len(x.data) <= r.limit
		r.first(x.exchange, err)
	}
	if err != nil || x.status != 304 || x.tableSize < 4096 || len(r.fields[len(r.fields)-1].value)+len(ifNoneMatch)+32 > 4096 {
		if err != nil && x.status == 0 && x.peerError == "" {
			return exchange{}, err
		}
		return exchange{}, errNoDynamicHPACK
	}
	if err := writeCoded2(f, r, 3); err != nil {
		return exchange{}, err
	}
	// Keep the response decoder and frame budget across both streams.
	x.exchange = exchange{protocol: protocolHTTP2, firstFrame: x.firstFrame, ack: x.ack, serverFrames2: x.serverFrames2}
	x.request.StreamID = 3
	err = x.read()
	return x.exchange, err
}
