package dnspolicy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

const (
	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	TypeCNAME uint16 = 5
	TypeSOA   uint16 = 6
	TypePTR   uint16 = 12
	TypeMX    uint16 = 15
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28
	TypeSRV   uint16 = 33
	TypeANY   uint16 = 255
)

// Question is one DNS question section entry.
type Question struct {
	Name  string
	Type  uint16
	Class uint16
}

// Request is the parsed header/question portion of a DNS message.
type Request struct {
	ID          uint16
	Flags       uint16
	Questions   []Question
	QuestionEnd int
}

// ParseRequest parses the header and question section of a DNS message.
func ParseRequest(msg []byte) (*Request, error) {
	if len(msg) < 12 {
		return nil, errors.New("DNS message shorter than 12-byte header")
	}
	req := &Request{
		ID:    binary.BigEndian.Uint16(msg[0:2]),
		Flags: binary.BigEndian.Uint16(msg[2:4]),
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	offset := 12
	for i := 0; i < qd; i++ {
		name, next, err := readName(msg, offset)
		if err != nil {
			return nil, fmt.Errorf("parse DNS question %d name: %w", i, err)
		}
		if next+4 > len(msg) {
			return nil, errors.New("truncated DNS question")
		}
		req.Questions = append(req.Questions, Question{
			Name:  name,
			Type:  binary.BigEndian.Uint16(msg[next : next+2]),
			Class: binary.BigEndian.Uint16(msg[next+2 : next+4]),
		})
		offset = next + 4
	}
	req.QuestionEnd = offset
	return req, nil
}

// ParseAnswerAddresses extracts A/AAAA answer addresses from a DNS response.
func ParseAnswerAddresses(msg []byte) ([]netip.Addr, error) {
	req, err := ParseRequest(msg)
	if err != nil {
		return nil, err
	}

	if len(msg) < 12 {
		return nil, errors.New("truncated DNS header")
	}

	an := int(binary.BigEndian.Uint16(msg[6:8]))
	offset := req.QuestionEnd

	var out []netip.Addr
	for i := 0; i < an; i++ {
		_, next, err := readName(msg, offset)
		if err != nil {
			return nil, fmt.Errorf("parse DNS answer %d name: %w", i, err)
		}

		if next+10 > len(msg) {
			return nil, errors.New("truncated DNS answer record")
		}

		typ := binary.BigEndian.Uint16(msg[next : next+2])
		class := binary.BigEndian.Uint16(msg[next+2 : next+4])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdata := next + 10

		if rdata+rdlen > len(msg) {
			return nil, errors.New("truncated DNS answer rdata")
		}

		if class == 1 {
			switch typ {
			case TypeA:
				if rdlen != 4 {
					return nil, errors.New("invalid A record length")
				}
				addr, ok := netip.AddrFromSlice(msg[rdata : rdata+4])
				if ok {
					out = append(out, addr)
				}
			case TypeAAAA:
				if rdlen != 16 {
					return nil, errors.New("invalid AAAA record length")
				}
				addr, ok := netip.AddrFromSlice(msg[rdata : rdata+16])
				if ok {
					out = append(out, addr)
				}
			}
		}

		offset = rdata + rdlen
	}

	return out, nil
}

// ErrorResponse builds a minimal DNS error response for req.
func ErrorResponse(req *Request, rcode uint16) []byte {
	flags := uint16(0x8000) | (req.Flags & 0x0100) | (rcode & 0x000f)
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], req.ID)
	binary.BigEndian.PutUint16(msg[2:4], flags)
	binary.BigEndian.PutUint16(msg[4:6], uint16(len(req.Questions)))
	for _, q := range req.Questions {
		msg = appendName(msg, q.Name)
		msg = binary.BigEndian.AppendUint16(msg, q.Type)
		msg = binary.BigEndian.AppendUint16(msg, q.Class)
	}
	return msg
}

// readName decodes a (possibly compressed) DNS name beginning at offset. It
// returns the dotted name and the offset immediately after the name in the
// original stream.
func readName(msg []byte, offset int) (string, int, error) {
	if offset < 0 || offset >= len(msg) {
		return "", 0, errors.New("name offset out of range")
	}
	var labels []string
	next := -1
	jumps := 0
	for {
		if offset >= len(msg) {
			return "", 0, errors.New("truncated DNS name")
		}
		length := int(msg[offset])
		if length == 0 {
			if next < 0 {
				next = offset + 1
			}
			break
		}
		if length&0xc0 == 0xc0 {
			if offset+1 >= len(msg) {
				return "", 0, errors.New("truncated DNS compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[offset:offset+2]) & 0x3fff)
			if next < 0 {
				next = offset + 2
			}
			jumps++
			if jumps > 16 || ptr >= len(msg) {
				return "", 0, errors.New("invalid DNS compression pointer")
			}
			offset = ptr
			continue
		}
		if length > 63 || offset+1+length > len(msg) {
			return "", 0, errors.New("invalid DNS label")
		}
		labels = append(labels, strings.ToLower(string(msg[offset+1:offset+1+length])))
		offset += 1 + length
		if len(labels) > 128 {
			return "", 0, errors.New("too many DNS labels")
		}
	}
	return strings.Join(labels, "."), next, nil
}

func appendName(msg []byte, name string) []byte {
	name = strings.TrimSuffix(strings.TrimSpace(strings.ToLower(name)), ".")
	if name != "" {
		for _, label := range strings.Split(name, ".") {
			if len(label) > 63 {
				label = label[:63]
			}
			msg = append(msg, byte(len(label)))
			msg = append(msg, label...)
		}
	}
	return append(msg, 0)
}
