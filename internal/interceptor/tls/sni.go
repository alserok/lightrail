package tls

import "encoding/binary"

// parseClientHelloSNI extracts the first host_name value from a TLS
// ClientHello record. It returns false when the record is incomplete, is not a
// ClientHello, or carries no SNI.
func ParseClientHelloSNI(data []byte) (string, bool) {
	if len(data) < 9 || data[0] != 0x16 {
		return "", false
	}

	recordLen := int(binary.BigEndian.Uint16(data[3:5]))
	if recordLen <= 0 || len(data) < 5+recordLen {
		return "", false
	}

	handshake := data[5 : 5+recordLen]
	if len(handshake) < 4 || handshake[0] != 0x01 {
		return "", false
	}

	handshakeLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
	if len(handshake) < 4+handshakeLen {
		return "", false
	}
	body := handshake[4 : 4+handshakeLen]

	offset := 0
	if !advance(body, &offset, 2+32) { // legacy_version + random
		return "", false
	}

	sessionLen, ok := readUint8(body, &offset)
	if !ok || !advance(body, &offset, int(sessionLen)) {
		return "", false
	}

	cipherLen, ok := readUint16(body, &offset)
	if !ok || !advance(body, &offset, int(cipherLen)) {
		return "", false
	}

	compressionLen, ok := readUint8(body, &offset)
	if !ok || !advance(body, &offset, int(compressionLen)) {
		return "", false
	}

	if offset == len(body) {
		return "", false // no extensions
	}

	extensionsLen, ok := readUint16(body, &offset)
	if !ok || offset+int(extensionsLen) > len(body) {
		return "", false
	}
	extensionsEnd := offset + int(extensionsLen)

	for offset+4 <= extensionsEnd {
		extensionType, ok := readUint16(body, &offset)
		if !ok {
			return "", false
		}
		extensionLen, ok := readUint16(body, &offset)
		if !ok || offset+int(extensionLen) > extensionsEnd {
			return "", false
		}

		if extensionType == 0 {
			return parseServerName(body[offset : offset+int(extensionLen)])
		}
		offset += int(extensionLen)
	}

	return "", false
}

func parseServerName(data []byte) (string, bool) {
	if len(data) < 2 {
		return "", false
	}

	listLen := int(binary.BigEndian.Uint16(data[:2]))
	if 2+listLen > len(data) {
		return "", false
	}

	offset := 2
	end := 2 + listLen
	for offset+3 <= end {
		nameType := data[offset]
		nameLen := int(binary.BigEndian.Uint16(data[offset+1 : offset+3]))
		offset += 3

		if offset+nameLen > end {
			return "", false
		}
		if nameType == 0 && nameLen > 0 {
			return string(data[offset : offset+nameLen]), true
		}
		offset += nameLen
	}

	return "", false
}

func readUint8(data []byte, offset *int) (uint8, bool) {
	if *offset+1 > len(data) {
		return 0, false
	}
	value := data[*offset]
	*offset = *offset + 1
	return value, true
}

func readUint16(data []byte, offset *int) (uint16, bool) {
	if *offset+2 > len(data) {
		return 0, false
	}
	value := binary.BigEndian.Uint16(data[*offset : *offset+2])
	*offset += 2
	return value, true
}

func advance(data []byte, offset *int, n int) bool {
	if n < 0 || *offset+n > len(data) {
		return false
	}
	*offset += n
	return true
}
