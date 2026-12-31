package proxy

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
)

// peekedConn replays already-peeked bytes before reading from the underlying net.Conn.
type peekedConn struct {
	net.Conn
	reader io.Reader
}

func (p *peekedConn) Read(b []byte) (int, error) {
	return p.reader.Read(b)
}

// PeekClientHelloSNI peeks at the initial TLS ClientHello on conn without
// consuming it from the returned replayable net.Conn.
// Supports large TLS 1.3 ClientHellos (e.g. X25519MLKEM768 post-quantum key shares)
// that may span multiple TLS handshake records up to 64 KB.
func PeekClientHelloSNI(conn net.Conn) (string, net.Conn, error) {
	br := bufio.NewReaderSize(conn, 32*1024)
	var rawBuf bytes.Buffer
	var handshakeBuf bytes.Buffer

	const maxRecords = 8
	const maxTotalBytes = 64 * 1024

	var expectedHandshakeLen int
	for range maxRecords {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(br, hdr); err != nil {
			return "", &peekedConn{Conn: conn, reader: io.MultiReader(bytes.NewReader(rawBuf.Bytes()), br)}, err
		}
		rawBuf.Write(hdr)

		// TLS Handshake record type = 0x16
		if hdr[0] != 0x16 {
			return "", &peekedConn{Conn: conn, reader: io.MultiReader(bytes.NewReader(rawBuf.Bytes()), br)}, errors.New("not a TLS handshake record")
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen <= 0 || recLen > 16384 || rawBuf.Len()+recLen > maxTotalBytes {
			return "", &peekedConn{Conn: conn, reader: io.MultiReader(bytes.NewReader(rawBuf.Bytes()), br)}, errors.New("invalid TLS record length")
		}

		payload := make([]byte, recLen)
		if _, err := io.ReadFull(br, payload); err != nil {
			rawBuf.Write(payload)
			return "", &peekedConn{Conn: conn, reader: io.MultiReader(bytes.NewReader(rawBuf.Bytes()), br)}, err
		}
		rawBuf.Write(payload)
		handshakeBuf.Write(payload)

		hs := handshakeBuf.Bytes()
		if len(hs) >= 4 && expectedHandshakeLen == 0 {
			if hs[0] != 0x01 { // ClientHello
				break
			}
			expectedHandshakeLen = 4 + (int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3]))
		}
		if expectedHandshakeLen > 0 && len(hs) >= expectedHandshakeLen {
			break
		}
	}

	sni := parseSNIFromRecord(handshakeBuf.Bytes())
	replay := &peekedConn{
		Conn:   conn,
		reader: io.MultiReader(bytes.NewReader(rawBuf.Bytes()), br),
	}
	return sni, replay, nil
}

func parseSNIFromRecord(payload []byte) string {
	// Handshake header: type(1)=0x01 ClientHello, length(3)
	if len(payload) < 42 || payload[0] != 0x01 {
		return ""
	}
	pos := 4 + 2 + 32 // handshake hdr + client_version(2) + random(32)
	if pos >= len(payload) {
		return ""
	}
	sessLen := int(payload[pos])
	pos += 1 + sessLen
	if pos+2 > len(payload) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(payload[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(payload) {
		return ""
	}
	compLen := int(payload[pos])
	pos += 1 + compLen
	if pos+2 > len(payload) {
		return ""
	}
	extLen := int(binary.BigEndian.Uint16(payload[pos : pos+2]))
	pos += 2
	end := min(pos+extLen, len(payload))

	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(payload[pos : pos+2])
		eLen := int(binary.BigEndian.Uint16(payload[pos+2 : pos+4]))
		pos += 4
		if pos+eLen > end {
			return ""
		}
		if extType == 0x0000 { // server_name extension
			ext := payload[pos : pos+eLen]
			if len(ext) < 5 {
				return ""
			}
			listLen := int(binary.BigEndian.Uint16(ext[0:2]))
			p := 2
			listEnd := min(2+listLen, len(ext))
			for p+3 <= listEnd {
				nameType := ext[p]
				nameLen := int(binary.BigEndian.Uint16(ext[p+1 : p+3]))
				p += 3
				if p+nameLen > listEnd {
					return ""
				}
				if nameType == 0x00 { // host_name
					return string(ext[p : p+nameLen])
				}
				p += nameLen
			}
		}
		pos += eLen
	}
	return ""
}
