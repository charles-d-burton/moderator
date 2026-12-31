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

// PeekClientHelloSNI peeks at the initial TLS ClientHello record on conn without
// consuming it from the returned replayable net.Conn, extracting the SNI hostname.
func PeekClientHelloSNI(conn net.Conn) (string, net.Conn, error) {
	br := bufio.NewReaderSize(conn, 16*1024)
	header, err := br.Peek(5)
	if err != nil {
		return "", &peekedConn{Conn: conn, reader: br}, err
	}
	// TLS Handshake record type = 0x16
	if header[0] != 0x16 {
		return "", &peekedConn{Conn: conn, reader: br}, errors.New("not a TLS handshake record")
	}
	recordLen := int(binary.BigEndian.Uint16(header[3:5]))
	if recordLen <= 0 || recordLen > 16384 {
		return "", &peekedConn{Conn: conn, reader: br}, errors.New("invalid TLS record length")
	}

	raw := make([]byte, 5+recordLen)
	if _, err := io.ReadFull(br, raw); err != nil {
		return "", &peekedConn{Conn: conn, reader: io.MultiReader(bytes.NewReader(raw), br)}, err
	}

	sni := parseSNIFromRecord(raw[5:])
	replay := &peekedConn{
		Conn:   conn,
		reader: io.MultiReader(bytes.NewReader(raw), br),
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
	// Session ID
	sessLen := int(payload[pos])
	pos += 1 + sessLen
	if pos+2 > len(payload) {
		return ""
	}
	// Cipher suites
	csLen := int(binary.BigEndian.Uint16(payload[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(payload) {
		return ""
	}
	// Compression methods
	compLen := int(payload[pos])
	pos += 1 + compLen
	if pos+2 > len(payload) {
		return ""
	}
	// Extensions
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
