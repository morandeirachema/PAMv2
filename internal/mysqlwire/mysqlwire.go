// Package mysqlwire is the MySQL client/server protocol (PAMv2's Phase 29), as
// much of it as PAMv2 speaks: packets, the HandshakeV10 a server sends and the
// HandshakeResponse41 a client answers, TLS by SSLRequest, the two password
// plugins (caching_sha2_password and mysql_native_password), OK, ERR and EOF,
// the commands a client sends, and the text protocol's result sets. It is
// hand-rolled, as the PostgreSQL and SQL Server gateways' protocols are, so the
// gateway can stand on both sides of a connection and read every statement.
//
// What it does not speak, it does not offer: compression, LOCAL INFILE, query
// attributes and the optional result-set metadata are never in the
// capabilities PAMv2 sends.
package mysqlwire

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

// Capability flags (the ones PAMv2 reads or sets).
const (
	ClientLongPassword               uint32 = 1 << 0
	ClientFoundRows                  uint32 = 1 << 1
	ClientLongFlag                   uint32 = 1 << 2
	ClientConnectWithDB              uint32 = 1 << 3
	ClientNoSchema                   uint32 = 1 << 4
	ClientCompress                   uint32 = 1 << 5
	ClientODBC                       uint32 = 1 << 6
	ClientLocalFiles                 uint32 = 1 << 7
	ClientIgnoreSpace                uint32 = 1 << 8
	ClientProtocol41                 uint32 = 1 << 9
	ClientInteractive                uint32 = 1 << 10
	ClientSSL                        uint32 = 1 << 11
	ClientIgnoreSIGPIPE              uint32 = 1 << 12
	ClientTransactions               uint32 = 1 << 13
	ClientReserved                   uint32 = 1 << 14
	ClientSecureConnection           uint32 = 1 << 15
	ClientMultiStatements            uint32 = 1 << 16
	ClientMultiResults               uint32 = 1 << 17
	ClientPSMultiResults             uint32 = 1 << 18
	ClientPluginAuth                 uint32 = 1 << 19
	ClientConnectAttrs               uint32 = 1 << 20
	ClientPluginAuthLenencClientData uint32 = 1 << 21
	ClientCanHandleExpiredPasswords  uint32 = 1 << 22
	ClientSessionTrack               uint32 = 1 << 23
	ClientDeprecateEOF               uint32 = 1 << 24
	ClientOptionalResultsetMetadata  uint32 = 1 << 25
	ClientZstdCompression            uint32 = 1 << 26
	ClientQueryAttributes            uint32 = 1 << 27
)

// Never is what PAMv2 never offers and never asks for: each changes the wire
// in a way the gateway does not read (compression, the query attributes that
// prefix a statement, optional metadata), or lets the server ask the client
// for a file of its disk (LOCAL INFILE).
const Never = ClientCompress | ClientLocalFiles | ClientZstdCompression | ClientQueryAttributes | ClientOptionalResultsetMetadata

// Format is the capabilities that change how a server's answers are framed:
// both legs of a brokered session must agree on each.
const Format = ClientProtocol41 | ClientDeprecateEOF | ClientSessionTrack | ClientMultiResults | ClientPSMultiResults

// Commands.
const (
	ComQuit             byte = 0x01
	ComInitDB           byte = 0x02
	ComQuery            byte = 0x03
	ComFieldList        byte = 0x04
	ComStatistics       byte = 0x09
	ComProcessInfo      byte = 0x0a
	ComProcessKill      byte = 0x0c
	ComDebug            byte = 0x0d
	ComPing             byte = 0x0e
	ComChangeUser       byte = 0x11
	ComBinlogDump       byte = 0x12
	ComRegisterSlave    byte = 0x15
	ComStmtPrepare      byte = 0x16
	ComStmtExecute      byte = 0x17
	ComStmtSendLongData byte = 0x18
	ComStmtClose        byte = 0x19
	ComStmtReset        byte = 0x1a
	ComSetOption        byte = 0x1b
	ComStmtFetch        byte = 0x1c
	ComBinlogDumpGTID   byte = 0x1e
	ComResetConnection  byte = 0x1f
	ComClone            byte = 0x20
)

// Plugin names.
const (
	CachingSHA2 = "caching_sha2_password"
	NativeSHA1  = "mysql_native_password"
)

// MaxPayload is the largest payload one packet carries; a longer one goes on
// in the packets after it.
const MaxPayload = 0xffffff

// Conn frames packets on a connection. Seq is the sequence number of the next
// packet to write; a read sets it to one after the packet read.
type Conn struct {
	rw  net.Conn
	br  *bufio.Reader
	Seq byte
	// Limit bounds a payload read, continuation packets included; 0 is 64 MiB.
	Limit int
}

// NewConn frames c.
func NewConn(c net.Conn) *Conn { return &Conn{rw: c, br: bufio.NewReaderSize(c, 16*1024)} }

// Net is the connection under the framing.
func (c *Conn) Net() net.Conn { return c.rw }

// Stream is the connection with what the framing already read in front of
// it: what a TLS handshake must start from. A peer that asks for TLS sends its
// hello right behind the request, and the framing's buffer may hold it.
func (c *Conn) Stream() net.Conn { return &buffered{Conn: c.rw, r: c.br} }

type buffered struct {
	net.Conn
	r *bufio.Reader
}

func (b *buffered) Read(p []byte) (int, error) { return b.r.Read(p) }

// ReadPacket reads one payload, joining the packets a long one spans.
func (c *Conn) ReadPacket() ([]byte, error) {
	limit := c.Limit
	if limit <= 0 {
		limit = 64 << 20
	}
	var out []byte
	for {
		var h [4]byte
		if _, err := io.ReadFull(c.br, h[:]); err != nil {
			return nil, err
		}
		n := int(uint32(h[0]) | uint32(h[1])<<8 | uint32(h[2])<<16)
		c.Seq = h[3] + 1
		if len(out)+n > limit {
			return nil, fmt.Errorf("mysqlwire: a packet of more than %d bytes", limit)
		}
		start := len(out)
		out = append(out, make([]byte, n)...)
		if _, err := io.ReadFull(c.br, out[start:]); err != nil {
			return nil, err
		}
		if n < MaxPayload {
			return out, nil
		}
	}
}

// ReadRaw reads one packet as it is on the wire, header included, and its
// payload, without joining: for a relay that passes packets on unchanged.
func (c *Conn) ReadRaw() (raw, payload []byte, err error) {
	var h [4]byte
	if _, err := io.ReadFull(c.br, h[:]); err != nil {
		return nil, nil, err
	}
	n := int(uint32(h[0]) | uint32(h[1])<<8 | uint32(h[2])<<16)
	raw = make([]byte, 4+n)
	copy(raw, h[:])
	if _, err := io.ReadFull(c.br, raw[4:]); err != nil {
		return nil, nil, err
	}
	c.Seq = h[3] + 1
	return raw, raw[4:], nil
}

// WritePacket writes payload under c.Seq, split as the protocol splits it,
// and advances c.Seq.
func (c *Conn) WritePacket(payload []byte) error {
	var buf bytes.Buffer
	for {
		n := len(payload)
		if n > MaxPayload {
			n = MaxPayload
		}
		buf.Write([]byte{byte(n), byte(n >> 8), byte(n >> 16), c.Seq})
		buf.Write(payload[:n])
		c.Seq++
		payload = payload[n:]
		if n < MaxPayload {
			break
		}
	}
	_, err := c.rw.Write(buf.Bytes())
	return err
}

// WriteRaw writes packets as read by ReadRaw.
func (c *Conn) WriteRaw(raw []byte) error {
	_, err := c.rw.Write(raw)
	return err
}

// --- integers and strings of the protocol ---

// PutLenenc appends n as a length-encoded integer.
func PutLenenc(b []byte, n uint64) []byte {
	switch {
	case n < 251:
		return append(b, byte(n))
	case n < 1<<16:
		return append(b, 0xfc, byte(n), byte(n>>8))
	case n < 1<<24:
		return append(b, 0xfd, byte(n), byte(n>>8), byte(n>>16))
	}
	b = append(b, 0xfe)
	return binary.LittleEndian.AppendUint64(b, n)
}

// PutLenencString appends s with its length-encoded length.
func PutLenencString(b []byte, s string) []byte { return append(PutLenenc(b, uint64(len(s))), s...) }

// Reader reads the fields of a payload; an error sticks.
type Reader struct {
	b   []byte
	err error
}

// NewReader reads b.
func NewReader(b []byte) *Reader { return &Reader{b: b} }

var errShort = errors.New("mysqlwire: a packet ended early")

// Err is the first error the reader met.
func (r *Reader) Err() error { return r.err }

// Rest is what is left.
func (r *Reader) Rest() []byte { return r.b }

// Bytes reads n bytes.
func (r *Reader) Bytes(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || len(r.b) < n {
		r.err = errShort
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

// Byte reads one byte.
func (r *Reader) Byte() byte {
	b := r.Bytes(1)
	if b == nil {
		return 0
	}
	return b[0]
}

// U16 reads a little-endian uint16.
func (r *Reader) U16() uint16 {
	b := r.Bytes(2)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint16(b)
}

// U32 reads a little-endian uint32.
func (r *Reader) U32() uint32 {
	b := r.Bytes(4)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint32(b)
}

// NulString reads a NUL-terminated string.
func (r *Reader) NulString() string {
	if r.err != nil {
		return ""
	}
	i := bytes.IndexByte(r.b, 0)
	if i < 0 {
		r.err = errShort
		return ""
	}
	s := string(r.b[:i])
	r.b = r.b[i+1:]
	return s
}

// Lenenc reads a length-encoded integer; null reports 0xFB, a NULL column.
func (r *Reader) Lenenc() (n uint64, null bool) {
	switch first := r.Byte(); {
	case r.err != nil:
		return 0, false
	case first < 0xfb:
		return uint64(first), false
	case first == 0xfb:
		return 0, true
	case first == 0xfc:
		return uint64(r.U16()), false
	case first == 0xfd:
		b := r.Bytes(3)
		if b == nil {
			return 0, false
		}
		return uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16, false
	case first == 0xfe:
		b := r.Bytes(8)
		if b == nil {
			return 0, false
		}
		return binary.LittleEndian.Uint64(b), false
	default:
		r.err = errors.New("mysqlwire: 0xff is no length")
		return 0, false
	}
}

// LenencString reads a length-encoded string; null reports a NULL.
func (r *Reader) LenencString() (s string, null bool) {
	n, null := r.Lenenc()
	if null || r.err != nil {
		return "", null
	}
	if n > uint64(len(r.b)) {
		r.err = errShort
		return "", false
	}
	return string(r.Bytes(int(n))), false
}

// --- OK, ERR, EOF ---

// ServerError is an ERR packet.
type ServerError struct {
	Code     uint16
	SQLState string
	Message  string
}

func (e *ServerError) Error() string {
	return fmt.Sprintf("mysql error %d (%s): %s", e.Code, e.SQLState, e.Message)
}

// IsErr reports an ERR packet.
func IsErr(p []byte) bool { return len(p) > 0 && p[0] == 0xff }

// IsOK reports an OK packet.
func IsOK(p []byte) bool { return len(p) >= 7 && p[0] == 0x00 }

// IsEOF reports an EOF packet, or the OK that stands in for one under
// CLIENT_DEPRECATE_EOF (0xFE, shorter than a row could be).
func IsEOF(p []byte) bool {
	return len(p) > 0 && p[0] == 0xfe && len(p) < MaxPayload && len(p) < 0xffffff
}

// ParseErr reads an ERR packet.
func ParseErr(p []byte) *ServerError {
	r := NewReader(p[1:])
	e := &ServerError{Code: r.U16()}
	if rest := r.Rest(); len(rest) >= 6 && rest[0] == '#' {
		e.SQLState = string(rest[1:6])
		r.Bytes(6)
	}
	e.Message = string(r.Rest())
	return e
}

// Err is an ERR packet's payload.
func Err(code uint16, sqlState, msg string) []byte {
	b := []byte{0xff, byte(code), byte(code >> 8), '#'}
	if len(sqlState) != 5 {
		sqlState = "HY000"
	}
	b = append(b, sqlState...)
	return append(b, msg...)
}

// OK is an OK packet's payload with no rows, no id and autocommit on.
func OK() []byte { return []byte{0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00} }

// OKStatus reads an OK (or a deprecating EOF) packet's server status flags.
func OKStatus(p []byte) uint16 {
	if len(p) > 0 && p[0] == 0xfe && len(p) == 5 {
		return binary.LittleEndian.Uint16(p[3:5]) // a classic EOF: warnings, then status
	}
	r := NewReader(p[1:])
	r.Lenenc()
	r.Lenenc()
	return r.U16()
}

// ServerMoreResultsExists is the status flag saying another result follows.
const ServerMoreResultsExists uint16 = 0x0008

// Frame is payload as packets on the wire, the first under seq, split as
// the protocol splits a long one: for a relay that writes from more than one
// goroutine and so keeps no sequence of its own.
func Frame(seq byte, payload []byte) []byte {
	var out []byte
	for {
		n := len(payload)
		if n > MaxPayload {
			n = MaxPayload
		}
		out = append(out, byte(n), byte(n>>8), byte(n>>16), seq)
		out = append(out, payload[:n]...)
		seq++
		payload = payload[n:]
		if n < MaxPayload {
			return out
		}
	}
}

// GatewayCaps is what PAMv2's gateway offers a client (TLS is added when it
// has a certificate): what a modern client asks for, less Never.
const GatewayCaps = ClientLongPassword | ClientFoundRows | ClientLongFlag | ClientConnectWithDB | ClientODBC |
	ClientIgnoreSpace | ClientProtocol41 | ClientInteractive | ClientIgnoreSIGPIPE | ClientTransactions |
	ClientSecureConnection | ClientMultiStatements | ClientMultiResults | ClientPSMultiResults | ClientPluginAuth |
	ClientConnectAttrs | ClientPluginAuthLenencClientData | ClientSessionTrack | ClientDeprecateEOF
