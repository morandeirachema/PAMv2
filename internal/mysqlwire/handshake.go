package mysqlwire

import (
	"crypto/sha1" // #nosec G505 -- mysql_native_password is SHA-1 by definition; the FIPS build refuses it by name
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"strings"
)

// Handshake is a server's HandshakeV10.
type Handshake struct {
	ServerVersion string
	ConnectionID  uint32
	// Nonce is the 20 bytes the password plugins scramble with.
	Nonce        []byte
	Capabilities uint32
	Charset      byte
	Status       uint16
	Plugin       string
}

// Encode is the HandshakeV10 payload.
func (h *Handshake) Encode() []byte {
	b := []byte{0x0a}
	b = append(b, h.ServerVersion...)
	b = append(b, 0)
	b = binary.LittleEndian.AppendUint32(b, h.ConnectionID)
	b = append(b, h.Nonce[:8]...)
	b = append(b, 0)
	b = binary.LittleEndian.AppendUint16(b, uint16(h.Capabilities))
	b = append(b, h.Charset)
	b = binary.LittleEndian.AppendUint16(b, h.Status)
	b = binary.LittleEndian.AppendUint16(b, uint16(h.Capabilities>>16))
	b = append(b, byte(len(h.Nonce)+1))
	b = append(b, make([]byte, 10)...)
	b = append(b, h.Nonce[8:]...)
	b = append(b, 0)
	b = append(b, h.Plugin...)
	return append(b, 0)
}

// ParseHandshake reads a HandshakeV10 (or the ERR a server sends instead).
func ParseHandshake(p []byte) (*Handshake, error) {
	if len(p) == 0 {
		return nil, errors.New("mysqlwire: an empty handshake")
	}
	if IsErr(p) {
		return nil, ParseErr(p)
	}
	r := NewReader(p)
	if v := r.Byte(); v != 0x0a {
		return nil, errors.New("mysqlwire: not a protocol 10 handshake")
	}
	h := &Handshake{ServerVersion: r.NulString(), ConnectionID: r.U32()}
	nonce := append([]byte(nil), r.Bytes(8)...)
	r.Byte()
	h.Capabilities = uint32(r.U16())
	if len(r.Rest()) > 0 {
		h.Charset = r.Byte()
		h.Status = r.U16()
		h.Capabilities |= uint32(r.U16()) << 16
		authLen := int(r.Byte())
		r.Bytes(10)
		if h.Capabilities&ClientSecureConnection != 0 {
			n := authLen - 8
			if n < 13 {
				n = 13
			}
			part := r.Bytes(n)
			nonce = append(nonce, part...)
			nonce = []byte(strings.TrimRight(string(nonce), "\x00"))
		}
		if h.Capabilities&ClientPluginAuth != 0 {
			h.Plugin = strings.TrimRight(string(r.Rest()), "\x00")
		}
	}
	if r.Err() != nil {
		return nil, r.Err()
	}
	h.Nonce = nonce
	return h, nil
}

// Response is a client's HandshakeResponse41, or the SSLRequest that is its
// first 32 bytes.
type Response struct {
	Capabilities uint32
	MaxPacket    uint32
	Charset      byte
	User         string
	AuthData     []byte
	Database     string
	Plugin       string
	// Attrs are the connection attributes, encoded as the wire has them.
	Attrs []byte
	// SSLRequest marks the 32-byte request to start TLS.
	SSLRequest bool
}

// Encode is the payload; with SSLRequest, only its first 32 bytes.
func (rsp *Response) Encode() []byte {
	b := binary.LittleEndian.AppendUint32(nil, rsp.Capabilities)
	b = binary.LittleEndian.AppendUint32(b, rsp.MaxPacket)
	b = append(b, rsp.Charset)
	b = append(b, make([]byte, 23)...)
	if rsp.SSLRequest {
		return b
	}
	b = append(b, rsp.User...)
	b = append(b, 0)
	switch {
	case rsp.Capabilities&ClientPluginAuthLenencClientData != 0:
		b = PutLenenc(b, uint64(len(rsp.AuthData)))
		b = append(b, rsp.AuthData...)
	case rsp.Capabilities&ClientSecureConnection != 0:
		b = append(b, byte(len(rsp.AuthData)))
		b = append(b, rsp.AuthData...)
	default:
		b = append(b, rsp.AuthData...)
		b = append(b, 0)
	}
	if rsp.Capabilities&ClientConnectWithDB != 0 {
		b = append(b, rsp.Database...)
		b = append(b, 0)
	}
	if rsp.Capabilities&ClientPluginAuth != 0 {
		b = append(b, rsp.Plugin...)
		b = append(b, 0)
	}
	if rsp.Capabilities&ClientConnectAttrs != 0 {
		b = PutLenenc(b, uint64(len(rsp.Attrs)))
		b = append(b, rsp.Attrs...)
	}
	return b
}

// ParseResponse reads a HandshakeResponse41, or an SSLRequest (32 bytes).
func ParseResponse(p []byte) (*Response, error) {
	r := NewReader(p)
	rsp := &Response{Capabilities: r.U32(), MaxPacket: r.U32(), Charset: r.Byte()}
	r.Bytes(23)
	if r.Err() != nil {
		return nil, r.Err()
	}
	if rsp.Capabilities&ClientProtocol41 == 0 {
		return nil, errors.New("mysqlwire: a client before protocol 4.1")
	}
	if len(r.Rest()) == 0 && rsp.Capabilities&ClientSSL != 0 {
		rsp.SSLRequest = true
		return rsp, nil
	}
	rsp.User = r.NulString()
	switch {
	case rsp.Capabilities&ClientPluginAuthLenencClientData != 0:
		n, _ := r.Lenenc()
		rsp.AuthData = append([]byte(nil), r.Bytes(int(n))...)
	case rsp.Capabilities&ClientSecureConnection != 0:
		rsp.AuthData = append([]byte(nil), r.Bytes(int(r.Byte()))...)
	default:
		rsp.AuthData = []byte(r.NulString())
	}
	if rsp.Capabilities&ClientConnectWithDB != 0 && len(r.Rest()) > 0 {
		rsp.Database = r.NulString()
	}
	if rsp.Capabilities&ClientPluginAuth != 0 && len(r.Rest()) > 0 {
		rsp.Plugin = r.NulString()
	}
	if rsp.Capabilities&ClientConnectAttrs != 0 && len(r.Rest()) > 0 {
		n, _ := r.Lenenc()
		rsp.Attrs = append([]byte(nil), r.Bytes(int(n))...)
	}
	if r.Err() != nil {
		return nil, r.Err()
	}
	return rsp, nil
}

// AuthSwitch is an AuthSwitchRequest's payload.
func AuthSwitch(plugin string, nonce []byte) []byte {
	b := append([]byte{0xfe}, plugin...)
	b = append(b, 0)
	b = append(b, nonce...)
	return append(b, 0)
}

// ParseAuthSwitch reads an AuthSwitchRequest.
func ParseAuthSwitch(p []byte) (plugin string, nonce []byte, err error) {
	if len(p) == 0 || p[0] != 0xfe {
		return "", nil, errors.New("mysqlwire: not an auth switch")
	}
	r := NewReader(p[1:])
	plugin = r.NulString()
	nonce = []byte(strings.TrimRight(string(r.Rest()), "\x00"))
	return plugin, nonce, r.Err()
}

// The AuthMoreData bytes of caching_sha2_password.
const (
	moreData            = 0x01
	sha2RequestKey      = 0x02
	sha2FastAuthSuccess = 0x03
	sha2FullAuth        = 0x04
)

// MoreData is an AuthMoreData payload.
func MoreData(b ...byte) []byte { return append([]byte{moreData}, b...) }

// FullAuth is caching_sha2_password's request for the password itself, which
// a client sends only over TLS.
func FullAuth() []byte { return MoreData(sha2FullAuth) }

// FastAuthOK is caching_sha2_password's word that the scramble matched.
func FastAuthOK() []byte { return MoreData(sha2FastAuthSuccess) }

// ScrambleSHA2 is caching_sha2_password's answer to nonce:
// SHA256(p) XOR SHA256(SHA256(SHA256(p)) || nonce).
func ScrambleSHA2(password string, nonce []byte) []byte {
	if password == "" {
		return nil
	}
	h1 := sha256.Sum256([]byte(password))
	h2 := sha256.Sum256(h1[:])
	h3 := sha256.Sum256(append(h2[:], nonce...))
	out := make([]byte, 32)
	for i := range out {
		out[i] = h1[i] ^ h3[i]
	}
	return out
}

// ScrambleNative is mysql_native_password's answer to nonce:
// SHA1(p) XOR SHA1(nonce || SHA1(SHA1(p))). SHA-1: a FIPS build refuses it.
func ScrambleNative(password string, nonce []byte) []byte {
	if password == "" {
		return nil
	}
	h1 := sha1.Sum([]byte(password))                                // #nosec G401 -- the plugin's definition; refused by name in the FIPS build
	h2 := sha1.Sum(h1[:])                                           // #nosec G401 -- as above
	h3 := sha1.Sum(append(append([]byte(nil), nonce...), h2[:]...)) // #nosec G401 -- as above
	out := make([]byte, 20)
	for i := range out {
		out[i] = h1[i] ^ h3[i]
	}
	return out
}

// CheckSHA2 reports whether a client's caching_sha2_password scramble was
// made from password: for a test's server, which knows the password.
func CheckSHA2(password string, nonce, scramble []byte) bool {
	want := ScrambleSHA2(password, nonce)
	return len(want) == len(scramble) && subtle.ConstantTimeCompare(want, scramble) == 1
}

// CheckNative is CheckSHA2 for mysql_native_password.
func CheckNative(password string, nonce, scramble []byte) bool {
	want := ScrambleNative(password, nonce)
	return len(want) == len(scramble) && subtle.ConstantTimeCompare(want, scramble) == 1
}
