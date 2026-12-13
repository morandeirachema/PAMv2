package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/morandeirachema/pamv2/internal/recording"
)

// A tcp target's capture (PAMv2's Phase 21): the bytes of each forwarded
// connection, as a classic pcap any packet analyser opens. PAMv2 sees the
// bytes, not the target's packets, so each read becomes one synthesized
// IPv4/TCP segment (LINKTYPE_RAW) between two documentation addresses, the
// person at 192.0.2.1 and the target at 192.0.2.2 on its real port, with
// sequence numbers that make each connection one stream. The file goes
// through the same sealer as a recording (PAM_RECORDING_ENCRYPT) and its
// SHA-256 joins the recordings' chain when it closes.

// errCaptureFull is a capture past its ceiling: the session ends.
var errCaptureFull = errors.New("tcp capture: size limit reached")

const (
	pcapLinkRaw = 101 // LINKTYPE_RAW: an IPv4 packet with no link header
	pcapSnapLen = 65535
	tcpFlagFIN  = 0x01
	tcpFlagSYN  = 0x02
	tcpFlagPSH  = 0x08
	tcpFlagACK  = 0x10
)

var (
	pcapClientIP = [4]byte{192, 0, 2, 1}
	pcapTargetIP = [4]byte{192, 0, 2, 2}
)

// pcapCapture writes one tunnel session's capture.
type pcapCapture struct {
	mu       sync.Mutex
	path     string
	f        *os.File
	sink     io.Writer
	hasher   hash.Hash
	n        int64 // payload bytes captured
	maxBytes int64
	port     uint16
	full     bool
	streams  map[int]*pcapStream
}

type pcapStream struct{ clientSeq, targetSeq uint32 }

func newPCAPCapture(ctx context.Context, dir, title string, kw recording.KeyWrapper, maxBytes int64, port int) (*pcapCapture, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, sanitize(title)+".pcap")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600) // #nosec G304 -- the recording dir joined with a sanitized title
	if err != nil {
		return nil, err
	}
	hasher := sha256.New()
	var sink io.Writer = io.MultiWriter(f, hasher)
	if kw != nil {
		sealer, serr := recording.NewSealer(ctx, sink, kw, filepath.Base(path))
		if serr != nil {
			f.Close()
			_ = os.Remove(path)
			return nil, serr
		}
		sink = sealer
	}
	c := &pcapCapture{path: path, f: f, sink: sink, hasher: hasher, maxBytes: maxBytes, port: uint16(port), streams: map[int]*pcapStream{}} // #nosec G115 -- a target port is 1-65535
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:], 2)
	binary.LittleEndian.PutUint16(hdr[6:], 4)
	binary.LittleEndian.PutUint32(hdr[16:], pcapSnapLen)
	binary.LittleEndian.PutUint32(hdr[20:], pcapLinkRaw)
	if _, err := c.sink.Write(hdr); err != nil {
		f.Close()
		return nil, err
	}
	return c, nil
}

// Open records a connection's handshake.
func (c *pcapCapture) Open(conn int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := &pcapStream{clientSeq: 1000, targetSeq: 5000}
	c.streams[conn] = s
	_ = c.segment(conn, true, tcpFlagSYN, s.clientSeq, 0, nil)
	_ = c.segment(conn, false, tcpFlagSYN|tcpFlagACK, s.targetSeq, s.clientSeq+1, nil)
	s.clientSeq++
	s.targetSeq++
	_ = c.segment(conn, true, tcpFlagACK, s.clientSeq, s.targetSeq, nil)
}

// Packet records data sent by the person (fromClient) or by the target. Past
// the ceiling it records nothing and answers errCaptureFull, every time.
func (c *pcapCapture) Packet(conn int, fromClient bool, data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.full || (c.maxBytes > 0 && c.n+int64(len(data)) > c.maxBytes) {
		c.full = true
		return errCaptureFull
	}
	s := c.streams[conn]
	if s == nil {
		s = &pcapStream{clientSeq: 1001, targetSeq: 5001}
		c.streams[conn] = s
	}
	for len(data) > 0 {
		chunk := data
		if len(chunk) > pcapSnapLen-40 {
			chunk = chunk[:pcapSnapLen-40]
		}
		var err error
		if fromClient {
			err = c.segment(conn, true, tcpFlagPSH|tcpFlagACK, s.clientSeq, s.targetSeq, chunk)
			s.clientSeq += uint32(len(chunk)) // #nosec G115 -- a chunk is under 64 KiB
		} else {
			err = c.segment(conn, false, tcpFlagPSH|tcpFlagACK, s.targetSeq, s.clientSeq, chunk)
			s.targetSeq += uint32(len(chunk)) // #nosec G115 -- a chunk is under 64 KiB
		}
		if err != nil {
			return err
		}
		c.n += int64(len(chunk))
		data = data[len(chunk):]
	}
	return nil
}

// segment writes one IPv4/TCP packet record. Called with c.mu held.
func (c *pcapCapture) segment(conn int, fromClient bool, flags byte, seq, ack uint32, payload []byte) error {
	clientPort := uint16(40000 + conn%20000) // #nosec G115 -- bounded above
	src, dst, sport, dport := pcapClientIP, pcapTargetIP, clientPort, c.port
	if !fromClient {
		src, dst, sport, dport = pcapTargetIP, pcapClientIP, c.port, clientPort
	}
	total := 40 + len(payload)
	pkt := make([]byte, total)
	ip := pkt[:20]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(total)) // #nosec G115 -- under 64 KiB
	binary.BigEndian.PutUint16(ip[6:], 0x4000)        // don't fragment
	ip[8], ip[9] = 64, 6                              // TTL, TCP
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])
	binary.BigEndian.PutUint16(ip[10:], checksum(ip, 0))
	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:], sport)
	binary.BigEndian.PutUint16(tcp[2:], dport)
	binary.BigEndian.PutUint32(tcp[4:], seq)
	binary.BigEndian.PutUint32(tcp[8:], ack)
	tcp[12] = 5 << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:], 65535)
	copy(tcp[20:], payload)
	// The TCP checksum covers a pseudo-header of the addresses, the protocol
	// and the segment's length.
	var pseudo uint32
	for i := 0; i < 4; i += 2 {
		pseudo += uint32(binary.BigEndian.Uint16(src[i:])) + uint32(binary.BigEndian.Uint16(dst[i:]))
	}
	pseudo += 6 + uint32(len(tcp)) // #nosec G115 -- under 64 KiB
	binary.BigEndian.PutUint16(tcp[16:], checksum(tcp, pseudo))
	rec := make([]byte, 16)
	now := time.Now()
	binary.LittleEndian.PutUint32(rec[0:], uint32(now.Unix()))            // #nosec G115 -- a pcap timestamp is 32-bit seconds
	binary.LittleEndian.PutUint32(rec[4:], uint32(now.Nanosecond()/1000)) // #nosec G115 -- under a million
	binary.LittleEndian.PutUint32(rec[8:], uint32(total))                 // #nosec G115 -- under 64 KiB
	binary.LittleEndian.PutUint32(rec[12:], uint32(total))                // #nosec G115 -- under 64 KiB
	if _, err := c.sink.Write(rec); err != nil {
		return err
	}
	_, err := c.sink.Write(pkt)
	return err
}

// checksum is the Internet checksum of b, starting from sum.
func checksum(b []byte, sum uint32) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum) // #nosec G115 -- folded to 16 bits above
}

// Close ends the capture and returns its path, the SHA-256 of the file, and
// the payload bytes captured.
func (c *pcapCapture) Close() (path, sha256hex string, n int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for conn, s := range c.streams {
		_ = c.segment(conn, true, tcpFlagFIN|tcpFlagACK, s.clientSeq, s.targetSeq, nil)
	}
	c.f.Close()
	return c.path, hex.EncodeToString(c.hasher.Sum(nil)), c.n
}
