package siem

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/ocsf"
)

// SyslogConfig configures the syslog-over-TLS sink (RFC 5425).
type SyslogConfig struct {
	// Addr is host:port of the receiver.
	Addr    string
	CA      *x509.CertPool
	Timeout time.Duration
	// Hostname is the HOSTNAME field (default: this host's name).
	Hostname string
	// Version is written as origin swVersion.
	Version string
}

// SyslogSink writes one RFC 5424 message per record over one TLS connection,
// each framed by octet counting (RFC 5425 §4.3, RFC 6587 §3.4.1). A write
// that fails closes the connection; the next batch dials again.
type SyslogSink struct {
	cfg  SyslogConfig
	host string
	pid  int

	mu   sync.Mutex
	conn net.Conn
}

// Facility and severities (RFC 5424 §6.2.1): authpriv, warning for a
// Detection Finding, informational otherwise.
const (
	facilityAuthpriv = 10
	sevWarning       = 4
	sevInfo          = 6
	appName          = "pamvmcp"
)

// bom starts a UTF-8 MSG (RFC 5424 §6.4).
var bom = []byte{0xEF, 0xBB, 0xBF}

// NewSyslog builds the syslog sink; nothing is dialled until the first batch.
func NewSyslog(c SyslogConfig) (*SyslogSink, error) {
	host, port, err := net.SplitHostPort(c.Addr)
	if err != nil || host == "" || port == "" {
		return nil, errors.New("siem: the syslog receiver must be host:port")
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	name := c.Hostname
	if name == "" {
		name, _ = os.Hostname()
	}
	return &SyslogSink{cfg: c, host: syslogField(name, 255), pid: os.Getpid()}, nil
}

// Kind implements Sink.
func (s *SyslogSink) Kind() string { return "syslog" }

// Target implements Sink.
func (s *SyslogSink) Target() string { return "tls://" + s.cfg.Addr }

// Close implements Sink.
func (s *SyslogSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return nil
	}
	err := s.conn.Close()
	s.conn = nil
	return err
}

// Send implements Sink: every frame of the batch in one write.
func (s *SyslogSink) Send(ctx context.Context, recs []Record) error {
	var buf bytes.Buffer
	for _, r := range recs {
		msg, err := Message(r, s.host, s.cfg.Version, s.pid)
		if err != nil {
			return err
		}
		buf.WriteString(strconv.Itoa(len(msg)))
		buf.WriteByte(' ')
		buf.Write(msg)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		host, _, _ := net.SplitHostPort(s.cfg.Addr)
		d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: s.cfg.Timeout}, Config: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: s.cfg.CA, ServerName: host}}
		c, err := d.DialContext(ctx, "tcp", s.cfg.Addr)
		if err != nil {
			return fmt.Errorf("siem: syslog receiver %s: %v", s.cfg.Addr, err)
		}
		s.conn = c
	}
	deadline := time.Now().Add(s.cfg.Timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = s.conn.SetWriteDeadline(deadline)
	if _, err := s.conn.Write(buf.Bytes()); err != nil {
		_ = s.conn.Close()
		s.conn = nil
		return fmt.Errorf("siem: writing to syslog receiver %s: %v", s.cfg.Addr, err)
	}
	return nil
}

// Message renders one record as an RFC 5424 message:
//
//	<PRI>1 TIMESTAMP HOSTNAME pamvmcp PROCID ocsf-<class> [origin software="pamvmcp" swVersion="…"] BOM{ocsf json}
//
// PRI is authpriv with warning for a Detection Finding and informational
// otherwise; TIMESTAMP is the row's time in UTC with microseconds; the MSG is
// the OCSF object, metadata.uid being the row id.
func Message(r Record, hostname, version string, pid int) ([]byte, error) {
	sev := sevInfo
	class := ocsf.ClassAPIActivity
	if c, ok := r.OCSF["class_uid"].(int); ok {
		class = c
	}
	if class == ocsf.ClassDetectionFinding {
		sev = sevWarning
	}
	js, err := json.Marshal(r.OCSF)
	if err != nil {
		return nil, fmt.Errorf("siem: rendering row %d: %w", r.Event.ID, err)
	}
	if hostname == "" {
		hostname = "-"
	}
	sd := `[origin software="` + appName + `"`
	if version != "" {
		sd += ` swVersion="` + sdEscape(version) + `"`
	}
	sd += `]`
	var b bytes.Buffer
	fmt.Fprintf(&b, "<%d>1 %s %s %s %d ocsf-%d %s ",
		facilityAuthpriv*8+sev,
		r.Event.TS.UTC().Format("2006-01-02T15:04:05.000000Z07:00"),
		syslogField(hostname, 255), appName, pid, class, sd)
	b.Write(bom)
	b.Write(js)
	return b.Bytes(), nil
}

// syslogField keeps a header field to PRINTUSASCII (33–126), bounded, "-" when
// nothing is left (RFC 5424 §6).
func syslogField(s string, max int) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < max; i++ {
		if c := s[i]; c >= 33 && c <= 126 {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

// sdEscape escapes a PARAM-VALUE (RFC 5424 §6.3.3): '"', '\' and ']'.
func sdEscape(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`)
	return r.Replace(s)
}
