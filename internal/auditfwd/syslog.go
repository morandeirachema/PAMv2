package auditfwd

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/morandeirachema/pamv2/internal/auditfmt"
	"github.com/morandeirachema/pamv2/internal/ocsf"
	"github.com/morandeirachema/pamv2/internal/store"
)

// Format is how the syslog sink renders a row: the agent broker's OCSF (an RFC
// 5424 message whose MSG is the row's OCSF JSON), or the server's RFC 5424,
// ArcSight CEF or IBM QRadar LEEF 2.0 record.
type Format string

const (
	FormatOCSF    Format = "ocsf"
	FormatRFC5424 Format = "rfc5424"
	FormatCEF     Format = "cef"
	FormatLEEF    Format = "leef"
)

// ParseFormat validates a format, defaulting empty to RFC 5424.
func ParseFormat(s string) (Format, error) {
	switch Format(s) {
	case "", FormatRFC5424:
		return FormatRFC5424, nil
	case FormatCEF, FormatLEEF, FormatOCSF:
		return Format(s), nil
	}
	return "", fmt.Errorf("auditfwd: unknown format %q (want ocsf, rfc5424, cef or leef)", s)
}

// SyslogConfig configures the syslog sink.
type SyslogConfig struct {
	// Network is "tls" (RFC 5425, verifying the receiver), "tcp" or "udp".
	Network string
	// Addr is the receiver's host:port.
	Addr   string
	Format Format
	// CA is the bundle a TLS receiver's certificate must chain to; nil uses
	// the system roots. There is no switch to skip verification.
	CA      *x509.CertPool
	Timeout time.Duration
	// Hostname is the syslog HOSTNAME (default the OS host name).
	Hostname string
	// App is the APP-NAME, and the device product of CEF and LEEF: the
	// program's own name on the wire ("PAMv1" for the server, "pamvmcp" for
	// the agent broker), a format the receivers parse.
	App string
	// Version, for OCSF, is the origin's swVersion.
	Version string
}

// SyslogSink writes each record as one message over one connection, kept
// between batches: on TLS framed by octet counting (RFC 5425 §4.3) for RFC
// 5424 and OCSF, on TCP (and for CEF and LEEF on TLS) one message per line,
// on UDP one datagram each. A write that fails closes the connection; the
// next batch dials again. So does a batch that finds the receiver has closed
// the connection since the last one (finding FS): TCP would take the write,
// and the batch would count as delivered.
type SyslogSink struct {
	cfg  SyslogConfig
	host string
	pid  int

	mu   sync.Mutex
	conn net.Conn
	// gone is closed once the receiver has closed conn; nil on UDP, which has
	// no close to see.
	gone chan struct{}
}

// Facility and severities (RFC 5424 §6.2.1): authpriv, warning for a
// Detection Finding, informational otherwise.
const (
	facilityAuthpriv = 10
	sevWarning       = 4
	sevInfo          = 6
)

// bom starts a UTF-8 MSG (RFC 5424 §6.4).
var bom = []byte{0xEF, 0xBB, 0xBF}

// NewSyslog builds the sink; nothing is dialled until the first batch.
func NewSyslog(c SyslogConfig) (*SyslogSink, error) {
	if c.Network != "tls" && c.Network != "tcp" && c.Network != "udp" {
		return nil, fmt.Errorf("auditfwd: the syslog network must be tls, tcp or udp (got %q)", c.Network)
	}
	host, port, err := net.SplitHostPort(c.Addr)
	if err != nil || host == "" || port == "" {
		return nil, errors.New("auditfwd: the syslog receiver must be host:port")
	}
	if c.Format, err = ParseFormat(string(c.Format)); err != nil {
		return nil, err
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	if c.App == "" {
		c.App = "PAMv1"
	}
	name := c.Hostname
	if name == "" {
		name, _ = os.Hostname()
	}
	return &SyslogSink{cfg: c, host: syslogField(name, 255), pid: os.Getpid()}, nil
}

// LoadCA reads a PEM bundle for SyslogConfig.CA.
func LoadCA(file string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(file) // #nosec G304 -- an operator-configured CA bundle
	if err != nil {
		return nil, fmt.Errorf("auditfwd: read TLS CA bundle: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("auditfwd: no certificates in TLS CA bundle %s", file)
	}
	return pool, nil
}

// Kind implements Sink.
func (s *SyslogSink) Kind() string { return "syslog" }

// Target implements Sink.
func (s *SyslogSink) Target() string { return s.cfg.Network + "://" + s.cfg.Addr }

// Close implements Sink.
func (s *SyslogSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return nil
	}
	return s.drop()
}

// drop closes the connection and forgets it. The caller holds mu.
func (s *SyslogSink) drop() error {
	err := s.conn.Close()
	s.conn, s.gone = nil, nil
	return err
}

// watch reads conn until it ends and then closes gone. A syslog receiver sends
// nothing back, so the read returns when the receiver closes (on TLS, its
// close_notify) or when drop does; anything it does send is discarded.
func watch(conn net.Conn, gone chan<- struct{}) {
	_, _ = io.Copy(io.Discard, conn)
	close(gone)
}

// receiverClosed reports whether the receiver has closed the connection. The
// caller holds mu.
func (s *SyslogSink) receiverClosed() bool {
	select {
	case <-s.gone: // nil on UDP, and so never ready
		return true
	default:
		return false
	}
}

// Send implements Sink: on a stream every frame of the batch in one write, on
// UDP a datagram per record. A connection the receiver closed between batches
// is dialled again before anything is written. One it closes while the batch
// is on its way can still lose it: syslog has no acknowledgement.
func (s *SyslogSink) Send(ctx context.Context, recs []Record) error {
	msgs := make([][]byte, 0, len(recs))
	for _, r := range recs {
		m, err := s.render(r)
		if err != nil {
			return err
		}
		msgs = append(msgs, m)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil && s.receiverClosed() {
		_ = s.drop()
	}
	if s.conn == nil {
		c, err := s.dial(ctx)
		if err != nil {
			return fmt.Errorf("auditfwd: syslog receiver %s: %v", s.Target(), err)
		}
		s.conn = c
		if s.cfg.Network != "udp" {
			s.gone = make(chan struct{})
			go watch(c, s.gone)
		}
	}
	deadline := time.Now().Add(s.cfg.Timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = s.conn.SetWriteDeadline(deadline)
	var err error
	if s.cfg.Network == "udp" {
		for _, m := range msgs {
			if _, err = s.conn.Write(s.frame(m)); err != nil {
				break
			}
		}
	} else {
		var buf bytes.Buffer
		for _, m := range msgs {
			buf.Write(s.frame(m))
		}
		_, err = s.conn.Write(buf.Bytes())
	}
	if err != nil {
		_ = s.drop()
		return fmt.Errorf("auditfwd: writing to syslog receiver %s: %v", s.Target(), err)
	}
	return nil
}

func (s *SyslogSink) dial(ctx context.Context) (net.Conn, error) {
	nd := &net.Dialer{Timeout: s.cfg.Timeout}
	if s.cfg.Network != "tls" {
		return nd.DialContext(ctx, s.cfg.Network, s.cfg.Addr)
	}
	host, _, _ := net.SplitHostPort(s.cfg.Addr)
	d := &tls.Dialer{NetDialer: nd, Config: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: s.cfg.CA, ServerName: host}}
	return d.DialContext(ctx, "tcp", s.cfg.Addr)
}

// frame delimits a message: octet counting on TLS for RFC 5424 and OCSF (RFC
// 5425), else a line, as the server's forwarder wrote it (a datagram too).
func (s *SyslogSink) frame(m []byte) []byte {
	if s.cfg.Network == "tls" && (s.cfg.Format == FormatRFC5424 || s.cfg.Format == FormatOCSF) {
		return append([]byte(strconv.Itoa(len(m))+" "), m...)
	}
	return append(m, '\n')
}

func (s *SyslogSink) render(r Record) ([]byte, error) {
	switch s.cfg.Format {
	case FormatOCSF:
		return Message(r, s.host, s.cfg.App, s.cfg.Version, s.pid)
	case FormatCEF:
		return []byte(renderCEF(r.Event, s.cfg.App)), nil
	case FormatLEEF:
		return []byte(renderLEEF(r.Event, s.cfg.App)), nil
	}
	return []byte(renderRFC5424(r.Event, s.cfg.App, s.host)), nil
}

// Message renders one record as an RFC 5424 message carrying its OCSF:
//
//	<PRI>1 TIMESTAMP HOSTNAME APP PROCID ocsf-<class> [origin software="APP" swVersion="…"] BOM{ocsf json}
//
// PRI is authpriv with warning for a Detection Finding and informational
// otherwise; MSGID names the OCSF class.
func Message(r Record, hostname, app, version string, pid int) ([]byte, error) {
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
		return nil, fmt.Errorf("auditfwd: rendering row %d: %w", r.Event.ID, err)
	}
	if hostname == "" {
		hostname = "-"
	}
	sd := `[origin software="` + sdEscape(app) + `"`
	if version != "" {
		sd += ` swVersion="` + sdEscape(version) + `"`
	}
	sd += `]`
	var b bytes.Buffer
	fmt.Fprintf(&b, "<%d>1 %s %s %s %d ocsf-%d %s ",
		facilityAuthpriv*8+sev,
		r.Event.TS.UTC().Format("2006-01-02T15:04:05.000000Z07:00"),
		syslogField(hostname, 255), syslogField(app, 48), pid, class, sd)
	b.Write(bom)
	b.Write(js)
	return b.Bytes(), nil
}

// syslogField keeps the printable US-ASCII of a header field, bounded, "-"
// when nothing is left (RFC 5424 §6.2).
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

// sdEscape escapes a structured-data parameter value (RFC 5424 §6.3.3).
func sdEscape(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`)
	return r.Replace(s)
}

// The server's renderings (PAMv1 Phase 59, Phase 136): one line per row.

func renderRFC5424(e store.AuditEvent, tag, host string) string {
	return fmt.Sprintf("<110>1 %s %s %s - %s - actor=%s detail=%q",
		e.TS.UTC().Format(time.RFC3339), auditfmt.OneLine(host), auditfmt.OneLine(tag),
		auditfmt.OneLine(e.Action), auditfmt.OneLine(e.Actor), auditfmt.OneLine(e.Detail))
}

func renderCEF(e store.AuditEvent, tag string) string {
	sig := cefHeader(e.Action)
	return fmt.Sprintf("CEF:0|PAMv1|%s|1|%s|%s|3|rt=%d suser=%s msg=%s",
		cefHeader(tag), sig, sig, e.TS.UnixMilli(),
		cefExt(e.Actor), cefExt(e.Detail))
}

func renderLEEF(e store.AuditEvent, tag string) string {
	return fmt.Sprintf("LEEF:2.0|PAMv1|%s|1|%s|devTime=%d\tusrName=%s\tmsg=%s",
		leefHeader(tag), leefHeader(e.Action), e.TS.UnixMilli(),
		leefAttr(e.Actor), leefAttr(e.Detail))
}

func leefHeader(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ", "\t", " ", `\`, `\\`, "|", `\|`).Replace(s)
}

func leefAttr(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(s)
}

func cefHeader(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ", `\`, `\\`, "|", `\|`).Replace(s)
}

func cefExt(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ", `\`, `\\`, "=", `\=`).Replace(s)
}
