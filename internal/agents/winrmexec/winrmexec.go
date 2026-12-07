// Package winrmexec is the winrm_exec tool's primitive (Phase 41): one command
// on a Windows host over WS-Management, authenticated with a password the
// caller opened just in time. Standard library only, like the MCP and
// Kubernetes clients.
//
// HTTPS only, always: WinRM's Basic authentication carries the password in
// every request, so it travels only inside TLS 1.2+ against the target's CA
// (or the system roots), never through a proxy from the environment, and a
// redirect is never followed. Each call is one shell: Create, Command, Receive
// until the command is Done, Signal terminate, Delete. The Delete runs whatever
// happened before it, under a context of its own, so a command that timed out
// never leaves a shell open on the host. Output is bounded, and so is every
// response body; XML from the host is parsed strictly, and encoding/xml never
// fetches or expands an external entity.
package winrmexec

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	// DefaultTimeout bounds one call: the shell, the command and its output.
	DefaultTimeout = 30 * time.Second
	// DefaultMaxOutput bounds stdout and stderr together, as ssh_exec's does.
	DefaultMaxOutput = 4 << 20
	// maxEnvelope is the envelope size the host is asked to stay under.
	maxEnvelope = 153600
	// maxResponseBytes bounds one response body; a host that sends more is
	// refused, never half-parsed.
	maxResponseBytes = 1 << 20
	// cleanupTimeout bounds the Signal and the Delete after the call's own
	// deadline may already have passed.
	cleanupTimeout = 10 * time.Second
)

// WS-Management and the Windows remote shell.
const (
	nsSoap       = "http://www.w3.org/2003/05/soap-envelope"
	nsShell      = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
	resourceCmd  = nsShell + "/cmd"
	actionCreate = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create"
	actionDelete = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete"
	// ActionCommand, ActionReceive and ActionSignal are the shell's own verbs.
	ActionCommand = nsShell + "/Command"
	ActionReceive = nsShell + "/Receive"
	ActionSignal  = nsShell + "/Signal"
	// StateDone is the CommandState of a command that has exited.
	StateDone = nsShell + "/CommandState/Done"
	// SignalTerminate ends a command.
	SignalTerminate = nsShell + "/signal/terminate"
	// faultTimedOut is the WSManFault code of a Receive that waited out its
	// OperationTimeout with nothing to say: ask again.
	faultTimedOut = "2150858793"
)

// Exported names for the test server.
const (
	ActionCreate = actionCreate
	ActionDelete = actionDelete
	ResourceCmd  = resourceCmd
)

var (
	// ErrRedirect is a 3xx from the host: never followed.
	ErrRedirect = errors.New("winrm: the host answered with a redirect; not followed")
	// ErrTooLarge is a response body over the bound.
	ErrTooLarge = errors.New("winrm: response body over the bound")
	// ErrUnauthorized is the host refusing the credential.
	ErrUnauthorized = errors.New("winrm: the host refused the credential (401)")
	// errTimedOut is a Receive that waited out its operation timeout.
	errTimedOut = errors.New("winrm: operation timed out")
)

// Config holds the connector settings.
type Config struct {
	// Timeout bounds one call (default DefaultTimeout).
	Timeout time.Duration
	// MaxOutput caps the bytes of stdout and stderr kept (default
	// DefaultMaxOutput).
	MaxOutput int
}

// Result is a command's outcome. A non-zero exit is a result, not an error;
// only transport, authentication and protocol failures return an error.
type Result struct {
	Stdout    string
	Stderr    string
	ExitCode  int64
	Truncated bool
}

func (c Config) timeout() time.Duration {
	if c.Timeout <= 0 {
		return DefaultTimeout
	}
	return c.Timeout
}

func (c Config) maxOutput() int {
	if c.MaxOutput <= 0 {
		return DefaultMaxOutput
	}
	return c.MaxOutput
}

// ValidateEndpoint is the endpoint rule: https://host[:port][/path] with no user
// information, query or fragment, and a clean path (empty means /wsman). It
// returns the endpoint as it is stored and used.
func ValidateEndpoint(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", errors.New("winrm: the endpoint must be https://host[:port][/path] with no user info, query or fragment (WinRM over HTTPS only; Basic authentication never travels in the clear)")
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/wsman"
	}
	if u.RawPath != "" || path.Clean(u.Path) != u.Path || strings.ContainsAny(u.Path, `\@%`) {
		return "", errors.New("winrm: the endpoint path must be a plain absolute path such as /wsman")
	}
	return u.String(), nil
}

// ValidateCA checks a CA bundle holds at least one PEM certificate; an empty
// bundle is valid and trusts the system roots.
func ValidateCA(ca []byte) error {
	_, err := caPool(ca)
	return err
}

func caPool(ca []byte) (*x509.CertPool, error) {
	if len(ca) == 0 {
		return nil, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("winrm: the CA bundle holds no PEM certificate")
	}
	return pool, nil
}

// Exec runs command on the host behind endpoint as user, authenticated with
// password, trusting ca (empty = the system roots). The caller's context
// cancels the run and the configured timeout bounds it; either way the shell is
// terminated and deleted.
func (c Config) Exec(ctx context.Context, endpoint string, ca []byte, user, password, command string) (Result, error) {
	ep, err := ValidateEndpoint(endpoint)
	if err != nil {
		return Result{}, err
	}
	pool, err := caPool(ca)
	if err != nil {
		return Result{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	cl := newClient(ep, pool, user, password, c.timeout())

	shell, err := cl.createShell(ctx)
	if err != nil {
		return Result{}, err
	}
	defer func() {
		// Whatever happened, the shell goes: a command that timed out or a
		// host that misbehaved must not leave one open under this account.
		dctx, dcancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer dcancel()
		_ = cl.deleteShell(dctx, shell)
	}()
	cmdID, err := cl.command(ctx, shell, command)
	if err != nil {
		return Result{}, err
	}
	res, err := cl.receiveAll(ctx, shell, cmdID, c.maxOutput())
	sctx, scancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	_ = cl.signal(sctx, shell, cmdID)
	scancel()
	return res, err
}

// client is one call's connection to one endpoint.
type client struct {
	endpoint   string
	hc         *http.Client
	user, pass string
	opTimeout  time.Duration
}

func newClient(endpoint string, pool *x509.CertPool, user, pass string, timeout time.Duration) *client {
	tr := &http.Transport{
		Proxy:               nil, // never HTTPS_PROXY: the password goes to the host only
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
		TLSHandshakeTimeout: timeout,
		MaxIdleConns:        2,
		IdleConnTimeout:     30 * time.Second,
	}
	op := timeout / 2
	if op > 20*time.Second {
		op = 20 * time.Second
	}
	if op < time.Second {
		op = time.Second
	}
	return &client{
		endpoint: endpoint,
		hc: &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		user: user, pass: pass, opTimeout: op,
	}
}

// shellIDRE is what a shell or command id may look like (a GUID on Windows):
// anything else from the host is refused rather than echoed into a request.
var shellIDRE = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

func (cl *client) createShell(ctx context.Context) (string, error) {
	opts := `<w:OptionSet><w:Option Name="WINRS_NOPROFILE">TRUE</w:Option><w:Option Name="WINRS_CODEPAGE">65001</w:Option></w:OptionSet>`
	body := `<rsp:Shell><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell>`
	env, err := cl.call(ctx, actionCreate, "", opts, body)
	if err != nil {
		return "", err
	}
	id := env.shellID()
	if !shellIDRE.MatchString(id) {
		return "", errors.New("winrm: the host returned no usable shell id")
	}
	return id, nil
}

func (cl *client) command(ctx context.Context, shell, command string) (string, error) {
	opts := `<w:OptionSet><w:Option Name="WINRS_CONSOLEMODE_STDIN">TRUE</w:Option><w:Option Name="WINRS_SKIP_CMD_SHELL">FALSE</w:Option></w:OptionSet>`
	body := `<rsp:CommandLine><rsp:Command>` + esc(command) + `</rsp:Command></rsp:CommandLine>`
	env, err := cl.call(ctx, ActionCommand, shell, opts, body)
	if err != nil {
		return "", err
	}
	id := ""
	if env.Body.CommandResponse != nil {
		id = strings.TrimSpace(env.Body.CommandResponse.CommandID)
	}
	if !shellIDRE.MatchString(id) {
		return "", errors.New("winrm: the host returned no usable command id")
	}
	return id, nil
}

// receiveAll asks for output until the command is Done, keeping at most max
// bytes of stdout and stderr together. A Receive that waited out its operation
// timeout is asked again; one that answered with nothing is asked again after a
// pause, so a host that never finishes costs requests at a bounded rate until
// the call's deadline.
func (cl *client) receiveAll(ctx context.Context, shell, cmdID string, max int) (Result, error) {
	var res Result
	var stdout, stderr bytes.Buffer
	keep := func(dst *bytes.Buffer, p []byte) {
		room := max - stdout.Len() - stderr.Len()
		if room <= 0 {
			res.Truncated = res.Truncated || len(p) > 0
			return
		}
		if len(p) > room {
			p, res.Truncated = p[:room], true
		}
		dst.Write(p)
	}
	finish := func() Result {
		res.Stdout, res.Stderr = strings.ToValidUTF8(stdout.String(), "�"), strings.ToValidUTF8(stderr.String(), "�")
		return res
	}
	body := `<rsp:Receive><rsp:DesiredStream CommandId="` + esc(cmdID) + `">stdout stderr</rsp:DesiredStream></rsp:Receive>`
	opts := `<w:OptionSet><w:Option Name="WSMAN_CMDSHELL_OPTION_KEEPALIVE">TRUE</w:Option></w:OptionSet>`
	for {
		env, err := cl.call(ctx, ActionReceive, shell, opts, body)
		if errors.Is(err, errTimedOut) {
			continue
		}
		if err != nil {
			return finish(), err
		}
		rr := env.Body.ReceiveResponse
		if rr == nil {
			return finish(), errors.New("winrm: the host's answer to Receive holds no ReceiveResponse")
		}
		got := false
		for _, s := range rr.Streams {
			if s.CommandID != "" && s.CommandID != cmdID {
				continue
			}
			p, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s.Data))
			if err != nil {
				return finish(), errors.New("winrm: the host sent a stream that is not base64")
			}
			got = got || len(p) > 0
			switch s.Name {
			case "stdout":
				keep(&stdout, p)
			case "stderr":
				keep(&stderr, p)
			}
		}
		if st := rr.State; st != nil && (st.CommandID == "" || st.CommandID == cmdID) && st.State == StateDone {
			if st.ExitCode != nil {
				res.ExitCode = *st.ExitCode
			}
			return finish(), nil
		}
		if !got {
			select {
			case <-ctx.Done():
				return finish(), fmt.Errorf("winrm: %w", ctx.Err())
			case <-time.After(200 * time.Millisecond):
			}
		}
	}
}

func (cl *client) signal(ctx context.Context, shell, cmdID string) error {
	body := `<rsp:Signal CommandId="` + esc(cmdID) + `"><rsp:Code>` + SignalTerminate + `</rsp:Code></rsp:Signal>`
	_, err := cl.call(ctx, ActionSignal, shell, "", body)
	return err
}

func (cl *client) deleteShell(ctx context.Context, shell string) error {
	_, err := cl.call(ctx, actionDelete, shell, "", "")
	return err
}

// call sends one envelope and reads the answer: 200 with an envelope, 401 as
// ErrUnauthorized, a SOAP fault as an error naming its reason (bounded), a
// timed-out Receive as errTimedOut, a 3xx as ErrRedirect, anything over the
// body bound as ErrTooLarge.
func (cl *client) call(ctx context.Context, action, shell, options, body string) (*envelope, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cl.endpoint, strings.NewReader(cl.envelope(action, shell, options, body)))
	if err != nil {
		return nil, fmt.Errorf("winrm: %w", err)
	}
	req.SetBasicAuth(cl.user, cl.pass)
	req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
	req.Header.Set("User-Agent", "pamvmcp")
	resp, err := cl.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("winrm: %s: %w", verb(action), unwrapURLError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, ErrRedirect
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, ErrUnauthorized
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("winrm: reading the answer: %w", err)
	}
	if len(raw) > maxResponseBytes {
		return nil, ErrTooLarge
	}
	var env envelope
	if len(raw) > 0 {
		if err := xml.Unmarshal(raw, &env); err != nil {
			return nil, fmt.Errorf("winrm: %s: the host's answer is not a SOAP envelope: %s", verb(action), clip(err.Error(), 120))
		}
	}
	if f := env.Body.Fault; f != nil {
		if f.Detail.WSManFault.Code == faultTimedOut || strings.HasSuffix(f.Code.Subcode.Value, ":TimedOut") {
			return nil, errTimedOut
		}
		return nil, fmt.Errorf("winrm: %s: the host answered with a fault: %s", verb(action), clip(f.reason(), 200))
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("winrm: %s: the host answered %d", verb(action), resp.StatusCode)
	}
	if len(raw) == 0 && action != actionDelete && action != ActionSignal {
		return nil, fmt.Errorf("winrm: %s: the host's answer is empty", verb(action))
	}
	return &env, nil
}

// envelope writes the SOAP request. Every value that is not a constant (the
// endpoint, the ids, the command) goes through esc.
func (cl *client) envelope(action, shell, options, body string) string {
	var b strings.Builder
	b.WriteString(`<s:Envelope xmlns:s="` + nsSoap + `" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"` +
		` xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="` + nsShell + `"><s:Header>`)
	b.WriteString(`<a:To>` + esc(cl.endpoint) + `</a:To>`)
	b.WriteString(`<a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>`)
	b.WriteString(`<w:MaxEnvelopeSize s:mustUnderstand="true">` + strconv.Itoa(maxEnvelope) + `</w:MaxEnvelopeSize>`)
	b.WriteString(`<a:MessageID>uuid:` + newUUID() + `</a:MessageID>`)
	b.WriteString(`<w:Locale xml:lang="en-US" s:mustUnderstand="false"/>`)
	b.WriteString(`<w:OperationTimeout>PT` + strconv.FormatFloat(cl.opTimeout.Seconds(), 'f', 3, 64) + `S</w:OperationTimeout>`)
	b.WriteString(`<w:ResourceURI s:mustUnderstand="true">` + resourceCmd + `</w:ResourceURI>`)
	b.WriteString(`<a:Action s:mustUnderstand="true">` + action + `</a:Action>`)
	if shell != "" {
		b.WriteString(`<w:SelectorSet><w:Selector Name="ShellId">` + esc(shell) + `</w:Selector></w:SelectorSet>`)
	}
	b.WriteString(options)
	b.WriteString(`</s:Header><s:Body>` + body + `</s:Body></s:Envelope>`)
	return b.String()
}

// envelope is what is read of an answer.
type envelope struct {
	XMLName xml.Name `xml:"http://www.w3.org/2003/05/soap-envelope Envelope"`
	Body    struct {
		Fault           *fault `xml:"http://www.w3.org/2003/05/soap-envelope Fault"`
		ResourceCreated *struct {
			Selectors []selector `xml:"ReferenceParameters>SelectorSet>Selector"`
		} `xml:"ResourceCreated"`
		Shell *struct {
			ShellID string `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell ShellId"`
		} `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell Shell"`
		CommandResponse *struct {
			CommandID string `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell CommandId"`
		} `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell CommandResponse"`
		ReceiveResponse *struct {
			Streams []struct {
				Name      string `xml:"Name,attr"`
				CommandID string `xml:"CommandId,attr"`
				Data      string `xml:",chardata"`
			} `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell Stream"`
			State *struct {
				CommandID string `xml:"CommandId,attr"`
				State     string `xml:"State,attr"`
				ExitCode  *int64 `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell ExitCode"`
			} `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell CommandState"`
		} `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell ReceiveResponse"`
	} `xml:"http://www.w3.org/2003/05/soap-envelope Body"`
}

type selector struct {
	Name  string `xml:"Name,attr"`
	Value string `xml:",chardata"`
}

// shellID reads the new shell's id from the ResourceCreated selector, or from
// the Shell element some hosts also send.
func (e *envelope) shellID() string {
	if rc := e.Body.ResourceCreated; rc != nil {
		for _, s := range rc.Selectors {
			if s.Name == "ShellId" {
				return strings.TrimSpace(s.Value)
			}
		}
	}
	if e.Body.Shell != nil {
		return strings.TrimSpace(e.Body.Shell.ShellID)
	}
	return ""
}

type fault struct {
	Code struct {
		Value   string `xml:"Value"`
		Subcode struct {
			Value string `xml:"Value"`
		} `xml:"Subcode"`
	} `xml:"Code"`
	Reason struct {
		Text []string `xml:"Text"`
	} `xml:"Reason"`
	Detail struct {
		WSManFault struct {
			Code    string `xml:"Code,attr"`
			Message string `xml:"Message"`
		} `xml:"WSManFault"`
	} `xml:"Detail"`
}

func (f *fault) reason() string {
	if m := strings.TrimSpace(f.Detail.WSManFault.Message); m != "" {
		return m
	}
	if len(f.Reason.Text) > 0 {
		return strings.TrimSpace(f.Reason.Text[0])
	}
	return strings.TrimSpace(f.Code.Value)
}

// esc escapes s for XML character data and attribute values.
func esc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func newUUID() string {
	var u [16]byte
	_, _ = rand.Read(u[:])
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	h := hex.EncodeToString(u[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// verb names an action in an error: its last path segment.
func verb(action string) string { return action[strings.LastIndex(action, "/")+1:] }

// clip removes control characters and bounds s to n runes.
func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// unwrapURLError drops the *url.Error wrapper, whose text repeats the URL.
func unwrapURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}
