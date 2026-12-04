// Package winrmtest is an in-process WS-Management server for tests: HTTPS,
// Basic authentication that accepts one user and password, the Windows remote
// shell's Create, Command, Receive, Signal and Delete over a scripted command
// table, a record of every request, and misbehaviour on demand (a hang, a
// malformed or entity-laden answer, an oversized body, a fault, a redirect, a
// command that never finishes) for the failure paths of winrm_exec (Phase 41).
package winrmtest

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/winrmexec"
)

// Script is what a command does: its output, split across Chunks Receives
// (at least one), and its exit code.
type Script struct {
	Stdout, Stderr string
	ExitCode       int64
	Chunks         int
}

// Misbehavior makes the server fail one way.
type Misbehavior int

const (
	Normal         Misbehavior = iota
	HangReceive                // Receive never answers (until the client gives up)
	NeverDone                  // Receive always answers Running with no output
	MalformedReply             // the Command answer is not XML
	EntityReply                // the Command answer declares an external entity
	OversizedReply             // the Command answer is larger than any envelope
	FaultOnCommand             // the Command answer is a SOAP fault
	RedirectAll                // every request is answered 307 to elsewhere
	TimedOutFirst              // the first Receive of each command is the OperationTimeout fault
)

// Request is one request the server saw.
type Request struct {
	Action, ShellID, Command, User, ContentType string
}

// Server is the fake WinRM host.
type Server struct {
	*httptest.Server
	mu            sync.Mutex
	user, pass    string
	scripts       map[string]Script
	misbehave     Misbehavior
	shells        map[string]bool
	commands      map[string]*run
	reqs          []Request
	next          int
	RedirectedTo  string
	timedOutGiven map[string]bool
}

type run struct {
	script Script
	sent   int
}

// New starts a server that accepts only user and password.
func New(t *testing.T, user, password string) *Server {
	t.Helper()
	s := &Server{user: user, pass: password, scripts: map[string]Script{}, shells: map[string]bool{}, commands: map[string]*run{}, timedOutGiven: map[string]bool{}}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

// Endpoint is the WS-Management URL of the server.
func (s *Server) Endpoint() string { return s.URL + "/wsman" }

// CA is the PEM of the server's certificate.
func (s *Server) CA() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
}

// SetScript sets what a command line does.
func (s *Server) SetScript(command string, sc Script) {
	s.mu.Lock()
	s.scripts[command] = sc
	s.mu.Unlock()
}

// SetPassword changes the password the server accepts.
func (s *Server) SetPassword(p string) { s.mu.Lock(); s.pass = p; s.mu.Unlock() }

// Misbehave makes the server fail one way from now on (Normal undoes it).
func (s *Server) Misbehave(m Misbehavior) { s.mu.Lock(); s.misbehave = m; s.mu.Unlock() }

// OpenShells is the number of shells created and not deleted.
func (s *Server) OpenShells() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.shells)
}

// Requests returns what the server saw, oldest first.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.reqs...)
}

// Commands returns every command line that reached the server.
func (s *Server) Commands() []string {
	var out []string
	for _, r := range s.Requests() {
		if r.Action == winrmexec.ActionCommand {
			out = append(out, r.Command)
		}
	}
	return out
}

// Pool is a certificate pool trusting the server (for a client test).
func (s *Server) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(s.Certificate())
	return p
}

type request struct {
	Header struct {
		Action    string `xml:"Action"`
		Resource  string `xml:"ResourceURI"`
		Selectors []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"SelectorSet>Selector"`
	} `xml:"Header"`
	Body struct {
		Command string `xml:"CommandLine>Command"`
		Receive struct {
			CommandID string `xml:"CommandId,attr"`
		} `xml:"Receive>DesiredStream"`
		Signal struct {
			CommandID string `xml:"CommandId,attr"`
			Code      string `xml:"Code"`
		} `xml:"Signal"`
	} `xml:"Body"`
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var req request
	_ = xml.Unmarshal(raw, &req)
	user, pass, _ := r.BasicAuth()
	shell := ""
	for _, sel := range req.Header.Selectors {
		if sel.Name == "ShellId" {
			shell = sel.Value
		}
	}
	s.mu.Lock()
	s.reqs = append(s.reqs, Request{Action: req.Header.Action, ShellID: shell, Command: req.Body.Command, User: user, ContentType: r.Header.Get("Content-Type")})
	mis, okUser, okPass := s.misbehave, s.user, s.pass
	s.mu.Unlock()

	if mis == RedirectAll {
		http.Redirect(w, r, s.RedirectedTo, http.StatusTemporaryRedirect)
		return
	}
	if r.Method != http.MethodPost || user != okUser || pass != okPass {
		w.Header().Set("WWW-Authenticate", `Basic realm="WSMAN"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if req.Header.Resource != winrmexec.ResourceCmd || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/soap+xml") {
		s.fault(w, "2150858778", "unsupported resource or content type")
		return
	}
	switch req.Header.Action {
	case winrmexec.ActionCreate:
		s.mu.Lock()
		s.next++
		id := fmt.Sprintf("0000-SHELL-%04d", s.next)
		s.shells[id] = true
		s.mu.Unlock()
		reply(w, `<x:ResourceCreated xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer"><a:Address>`+s.Endpoint()+`</a:Address>`+
			`<a:ReferenceParameters><w:ResourceURI>`+winrmexec.ResourceCmd+`</w:ResourceURI><w:SelectorSet><w:Selector Name="ShellId">`+id+
			`</w:Selector></w:SelectorSet></a:ReferenceParameters></x:ResourceCreated>`)
	case winrmexec.ActionCommand:
		if !s.open(shell) {
			s.fault(w, "2150858843", "the shell was not found")
			return
		}
		switch mis {
		case MalformedReply:
			w.Header().Set("Content-Type", "application/soap+xml")
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><rsp:CommandResponse`)
			return
		case EntityReply:
			w.Header().Set("Content-Type", "application/soap+xml")
			_, _ = io.WriteString(w, `<?xml version="1.0"?><!DOCTYPE s:Envelope [<!ENTITY leak SYSTEM "file:///etc/passwd">]>`+
				`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">`+
				`<s:Body><rsp:CommandResponse><rsp:CommandId>&leak;</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`)
			return
		case OversizedReply:
			reply(w, `<rsp:CommandResponse><rsp:CommandId>X</rsp:CommandId></rsp:CommandResponse><!--`+strings.Repeat("x", 2<<20)+`-->`)
			return
		case FaultOnCommand:
			s.fault(w, "2147942405", "Access is denied.")
			return
		}
		s.mu.Lock()
		s.next++
		id := fmt.Sprintf("0000-CMD-%04d", s.next)
		sc, ok := s.scripts[req.Body.Command]
		if !ok {
			sc = Script{Stderr: "'" + req.Body.Command + "' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n", ExitCode: 1}
		}
		if sc.Chunks < 1 {
			sc.Chunks = 1
		}
		s.commands[id] = &run{script: sc}
		s.mu.Unlock()
		reply(w, `<rsp:CommandResponse><rsp:CommandId>`+id+`</rsp:CommandId></rsp:CommandResponse>`)
	case winrmexec.ActionReceive:
		id := req.Body.Receive.CommandID
		s.mu.Lock()
		cmd, ok := s.commands[id]
		first := !s.timedOutGiven[id]
		s.timedOutGiven[id] = true
		s.mu.Unlock()
		if !s.open(shell) || !ok {
			s.fault(w, "2150858843", "the command was not found")
			return
		}
		switch {
		case mis == HangReceive:
			<-r.Context().Done()
			return
		case mis == NeverDone:
			reply(w, `<rsp:ReceiveResponse><rsp:CommandState CommandId="`+id+`" State="`+winrmexec.StateDone[:strings.LastIndex(winrmexec.StateDone, "/")]+`/Running"/></rsp:ReceiveResponse>`)
			return
		case mis == TimedOutFirst && first:
			s.fault(w, "2150858793", "The WS-Management service cannot complete the operation within the time specified in OperationTimeout.")
			return
		}
		s.mu.Lock()
		sc := cmd.script
		i := cmd.sent
		cmd.sent++
		s.mu.Unlock()
		out := chunk(sc.Stdout, sc.Chunks, i)
		var b strings.Builder
		b.WriteString(`<rsp:ReceiveResponse>`)
		b.WriteString(`<rsp:Stream Name="stdout" CommandId="` + id + `">` + base64.StdEncoding.EncodeToString([]byte(out)) + `</rsp:Stream>`)
		if i+1 >= sc.Chunks {
			b.WriteString(`<rsp:Stream Name="stderr" CommandId="` + id + `">` + base64.StdEncoding.EncodeToString([]byte(sc.Stderr)) + `</rsp:Stream>`)
			b.WriteString(fmt.Sprintf(`<rsp:CommandState CommandId="%s" State="%s"><rsp:ExitCode>%d</rsp:ExitCode></rsp:CommandState>`, id, winrmexec.StateDone, sc.ExitCode))
		}
		b.WriteString(`</rsp:ReceiveResponse>`)
		reply(w, b.String())
	case winrmexec.ActionSignal:
		if !s.open(shell) {
			s.fault(w, "2150858843", "the shell was not found")
			return
		}
		reply(w, `<rsp:SignalResponse/>`)
	case winrmexec.ActionDelete:
		s.mu.Lock()
		delete(s.shells, shell)
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/soap+xml")
		reply(w, "")
	default:
		s.fault(w, "2150858817", "unsupported action")
	}
}

func (s *Server) open(shell string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.shells[shell]
}

// chunk is the i-th of n near-equal pieces of text.
func chunk(text string, n, i int) string {
	if i >= n {
		return ""
	}
	size := (len(text) + n - 1) / n
	lo := i * size
	if lo > len(text) {
		return ""
	}
	hi := lo + size
	if hi > len(text) {
		hi = len(text)
	}
	return text[lo:hi]
}

func reply(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
	_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"`+
		` xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">`+
		`<s:Header/><s:Body>`+body+`</s:Body></s:Envelope>`)
}

func (s *Server) fault(w http.ResponseWriter, code, message string) {
	w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
	w.WriteHeader(http.StatusInternalServerError)
	var msg strings.Builder
	_ = xml.EscapeText(&msg, []byte(message))
	_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><s:Body><s:Fault>`+
		`<s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:InternalError</s:Value></s:Subcode></s:Code>`+
		`<s:Reason><s:Text xml:lang="en-US">`+msg.String()+`</s:Text></s:Reason>`+
		`<s:Detail><f:WSManFault xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault" Code="`+code+`" Machine="win-01"><f:Message>`+msg.String()+`</f:Message></f:WSManFault></s:Detail>`+
		`</s:Fault></s:Body></s:Envelope>`)
}
