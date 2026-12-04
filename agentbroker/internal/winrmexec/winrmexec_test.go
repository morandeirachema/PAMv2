package winrmexec_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/winrmexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/winrmexec/winrmtest"
)

const pw = "Vaulted-Pa55word!"

// One call is one shell: Create, Command, Receive until Done, Signal, Delete,
// each with the password as Basic authentication over TLS; output arrives in
// chunks and is reassembled; the exit code is the host's; the command line
// reaches the host exactly as written, XML-special characters and all.
func TestExec(t *testing.T) {
	srv := winrmtest.New(t, "pamsvc", pw)
	cmd := `findstr /c:"<error> & 'fail'" C:\logs\app.log`
	srv.SetScript(cmd, winrmtest.Script{Stdout: "line one\r\nline two\r\nline three\r\n", Stderr: "warning: 1 file skipped\r\n", ExitCode: 3, Chunks: 3})
	res, err := winrmexec.Config{Timeout: 5 * time.Second}.Exec(context.Background(), srv.URL, srv.CA(), "pamsvc", pw, cmd)
	if err != nil {
		t.Fatal(err)
	}
	if res.Stdout != "line one\r\nline two\r\nline three\r\n" || res.Stderr != "warning: 1 file skipped\r\n" || res.ExitCode != 3 || res.Truncated {
		t.Fatalf("result: %+v", res)
	}
	want := []string{winrmexec.ActionCreate, winrmexec.ActionCommand, winrmexec.ActionReceive, winrmexec.ActionReceive, winrmexec.ActionReceive, winrmexec.ActionSignal, winrmexec.ActionDelete}
	reqs := srv.Requests()
	if len(reqs) != len(want) {
		t.Fatalf("requests: %+v", reqs)
	}
	for i, r := range reqs {
		if r.Action != want[i] || r.User != "pamsvc" || !strings.HasPrefix(r.ContentType, "application/soap+xml") {
			t.Fatalf("request %d: %+v, want %s", i, r, want[i])
		}
		if i > 0 && r.ShellID != reqs[1].ShellID {
			t.Fatalf("request %d left the shell: %+v", i, r)
		}
	}
	if reqs[1].Command != cmd || srv.OpenShells() != 0 {
		t.Fatalf("command %q, open shells %d", reqs[1].Command, srv.OpenShells())
	}
	// A large exit code (an NTSTATUS) is kept as it is.
	srv.SetScript("crash.exe", winrmtest.Script{ExitCode: 3221225477})
	if res, err := (winrmexec.Config{Timeout: 5 * time.Second}).Exec(context.Background(), srv.Endpoint(), srv.CA(), "pamsvc", pw, "crash.exe"); err != nil || res.ExitCode != 3221225477 {
		t.Fatalf("crash: %+v %v", res, err)
	}
	// A Receive that waited out its operation timeout is asked again.
	srv.Misbehave(winrmtest.TimedOutFirst)
	srv.SetScript("hostname", winrmtest.Script{Stdout: "WIN-01\r\n"})
	if res, err := (winrmexec.Config{Timeout: 5 * time.Second}).Exec(context.Background(), srv.Endpoint(), srv.CA(), "pamsvc", pw, "hostname"); err != nil || res.Stdout != "WIN-01\r\n" {
		t.Fatalf("after a timed-out receive: %+v %v", res, err)
	}
}

// A wrong password is refused by the host before any shell exists; nothing
// runs and the error carries neither password.
func TestExecWrongPassword(t *testing.T) {
	srv := winrmtest.New(t, "pamsvc", pw)
	_, err := winrmexec.Config{Timeout: 5 * time.Second}.Exec(context.Background(), srv.Endpoint(), srv.CA(), "pamsvc", "wrong-password", "whoami")
	if !errors.Is(err, winrmexec.ErrUnauthorized) || strings.Contains(err.Error(), "wrong-password") || strings.Contains(err.Error(), pw) {
		t.Fatalf("wrong password: %v", err)
	}
	if reqs := srv.Requests(); len(reqs) != 1 || reqs[0].Action != winrmexec.ActionCreate || len(srv.Commands()) != 0 {
		t.Fatalf("requests: %+v", reqs)
	}
}

// Every failure after the shell exists still deletes it: a hung Receive (the
// call's timeout), a command that never finishes, a fault, a malformed or
// entity-laden or oversized answer. None is a crash; the entity is never
// fetched or expanded.
func TestExecFailuresDeleteTheShell(t *testing.T) {
	for _, c := range []struct {
		m    winrmtest.Misbehavior
		want string
	}{
		{winrmtest.HangReceive, "deadline"},
		{winrmtest.NeverDone, "deadline"},
		{winrmtest.FaultOnCommand, "Access is denied"},
		{winrmtest.MalformedReply, "not a SOAP envelope"},
		{winrmtest.EntityReply, "not a SOAP envelope"},
		{winrmtest.OversizedReply, "over the bound"},
	} {
		srv := winrmtest.New(t, "pamsvc", pw)
		srv.SetScript("whoami", winrmtest.Script{Stdout: "win-01\\pamsvc\r\n"})
		srv.Misbehave(c.m)
		start := time.Now()
		res, err := winrmexec.Config{Timeout: 1500 * time.Millisecond}.Exec(context.Background(), srv.Endpoint(), srv.CA(), "pamsvc", pw, "whoami")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("misbehavior %d: %+v %v", c.m, res, err)
		}
		if strings.Contains(err.Error(), "root:") {
			t.Fatalf("an external entity was expanded: %v", err)
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Fatalf("misbehavior %d took %v", c.m, d)
		}
		if srv.OpenShells() != 0 {
			t.Fatalf("misbehavior %d left %d shells open", c.m, srv.OpenShells())
		}
	}
}

// Output is bounded across stdout and stderr together, and says so.
func TestExecOutputBound(t *testing.T) {
	srv := winrmtest.New(t, "pamsvc", pw)
	srv.SetScript("type big.log", winrmtest.Script{Stdout: strings.Repeat("a", 5000), Stderr: strings.Repeat("b", 500), Chunks: 5})
	res, err := winrmexec.Config{Timeout: 5 * time.Second, MaxOutput: 1024}.Exec(context.Background(), srv.Endpoint(), srv.CA(), "pamsvc", pw, "type big.log")
	if err != nil || len(res.Stdout)+len(res.Stderr) != 1024 || !res.Truncated || res.Stderr != "" {
		t.Fatalf("bounded: %d+%d %v %v", len(res.Stdout), len(res.Stderr), res.Truncated, err)
	}
}

// The endpoint is https only; a redirect is never followed (the other origin
// sees nothing); an untrusted certificate is refused; the environment's proxy
// is never used.
func TestExecTransport(t *testing.T) {
	for _, bad := range []string{"http://win-01:5985/wsman", "https://u:p@win-01:5986/wsman", "https://win-01:5986/wsman?x=1",
		"https://win-01:5986/wsman#f", "https://win-01:5986/a/../wsman", "https://win-01:5986/ws%2Fman", "win-01:5986", ""} {
		if _, err := winrmexec.ValidateEndpoint(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if ep, err := winrmexec.ValidateEndpoint("https://win-01:5986"); err != nil || ep != "https://win-01:5986/wsman" {
		t.Fatalf("%q %v", ep, err)
	}
	if winrmexec.ValidateCA([]byte("not pem")) == nil || winrmexec.ValidateCA(nil) != nil {
		t.Fatal("CA rule")
	}

	var elsewhere atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	srv := winrmtest.New(t, "pamsvc", pw)
	srv.RedirectedTo = other.URL + "/wsman"
	srv.Misbehave(winrmtest.RedirectAll)
	if _, err := (winrmexec.Config{Timeout: 5 * time.Second}).Exec(context.Background(), srv.Endpoint(), srv.CA(), "pamsvc", pw, "whoami"); !errors.Is(err, winrmexec.ErrRedirect) || elsewhere.Load() != 0 {
		t.Fatalf("redirect: %v, elsewhere %d", err, elsewhere.Load())
	}

	srv = winrmtest.New(t, "pamsvc", pw)
	if _, err := (winrmexec.Config{Timeout: 5 * time.Second}).Exec(context.Background(), srv.Endpoint(), nil, "pamsvc", pw, "whoami"); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("untrusted certificate: %v", err)
	}
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("https_proxy", "http://127.0.0.1:1")
	srv.SetScript("whoami", winrmtest.Script{Stdout: "ok"})
	if res, err := (winrmexec.Config{Timeout: 5 * time.Second}).Exec(context.Background(), srv.Endpoint(), srv.CA(), "pamsvc", pw, "whoami"); err != nil || res.Stdout != "ok" {
		t.Fatalf("through a configured proxy: %+v %v", res, err)
	}
}
