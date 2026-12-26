package proxy_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/cmdguard"
	"github.com/morandeirachema/pamv2/internal/k8s"
	"github.com/morandeirachema/pamv2/internal/k8s/k8stest"
	"github.com/morandeirachema/pamv2/internal/proxy"
	"github.com/morandeirachema/pamv2/internal/session"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/testutil"
)

// PAMv2's Phase 31: a person's shell in a pod, through the SSH gateway.

const (
	k8sMinterToken   = "the-vaulted-minting-token"
	k8sStandingToken = "a-standing-bearer-token"
	k8sDanaToken     = "pamt-dana-token"
	k8sSA            = "pamv2-exec/pamv2-exec"
)

type k8sFixture struct {
	srv      *k8stest.Server
	st       store.Store
	addr     string
	recDir   string
	sessions *session.Registry
	live     *session.Hub
	target   *store.Target
}

// newK8sFixture is a cluster (the in-process API server: a minter that may
// mint for pamv2-exec and bind in its namespace, pamv2-exec allowed to exec,
// pods payments/web-0 and kube-system/etcd-0), the kubernetes target
// kind-cluster with a standing k8s_token AND a k8s_token_request credential,
// dana (a user) granted it for namespace payments, and the gateway with exec
// sessions on, unless opt says otherwise.
func newK8sFixture(t *testing.T, opt func(*proxy.Config)) *k8sFixture {
	t.Helper()
	return newK8sFixtureMinting(t, opt, k8sMinterToken)
}

// newK8sFixtureMinting is newK8sFixture with the vaulted minting token named;
// only k8sMinterToken may bind.
func newK8sFixtureMinting(t *testing.T, opt func(*proxy.Config), minter string) *k8sFixture {
	t.Helper()
	return newK8sFixtureWrapped(t, opt, minter, nil)
}

// newK8sFixtureWrapped is newK8sFixtureMinting with the gateway's store seen
// through wrap (the fixture's own reads stay on the store itself).
func newK8sFixtureWrapped(t *testing.T, opt func(*proxy.Config), minter string, wrap func(store.Store) store.Store) *k8sFixture {
	t.Helper()
	srv := k8stest.New(t, k8sStandingToken)
	srv.AllowMinting(k8sMinterToken, k8sSA)
	srv.AllowMinting("mint-only", k8sSA)
	srv.AllowBinding(k8sMinterToken, "pamv2-exec")
	srv.AllowExec(k8sSA)
	srv.AddPod("payments", "web-0", "web", nil, "")
	srv.AddPod("kube-system", "etcd-0", "etcd", nil, "")
	u, _ := url.Parse(srv.URL)
	host, portS, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portS)

	ctx := context.Background()
	st := memstore.New()
	v := mustVault(t)
	target := &store.Target{Name: "kind-cluster", Host: host, Port: port, Protocol: "kubernetes"}
	if err := st.CreateTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	// The standing bearer comes first: a pod login must never pick it.
	for _, c := range []struct{ user, typ, tmpl, secret string }{
		{"standing", store.SecretTypeK8sToken, "", k8sStandingToken},
		{"pamv2-exec-minter", store.SecretTypeK8sTokenRequest, k8sSA, minter},
	} {
		cred := &store.Credential{TargetID: target.ID, Username: c.user, SecretType: c.typ, Template: c.tmpl}
		if err := st.CreateCredential(ctx, cred); err != nil {
			t.Fatal(err)
		}
		enc, err := v.Encrypt(ctx, c.secret, store.CredentialAAD(target.ID, cred.ID))
		if err != nil {
			t.Fatal(err)
		}
		if err := st.UpdateCredentialSecretEnc(ctx, cred.ID, enc); err != nil {
			t.Fatal(err)
		}
	}
	sum := sha256.Sum256([]byte(k8sDanaToken))
	if err := st.CreateUser(ctx, &store.User{Username: "dana", Role: "user", TokenHash: hex.EncodeToString(sum[:])}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateTargetGrant(ctx, &store.TargetGrant{TargetID: target.ID, SubjectType: "user", Subject: "dana", Namespaces: []string{"payments"}}); err != nil {
		t.Fatal(err)
	}
	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	f := &k8sFixture{srv: srv, st: st, recDir: t.TempDir(), sessions: session.NewRegistry(), live: session.NewHub(), target: target}
	cfg := proxy.Config{HostKey: mustSigner(t), RecordingDir: f.recDir, DialTimeout: 5 * time.Second,
		Sessions: f.sessions, Live: f.live, K8sExec: true, K8s: k8s.Config{CA: srv.CA()}}
	if opt != nil {
		opt(&cfg)
	}
	var gw store.Store = st
	if wrap != nil {
		gw = wrap(st)
	}
	px, err := proxy.New(gw, v, resolver, cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.addr = serveProxy(t, px)
	return f
}

// run opens a session as login with password and runs one command,
// returning stdout, stderr and the exit status (-1 for a refused request).
func (f *k8sFixture) run(t *testing.T, login, password, cmd string) (string, string, int) {
	t.Helper()
	c, err := dialProxy(t, f.addr, login, password)
	if err != nil {
		t.Fatalf("dial %s: %v", login, err)
	}
	defer c.Close()
	sess, err := c.NewSession()
	if err != nil {
		return "", err.Error(), -1
	}
	defer sess.Close()
	var out, errb strings.Builder
	sess.Stdout, sess.Stderr = &out, &errb
	err = sess.Run(cmd)
	var exit *ssh.ExitError
	switch {
	case err == nil:
		return out.String(), errb.String(), 0
	case errors.As(err, &exit):
		return out.String(), errb.String(), exit.ExitStatus()
	}
	return out.String(), errb.String() + err.Error(), -1
}

// detail returns the detail of the newest audit row of action, or "".
func (f *k8sFixture) detail(t *testing.T, action string) string {
	t.Helper()
	events, err := f.st.ListAudit(context.Background(), 500)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.Action == action {
			return e.Detail
		}
	}
	return ""
}

// The flagship: dana runs a command in a pod. The cluster saw exactly one
// exec, as the template's service account, on a token minted for this
// session and bound to a Secret made for it; neither the standing bearer nor
// the minting token opened anything but what they are for; the token is on
// record before it was used, under the session's id, and is dead once the
// session ends, its Secret gone. What the pod printed reached dana and the
// recording; the token reached neither.
func TestK8sExecSession(t *testing.T) {
	f := newK8sFixture(t, nil)
	out, errOut, code := f.run(t, "payments/web-0@kind-cluster", k8sDanaToken, "ls /")
	if out != "ran:ls /\n" || errOut != "err:ls /\n" || code != 0 {
		t.Fatalf("exec: out %q err %q code %d", out, errOut, code)
	}
	waitForAuditDetail(t, f.st, "k8s.token_ended", "outcome:deleted")
	waitForAuditDetail(t, f.st, "session.end", "target:kind-cluster protocol:kubernetes")

	execs := f.srv.Execs()
	minted := f.srv.Minted()
	if len(execs) != 1 || len(minted) != 1 {
		t.Fatalf("execs %d, minted %d", len(execs), len(minted))
	}
	e, m := execs[0], minted[0]
	if e.Bearer != m.Token || e.ServiceAccount != k8sSA || e.Namespace != "payments" || e.Pod != "web-0" || e.TTY ||
		strings.Join(e.Command, " ") != "/bin/sh -c ls /" {
		t.Fatalf("the exec the cluster saw: %+v", e)
	}
	if m.ServiceAccount != k8sSA || m.Seconds != k8s.MinTokenSeconds || !strings.HasPrefix(m.BoundSecret, "pamv2-exec/pamv2-session-") {
		t.Fatalf("the token: %+v", m)
	}
	if f.srv.TokenValid(m.Token) || len(f.srv.Secrets()) != 0 {
		t.Fatal("the session's token outlived the session")
	}
	for _, r := range f.srv.Requests() {
		switch {
		case r.Auth == "Bearer "+k8sStandingToken:
			t.Fatalf("the standing bearer was used: %s %s", r.Method, r.Path)
		case r.Auth == "Bearer "+k8sMinterToken && !strings.HasSuffix(r.Path, "/serviceaccounts/pamv2-exec/token") && !strings.Contains(r.Path, "/namespaces/pamv2-exec/secrets"):
			t.Fatalf("the minting token reached %s %s", r.Method, r.Path)
		}
	}

	start, issued, ended := f.detail(t, "session.start"), f.detail(t, "k8s.token_issued"), f.detail(t, "k8s.token_ended")
	if !strings.Contains(start, "protocol:kubernetes pod:payments/web-0") || !strings.Contains(start, "cred_user:pamv2-exec-minter") {
		t.Fatalf("session.start = %q", start)
	}
	secret := strings.TrimPrefix(m.BoundSecret, "pamv2-exec/")
	sid := strings.TrimPrefix(secret, "pamv2-session-")
	if !strings.Contains(issued, "target:kind-cluster pod:payments/web-0 service_account:"+k8sSA+" minted_by:pamv2-exec-minter expires_at:") ||
		!strings.Contains(issued, "bound:secret/pamv2-exec/"+secret) || !strings.HasSuffix(issued, " session:"+sid) || !strings.HasSuffix(start, " session:"+sid) {
		t.Fatalf("k8s.token_issued = %q (session.start %q)", issued, start)
	}
	if !strings.Contains(ended, "bound:secret/pamv2-exec/"+secret+" outcome:deleted") {
		t.Fatalf("k8s.token_ended = %q", ended)
	}
	if x := f.detail(t, "k8s.exec"); !strings.Contains(x, `cmd:"kubectl exec -i web-0 -n payments -- ls /"`) || !strings.Contains(x, "tty:false") {
		t.Fatalf("k8s.exec = %q", x)
	}
	// The order of the record: the command on record, then the token, then
	// its end.
	var order []string
	events, _ := f.st.ListAudit(context.Background(), 500)
	for i := len(events) - 1; i >= 0; i-- {
		switch events[i].Action {
		case "session.start", "k8s.exec", "k8s.token_issued", "k8s.token_ended", "session.record", "session.end":
			order = append(order, events[i].Action)
		}
	}
	if strings.Join(order, ",") != "session.start,k8s.exec,k8s.token_issued,k8s.token_ended,session.record,session.end" {
		t.Fatalf("the record's order: %v", order)
	}

	rec := fieldAfter(f.detail(t, "session.record"), "file:")
	b, err := os.ReadFile(rec)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "ran:ls /") || !strings.Contains(string(b), "kubectl exec -i web-0 -n payments -- ls /") ||
		strings.Contains(string(b), m.Token) || strings.Contains(string(b), k8sMinterToken) {
		t.Fatalf("the recording: %q", b)
	}
}

// A shell: a terminal of the size the client asked, resized when it changes,
// what is typed reaching the pod, the shell's exit code coming back; listed,
// and watchable by a supervisor, while it runs.
func TestK8sExecShell(t *testing.T) {
	f := newK8sFixture(t, nil)
	c, err := dialProxy(t, f.addr, "payments/web-0@kind-cluster", k8sDanaToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.RequestPty("xterm", 40, 120, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	in, _ := sess.StdinPipe()
	outR, _ := sess.StdoutPipe()
	if err := sess.Shell(); err != nil {
		t.Fatal(err)
	}
	var got strings.Builder
	buf := make([]byte, 512)
	until := func(want string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !strings.Contains(got.String(), want) {
			if time.Now().After(deadline) {
				t.Fatalf("never saw %q in %q", want, got.String())
			}
			n, err := outR.Read(buf)
			got.Write(buf[:n])
			if err != nil {
				t.Fatalf("read: %v (have %q)", err, got.String())
			}
		}
	}
	until("$ ")
	var sid string
	for _, s := range f.sessions.List() {
		if s.Protocol == "kubernetes" && s.Actor == "dana" && s.Target == "kind-cluster" {
			sid = s.ID
		}
	}
	if sid == "" {
		t.Fatalf("the session is not listed: %+v", f.sessions.List())
	}
	frames, cancel := f.live.Subscribe(sid)
	defer cancel()
	_ = sess.WindowChange(50, 160)
	_, _ = io.WriteString(in, "hostname\r")
	until("ran:hostname")
	watched := ""
	testutil.WaitFor(t, 3*time.Second, func() bool {
		for {
			select {
			case b := <-frames:
				watched += string(b)
			default:
				return strings.Contains(watched, "ran:hostname")
			}
		}
	})
	// A resize travels beside what is typed, not before it: the shell ends
	// only once the pod has the new size.
	testutil.WaitFor(t, 3*time.Second, func() bool { return len(f.srv.Execs()[0].Resizes) >= 2 })
	_, _ = io.WriteString(in, "exit 4\r")
	var exit *ssh.ExitError
	if err := sess.Wait(); !errors.As(err, &exit) || exit.ExitStatus() != 4 {
		t.Fatalf("the shell's end: %v", err)
	}
	e := f.srv.Execs()[0]
	if !e.TTY || strings.Join(e.Command, " ") != "/bin/sh" || len(e.Resizes) < 2 || e.Resizes[0] != [2]int{120, 40} || e.Resizes[len(e.Resizes)-1] != [2]int{160, 50} {
		t.Fatalf("the exec the cluster saw: %+v", e)
	}
	waitForAuditDetail(t, f.st, "k8s.exec", `tty:true cmd:"kubectl exec -it web-0 -n payments -- /bin/sh"`)
	waitForAuditDetail(t, f.st, "k8s.token_ended", "outcome:deleted")
}

// A supervisor's kill ends the session in the pod as it ends an SSH session,
// and the token with it.
func TestK8sExecKilled(t *testing.T) {
	f := newK8sFixture(t, nil)
	c, err := dialProxy(t, f.addr, "payments/web-0@kind-cluster", k8sDanaToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- sess.Run("sleep") }()
	var sid string
	testutil.WaitFor(t, 5*time.Second, func() bool {
		for _, s := range f.sessions.List() {
			if s.Protocol == "kubernetes" && len(f.srv.Execs()) == 1 {
				sid = s.ID
			}
		}
		return sid != ""
	})
	if !f.sessions.Kill(sid) {
		t.Fatal("the session could not be killed")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the killed session did not end")
	}
	waitForAuditDetail(t, f.st, "k8s.token_ended", "outcome:deleted")
	if m := f.srv.Minted(); len(m) != 1 || f.srv.TokenValid(m[0].Token) {
		t.Fatal("the killed session's token is still accepted")
	}
}

// safeMember puts kind-cluster in a safe of which dana is a member with
// exactly perms (none: an explicitly empty set).
func safeMember(perms ...string) func(t *testing.T, f *k8sFixture) {
	return func(t *testing.T, f *k8sFixture) {
		t.Helper()
		ctx := context.Background()
		sf := &store.Safe{Name: "ops"}
		if err := f.st.CreateSafe(ctx, sf); err != nil {
			t.Fatal(err)
		}
		if err := f.st.AssignTargetSafe(ctx, f.target.ID, &sf.ID); err != nil {
			t.Fatal(err)
		}
		if perms == nil {
			perms = []string{}
		}
		if err := f.st.AddSafeMember(ctx, &store.SafeMember{SafeID: sf.ID, SubjectType: "user", Subject: "dana", Permissions: perms}); err != nil {
			t.Fatal(err)
		}
	}
}

// Every door refuses before anything is made in the cluster: a namespace no
// grant names; a login naming no pod; a deployment with exec sessions off; a
// command the deny list forbids; a restriction rule that kills; a target whose
// rights leave no shell; a non-human principal; and a minter that may not
// bind, which refuses rather than mint a token the session could outlive. In
// each, no exec was opened, and only the last asked for anything.
func TestK8sExecRefusals(t *testing.T) {
	type check struct {
		name, login, password, cmd string
		shell                      bool
		opt                        func(*proxy.Config)
		setup                      func(t *testing.T, f *k8sFixture)
		action, want               string
	}
	agentSum := sha256.Sum256([]byte("pamt-agent-token"))
	checks := []check{
		{name: "namespace not granted", login: "kube-system/etcd-0@kind-cluster", password: k8sDanaToken, cmd: "id",
			action: "session.denied", want: "namespace:kube-system reason:namespace-not-granted"},
		// The review's finding 1: dana's only use grant names payments; a
		// membership of the target's safe that may not open a session
		// (approve, retrieve, nothing) names no namespace and widens nothing.
		{name: "an approve-only safe membership", login: "kube-system/etcd-0@kind-cluster", password: k8sDanaToken, cmd: "id",
			setup:  safeMember("approve"),
			action: "session.denied", want: "namespace:kube-system reason:namespace-not-granted"},
		{name: "a retrieve-only safe membership", login: "kube-system/etcd-0@kind-cluster", password: k8sDanaToken, cmd: "id",
			setup:  safeMember("retrieve"),
			action: "session.denied", want: "namespace:kube-system reason:namespace-not-granted"},
		{name: "an empty safe membership", login: "kube-system/etcd-0@kind-cluster", password: k8sDanaToken, cmd: "id",
			setup:  safeMember(),
			action: "session.denied", want: "namespace:kube-system reason:namespace-not-granted"},
		{name: "no pod", login: "kind-cluster", password: k8sDanaToken, cmd: "id",
			action: "session.denied", want: "reason:protocol-not-proxyable why:no-pod"},
		{name: "exec sessions off", login: "payments/web-0@kind-cluster", password: k8sDanaToken, cmd: "id",
			opt:    func(c *proxy.Config) { c.K8sExec = false },
			action: "session.denied", want: "why:k8s-exec-off"},
		{name: "a bent pod name", login: "payments/../x@kind-cluster", password: k8sDanaToken, cmd: "id",
			action: "session.denied", want: "reason:\"a pod is named"},
		{name: "the deny list", login: "payments/web-0@kind-cluster", password: k8sDanaToken, cmd: "rm -rf /",
			opt: func(c *proxy.Config) {
				g, err := cmdguard.New([]string{`rm\s+-rf`})
				if err != nil {
					panic(err)
				}
				c.CommandGuard = g
			},
			action: "command.blocked", want: `cmd:"kubectl exec -i web-0 -n payments -- rm -rf /"`},
		{name: "no exec at all", login: "payments/web-0@kind-cluster", password: k8sDanaToken, shell: true,
			opt: func(c *proxy.Config) {
				g, err := cmdguard.New([]string{`^kubectl exec `})
				if err != nil {
					panic(err)
				}
				c.CommandGuard = g
			},
			action: "command.blocked", want: `cmd:"kubectl exec -it web-0 -n payments -- /bin/sh"`},
		{name: "a restriction rule", login: "payments/web-0@kind-cluster", password: k8sDanaToken, cmd: "shutdown now",
			setup: func(t *testing.T, f *k8sFixture) {
				if err := f.st.CreateRestrictionRule(context.Background(), &store.RestrictionRule{SubjectType: "user", Subject: "dana",
					Subprotocol: "kubernetes", Pattern: `shutdown`, Action: "kill"}); err != nil {
					t.Fatal(err)
				}
			},
			action: "restriction.killed", want: "pattern:"},
		{name: "no shell right", login: "payments/web-0@kind-cluster", password: k8sDanaToken, shell: true,
			setup: func(t *testing.T, f *k8sFixture) {
				f.target.Rights = store.RightSSHExec
				if err := f.st.UpdateTarget(context.Background(), f.target); err != nil {
					t.Fatal(err)
				}
			},
			action: "session.right_denied", want: "right:ssh_shell"},
	}
	for _, c := range checks {
		t.Run(c.name, func(t *testing.T) {
			f := newK8sFixture(t, c.opt)
			if c.setup != nil {
				c.setup(t, f)
			}
			if c.shell {
				cl, err := dialProxy(t, f.addr, c.login, c.password)
				if err != nil {
					t.Fatal(err)
				}
				defer cl.Close()
				if sess, err := cl.NewSession(); err == nil {
					_ = sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{})
					if err := sess.Shell(); err == nil {
						t.Fatal("the shell opened")
					}
				}
			} else if out, _, code := f.run(t, c.login, c.password, c.cmd); code == 0 {
				t.Fatalf("the command ran: %q", out)
			}
			waitForAuditDetail(t, f.st, c.action, c.want)
			if len(f.srv.Execs()) != 0 || len(f.srv.Minted()) != 0 || len(f.srv.Secrets()) != 0 {
				t.Fatalf("something reached the cluster: execs %v minted %v", f.srv.Execs(), f.srv.Minted())
			}
		})
	}

	// An agent is no person: whatever a key of the agent role is presented
	// as, the gateway opens it nothing (no CapConnect), and the agent broker
	// has no tool that opens pods/exec (TestNoAgentToolOpensPodsExec).
	t.Run("an agent", func(t *testing.T) {
		f := newK8sFixture(t, nil)
		if err := f.st.CreateUser(context.Background(), &store.User{Username: "ops-bot", Role: string(auth.RoleAgent), TokenHash: hex.EncodeToString(agentSum[:])}); err != nil {
			t.Fatal(err)
		}
		if c, err := dialProxy(t, f.addr, "payments/web-0@kind-cluster", "pamt-agent-token"); err == nil {
			if sess, err := c.NewSession(); err == nil {
				if err := sess.Run("id"); err == nil {
					t.Fatal("an agent's key opened a session in a pod")
				}
			}
			c.Close()
		}
		if len(f.srv.Execs()) != 0 || len(f.srv.Minted()) != 0 {
			t.Fatal("an agent's key reached the cluster")
		}
		p := &auth.Principal{Name: "ops-bot", Role: auth.RoleAgent, Roles: []auth.Role{auth.RoleAgent}}
		if p.Can(auth.CapConnect) {
			t.Fatal("the agent role may connect")
		}
	})

	t.Run("a minter that may not bind", func(t *testing.T) {
		f := newK8sFixtureMinting(t, nil, "mint-only")
		out, errOut, code := f.run(t, "payments/web-0@kind-cluster", k8sDanaToken, "id")
		if code == 0 || !strings.Contains(errOut, "the session's token could not be made") {
			t.Fatalf("out %q err %q code %d", out, errOut, code)
		}
		waitForAuditDetail(t, f.st, "session.error", "reason:token-failed step:secret")
		if len(f.srv.Execs()) != 0 || len(f.srv.Minted()) != 0 {
			t.Fatal("a token was minted without a binding")
		}
	})
}

// heldAudit holds one audit action's write until released, telling when it
// arrived.
type heldAudit struct {
	store.Store
	action           string
	arrived, release chan struct{}
}

func (h *heldAudit) AppendAudit(ctx context.Context, e *store.AuditEvent) error {
	if e.Action == h.action {
		select {
		case h.arrived <- struct{}{}:
		default:
		}
		<-h.release
	}
	return h.Store.AppendAudit(ctx, e)
}

// The review's finding 3: a kill that lands while the session's token is
// being made (here: held at its record, between the TokenRequest and the
// dial) stops the session there. No exec reaches the cluster, the Secret is
// deleted and the token with it, and the record says why.
func TestK8sExecKilledWhileItsTokenIsMade(t *testing.T) {
	held := &heldAudit{action: "k8s.token_issued", arrived: make(chan struct{}, 1), release: make(chan struct{})}
	f := newK8sFixtureWrapped(t, nil, k8sMinterToken, func(st store.Store) store.Store { held.Store = st; return held })
	released := false
	release := func() {
		if !released {
			released = true
			close(held.release)
		}
	}
	defer release()
	c, err := dialProxy(t, f.addr, "payments/web-0@kind-cluster", k8sDanaToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- sess.Run("touch /tmp/after-kill") }()
	select {
	case <-held.arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the token was never recorded")
	}
	var sid string
	for _, s := range f.sessions.List() {
		if s.Protocol == "kubernetes" {
			sid = s.ID
		}
	}
	if sid == "" || !f.sessions.Kill(sid) {
		t.Fatal("the session could not be killed")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the killed session did not end")
	}
	time.Sleep(200 * time.Millisecond) // the gateway sees its connection gone
	release()
	waitForAuditDetail(t, f.st, "k8s.token_ended", "outcome:deleted")
	if n := len(f.srv.Execs()); n != 0 {
		t.Fatalf("%d exec(s) reached the cluster after the kill", n)
	}
	waitForAuditDetail(t, f.st, "session.error", "pod:payments/web-0 reason:ended-before-exec")
	if m := f.srv.Minted(); len(m) != 1 || f.srv.TokenValid(m[0].Token) || len(f.srv.Secrets()) != 0 {
		t.Fatal("the killed session's token outlived it")
	}
}

// The review's finding 6: a target may hold several minting credentials, its
// exec sessions' and the agent broker's own. A pod login then names the one
// its token is minted with, after the pod as an SSH login names an account:
// unnamed it is refused and told how; named it runs on that one; a name the
// target does not hold is refused. Nothing reaches the cluster for a refusal.
func TestK8sExecNamesItsMinter(t *testing.T) {
	f := newK8sFixture(t, nil)
	ctx := context.Background()
	agents := &store.Credential{TargetID: f.target.ID, Username: "pamv2-agent-minter", SecretType: store.SecretTypeK8sTokenRequest, Template: "pamv2-agent-tools/pamv2-agent-tools"}
	if err := f.st.CreateCredential(ctx, agents); err != nil {
		t.Fatal(err)
	}
	if out, _, code := f.run(t, "payments/web-0@kind-cluster", k8sDanaToken, "id"); code == 0 {
		t.Fatalf("an unnamed minter among two ran: %q", out)
	}
	waitForAuditDetail(t, f.st, "session.denied", "k8s_token_request credentials; name one")
	if out, _, code := f.run(t, "payments/web-0@nobody@kind-cluster", k8sDanaToken, "id"); code == 0 {
		t.Fatalf("a minter the target does not hold ran: %q", out)
	}
	waitForAuditDetail(t, f.st, "session.denied", "has no k8s_token_request credential named")
	if len(f.srv.Execs()) != 0 || len(f.srv.Minted()) != 0 {
		t.Fatal("a refused login reached the cluster")
	}
	out, _, code := f.run(t, "payments/web-0@pamv2-exec-minter@kind-cluster", k8sDanaToken, "id")
	if code != 0 || out != "ran:id\n" {
		t.Fatalf("the named minter: %q %d", out, code)
	}
	if m := f.srv.Minted(); len(m) != 1 || m[0].ServiceAccount != k8sSA {
		t.Fatalf("minted: %+v", m)
	}
	waitForAuditDetail(t, f.st, "session.start", "cred_user:pamv2-exec-minter mode:interactive protocol:kubernetes pod:payments/web-0")
}
