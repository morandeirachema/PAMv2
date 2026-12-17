package api_test

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/k8s"
	"github.com/morandeirachema/pamv2/internal/k8s/k8stest"
	"github.com/morandeirachema/pamv2/internal/proxy"
	"github.com/morandeirachema/pamv2/internal/session"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// PAMv2's Phase 31 at the API's doors: the credential that mints, a person's
// grant that names namespaces, and the portal's terminal opening a pod
// through the SSH gateway.

// A k8s_token_request credential lives on a kubernetes target only and names
// the service account its tokens are for; no other type takes a template. A
// person's grant names namespaces only on a kubernetes target, and real ones.
func TestMintingCredentialAndNamespacedGrants(t *testing.T) {
	srv, st := newTestServerStore(t)
	ctx := context.Background()
	k := &store.Target{Name: "kind", Host: "kind.example", Port: 6443, Protocol: "kubernetes"}
	if err := st.CreateTarget(ctx, k); err != nil {
		t.Fatal(err)
	}
	sshID := createTestTarget(t, srv, "web-01", "10.0.0.1")
	cred := func(target int64, typ, tmpl string) (int, []byte) {
		return do(t, srv, http.MethodPost, "/api/credentials", testAPIKey,
			map[string]any{"target_id": target, "username": "minter", "secret": "tok", "secret_type": typ, "template": tmpl})
	}
	code, d := cred(k.ID, store.SecretTypeK8sTokenRequest, "pamv2-exec/pamv2-exec")
	if code != http.StatusCreated || jsonMap(t, d)["template"] != "pamv2-exec/pamv2-exec" {
		t.Fatalf("a minting credential: %d %s", code, d)
	}
	for _, c := range []struct {
		target    int64
		typ, tmpl string
	}{
		{k.ID, store.SecretTypeK8sTokenRequest, ""},
		{k.ID, store.SecretTypeK8sTokenRequest, "pamv2-exec"},
		{k.ID, store.SecretTypeK8sTokenRequest, "Bad/x"},
		{sshID, store.SecretTypeK8sTokenRequest, "pamv2-exec/pamv2-exec"},
		{sshID, store.SecretTypePassword, "pamv2-exec/pamv2-exec"},
	} {
		if code, d := cred(c.target, c.typ, c.tmpl); code != http.StatusUnprocessableEntity {
			t.Fatalf("%+v: %d %s", c, code, d)
		}
	}

	grant := func(target int64, body map[string]any) (int, []byte) {
		return do(t, srv, http.MethodPost, fmt.Sprintf("/api/targets/%d/grants", target), testAPIKey, body)
	}
	if code, d := grant(k.ID, map[string]any{"subject_type": "user", "subject": "dana", "namespaces": []string{"payments", "web"}}); code != http.StatusCreated {
		t.Fatalf("a person's namespaced grant: %d %s", code, d)
	}
	auditHas(t, st, "grant.create", `user:dana namespaces:"payments,web"`)
	for name, c := range map[string]struct {
		target int64
		body   map[string]any
	}{
		"on an ssh target":         {sshID, map[string]any{"subject_type": "user", "subject": "dana", "namespaces": []string{"payments"}}},
		"not a namespace":          {k.ID, map[string]any{"subject_type": "user", "subject": "dana", "namespaces": []string{"Pay_ments"}}},
		"a person's justification": {k.ID, map[string]any{"subject_type": "user", "subject": "dana", "justification": "x"}},
	} {
		if code, d := grant(c.target, c.body); code != http.StatusUnprocessableEntity {
			t.Fatalf("%s: %d %s", name, code, d)
		}
	}
}

// k8sTermEnv is the terminal's whole path to a pod: the in-process cluster,
// the target with its minting credential, the gateway with exec sessions on,
// and the API server told where the gateway is.
type k8sTermEnv struct {
	url     string
	st      store.Store
	cluster *k8stest.Server
	tgt     *store.Target
}

func newK8sTermEnv(t *testing.T, execOn bool) (*k8sTermEnv, func(method, path, key string, body any) (int, []byte)) {
	t.Helper()
	ctx := context.Background()
	cluster := k8stest.New(t, "standing")
	cluster.AllowMinting("minter-token", "pamv2-exec/pamv2-exec")
	cluster.AllowBinding("minter-token", "pamv2-exec")
	cluster.AllowExec("pamv2-exec/pamv2-exec")
	cluster.AddPod("payments", "web-0", "web", nil, "")
	u, _ := url.Parse(cluster.URL)
	host, ps, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(ps)

	st := memstore.New()
	key, err := vault.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}
	tgt := &store.Target{Name: "kind-cluster", Host: host, Port: port, Protocol: "kubernetes"}
	if err := st.CreateTarget(ctx, tgt); err != nil {
		t.Fatal(err)
	}
	cred := &store.Credential{TargetID: tgt.ID, Username: "pamv2-exec-minter", SecretType: store.SecretTypeK8sTokenRequest, Template: "pamv2-exec/pamv2-exec"}
	if err := st.CreateCredential(ctx, cred); err != nil {
		t.Fatal(err)
	}
	enc, err := v.Encrypt(ctx, "minter-token", store.CredentialAAD(tgt.ID, cred.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateCredentialSecretEnc(ctx, cred.ID, enc); err != nil {
		t.Fatal(err)
	}
	reg := session.NewRegistry()
	resolver, err := auth.NewResolver(st, testAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	hostKey := termSigner(t)
	px, err := proxy.New(st, v, resolver, proxy.Config{HostKey: hostKey, RecordingDir: t.TempDir(), DialTimeout: 5 * time.Second,
		Sessions: reg, MaxRecordingBytes: 64 << 20, K8sExec: execOn, K8s: k8s.Config{CA: cluster.CA()}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pctx, cancel := context.WithCancel(ctx)
	go func() { _ = px.Serve(pctx, ln) }()
	t.Cleanup(func() { cancel(); ln.Close() })
	srv, _, _ := newTestServerFull(t, nil, st, "", api.Options{Sessions: reg, K8sExecSessions: execOn,
		SSHProxyAddr: ln.Addr().String(), SSHProxyHostKey: hostKey.PublicKey()})
	call := func(method, path, key string, body any) (int, []byte) { return do(t, srv, method, path, key, body) }
	return &k8sTermEnv{url: srv.URL, st: st, cluster: cluster, tgt: tgt}, call
}

// The portal's terminal opens a pod as the gateway does: minted for one pod,
// spent by one session, the person's keystrokes reaching the pod's shell and
// its answers coming back, on a token made for the session and dead when the
// session closes. A pod outside the grants' namespaces is refused by the
// gateway, which decides; with exec sessions off, the mint refuses a pod.
func TestBrowserTerminalOpensAPod(t *testing.T) {
	env, call := newK8sTermEnv(t, true)
	aliceTok := ""
	{
		code, d := call(http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": "alice", "role": "user"})
		if code != http.StatusCreated {
			t.Fatalf("alice: %d %s", code, d)
		}
		aliceTok, _ = jsonMap(t, d)["token"].(string)
	}
	if code, d := call(http.MethodPost, fmt.Sprintf("/api/targets/%d/grants", env.tgt.ID), testAPIKey,
		map[string]any{"subject_type": "user", "subject": "alice", "namespaces": []string{"payments"}}); code != http.StatusCreated {
		t.Fatalf("grant: %d %s", code, d)
	}

	if code, _ := call(http.MethodPost, "/api/ssh-token", aliceTok, map[string]any{"target_id": env.tgt.ID}); code != http.StatusUnprocessableEntity {
		t.Fatalf("a kubernetes terminal with no pod: %d", code)
	}
	code, d := call(http.MethodPost, "/api/ssh-token", aliceTok, map[string]any{"target_id": env.tgt.ID, "pod": "payments/web-0"})
	m := jsonMap(t, d)
	tok, _ := m["token"].(string)
	if code != http.StatusOK || tok == "" || m["pod"] != "payments/web-0" || m["cred_user"] != "pamv2-exec-minter" {
		t.Fatalf("mint: %d %s", code, d)
	}
	auditHas(t, env.st, "ssh.terminal_token", "target:kind-cluster cred_user:pamv2-exec-minter ttl:1m0s pod:payments/web-0")

	ws := "ws" + strings.TrimPrefix(env.url, "http") + fmt.Sprintf("/api/targets/%d/ssh/terminal?token=%s&pod=%s&cols=100&rows=30",
		env.tgt.ID, url.QueryEscape(tok), url.QueryEscape("payments/web-0"))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, _, err := wsDial(ctx, ws, &websocket.DialOptions{Subprotocols: []string{"pamv1-terminal"}})
	if err != nil {
		t.Fatalf("open terminal: %v", err)
	}
	readUntil(t, conn, "$ ", 15*time.Second)
	if err := conn.Write(ctx, websocket.MessageBinary, []byte("hostname\r")); err != nil {
		t.Fatal(err)
	}
	readUntil(t, conn, "ran:hostname", 15*time.Second)
	conn.Close(websocket.StatusNormalClosure, "done")
	if !waitAudit(env.st, "k8s.token_ended", "outcome:deleted", 15*time.Second) {
		t.Fatal("the session's token was not ended with the terminal")
	}
	minted := env.cluster.Minted()
	if len(minted) != 1 || env.cluster.TokenValid(minted[0].Token) || len(env.cluster.Secrets()) != 0 {
		t.Fatalf("the token outlived the terminal: %+v", minted)
	}
	e := env.cluster.Execs()
	if len(e) != 1 || !e[0].TTY || e[0].Resizes[0] != [2]int{100, 30} {
		t.Fatalf("the exec: %+v", e)
	}

	// A pod in a namespace alice's grant does not name: the mint answers (the
	// gateway decides), and the gateway refuses.
	code, d = call(http.MethodPost, "/api/ssh-token", aliceTok, map[string]any{"target_id": env.tgt.ID, "pod": "kube-system/etcd-0"})
	if code != http.StatusOK {
		t.Fatalf("mint: %d %s", code, d)
	}
	tok, _ = jsonMap(t, d)["token"].(string)
	ws = "ws" + strings.TrimPrefix(env.url, "http") + fmt.Sprintf("/api/targets/%d/ssh/terminal?token=%s&pod=%s",
		env.tgt.ID, url.QueryEscape(tok), url.QueryEscape("kube-system/etcd-0"))
	if conn, _, err := wsDial(ctx, ws, &websocket.DialOptions{Subprotocols: []string{"pamv1-terminal"}}); err == nil {
		_, _, rerr := conn.Read(ctx)
		if websocket.CloseStatus(rerr) != websocket.StatusPolicyViolation {
			t.Fatalf("a pod outside the grant: %v", rerr)
		}
	}
	if !waitAudit(env.st, "session.denied", "namespace:kube-system reason:namespace-not-granted", 15*time.Second) {
		t.Fatal("the gateway did not refuse the namespace")
	}
	if len(env.cluster.Execs()) != 1 {
		t.Fatal("a second exec was opened")
	}

	off, offCall := newK8sTermEnv(t, false)
	if code, d := offCall(http.MethodPost, "/api/ssh-token", testAPIKey, map[string]any{"target_id": off.tgt.ID, "pod": "payments/web-0"}); code != http.StatusUnprocessableEntity {
		t.Fatalf("exec sessions off: %d %s", code, d)
	}
}
