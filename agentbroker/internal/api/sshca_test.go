package api_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec/sshtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
	"golang.org/x/crypto/ssh"
)

const sshCAPolicy = `
rules:
  - id: bot-ssh
    tool: ssh_exec
    agents: [bot]
    effect: allow
`

// newSSHCA returns an ed25519 authority as an OpenSSH private key, its public
// key, and one line of the PEM body that no response, row or result may carry.
func newSSHCA(t *testing.T) (string, ssh.PublicKey, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := ssh.NewSignerFromKey(priv)
	text := string(pem.EncodeToMemory(blk))
	return text, signer.PublicKey(), strings.Split(text, "\n")[2]
}

// sshCAHarness is a stack whose ssh connector signs with cfg, plus one call
// helper: make a target on srv with an ssh_ca credential, grant it to bot and
// run uptime there.
func sshCAHarness(t *testing.T, cfg sshexec.Config) (*mcpHarness, func(target, user, caPEM string, srv *sshtest.Server) map[string]any) {
	t.Helper()
	h := newMCPHarnessWith(t, sshCAPolicy, func(o *api.Options) { o.SSH = cfg })
	sid := h.initialize(h.botKey)
	return h, func(target, user, caPEM string, srv *sshtest.Server) map[string]any {
		t.Helper()
		var tgt map[string]any
		h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": target, "host": srv.Host, "port": srv.Port}, &tgt), 201)
		id := int(tgt["id"].(float64))
		h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"username": user, "kind": "ssh_ca", "secret": caPEM}, nil), 201)
		h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": target, "command": "uptime"}})
		return callResult(t, out)
	}
}

// TestSSHCertificates is Phase 34's proof: a host that trusts only the
// vaulted authority runs the agent's command, no password or key it accepts
// exists anywhere, the certificate it saw names the call, and the authority's
// private key never leaves the vault in any response, row or result.
func TestSSHCertificates(t *testing.T) {
	caPEM, caPub, caLine := newSSHCA(t)
	srv := sshtest.StartCA(t, "deploy", caPub)
	h, run := sshCAHarness(t, sshexec.Config{Timeout: 5 * time.Second, CertTTL: 2 * time.Minute})

	// Creation: the public half comes back, the private one never does.
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "pki-host", "host": srv.Host, "port": srv.Port}, &tgt), 201)
	tid := int(tgt["id"].(float64))
	var cred map[string]any
	resp := h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", tid), adminKey, map[string]any{"username": "deploy", "kind": "ssh_ca", "secret": caPEM}, &cred)
	h.want(resp, 201)
	wantLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(caPub)))
	if cred["public_key"] != wantLine || cred["kind"] != "ssh_ca" {
		t.Fatalf("created: %v", cred)
	}
	var listed []map[string]any
	h.want(h.do("GET", fmt.Sprintf("/api/targets/%d/credentials", tid), adminKey, nil, &listed), 200)
	if len(listed) != 1 || listed[0]["public_key"] != wantLine {
		t.Fatalf("listed: %v", listed)
	}
	if raw, _ := json.Marshal([]any{cred, listed}); strings.Contains(string(raw), caLine) || strings.Contains(string(raw), "PRIVATE") {
		t.Fatalf("authority key in a response: %s", raw)
	}

	// What cannot be an authority is refused before anything is sealed.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	encBlk, _ := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("hunter2"))
	for name, bad := range map[string]string{
		"a password": "correct horse battery staple",
		"public key": wantLine,
		"encrypted":  string(pem.EncodeToMemory(encBlk)),
	} {
		resp := h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", tid), adminKey, map[string]any{"username": "deploy", "kind": "ssh_ca", "secret": bad}, nil)
		if resp.StatusCode != 400 {
			t.Fatalf("%s: %d", name, resp.StatusCode)
		}
	}
	var pg map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "pg", "kind": "postgres", "host": "127.0.0.1", "port": 5432, "database": "app"}, &pg), 201)
	if resp := h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", int(pg["id"].(float64))), adminKey, map[string]any{"username": "app", "kind": "ssh_ca", "secret": caPEM}, nil); resp.StatusCode != 400 {
		t.Fatalf("ssh_ca on a postgres target: %d", resp.StatusCode)
	}

	// The call: executed on a host that has no password and no authorized key.
	res := run("cert-host", "deploy", caPEM, srv)
	if res["status"] != "executed" {
		t.Fatalf("%v", res)
	}
	r := res["result"].(map[string]any)
	ci := r["certificate"].(map[string]any)
	callID, _ := res["call_id"].(string)
	if r["output"] != "ran: uptime\n" || callID == "" || ci["key_id"] != "pamvmcp:bot:"+callID {
		t.Fatalf("result %v (call %q)", r, callID)
	}
	certs := srv.Certs()
	if len(certs) != 1 {
		t.Fatalf("host accepted %d certificates", len(certs))
	}
	seen := certs[0]
	window := time.Duration(seen.ValidBefore-seen.ValidAfter) * time.Second // #nosec G115 -- test
	if seen.KeyId != "pamvmcp:bot:"+callID || strings.Join(seen.ValidPrincipals, ",") != "deploy" ||
		fmt.Sprint(seen.Serial) != ci["serial"] || window > 2*time.Minute+30*time.Second || len(seen.Extensions) != 0 {
		t.Fatalf("host saw %+v (window %s)", seen, window)
	}

	// A principal the host does not know, and an authority it does not trust:
	// both refused by the host, reported as an authentication failure.
	refusedBefore := srv.FailedAuths()
	if res := run("root-host", "root", caPEM, srv); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "auth failed") {
		t.Fatalf("another principal: %v", res)
	}
	strangerPEM, _, strangerLine := newSSHCA(t)
	if res := run("stranger-host", "deploy", strangerPEM, srv); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "auth failed") {
		t.Fatalf("another authority: %v", res)
	}
	if srv.FailedAuths()-refusedBefore != 2 || len(srv.Certs()) != 1 {
		t.Fatalf("host refusals %d, accepted %d", srv.FailedAuths()-refusedBefore, len(srv.Certs()))
	}

	// A row whose public half no longer matches its authority is refused
	// before any certificate is presented.
	otherPEM, _, _ := newSSHCA(t)
	rid, _ := h.st.ReserveCredentialID(t.Context())
	enc, _ := h.vault.Encrypt(t.Context(), otherPEM, store.CredentialAAD(int64(tid), rid))
	if err := h.st.CreateCredential(t.Context(), &store.Credential{ID: rid, TargetID: int64(tid), Username: "deploy", Kind: store.CredSSHCA, PublicKey: wantLine, SecretEnc: enc}); err != nil {
		t.Fatal(err)
	}
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", tid), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	authsBefore := srv.FailedAuths()
	sid := h.initialize(h.botKey)
	_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "pki-host", "command": "id", "username": "deploy"}})
	if res := callResult(t, out); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "several credentials") {
		t.Fatalf("two deploy rows: %v", res)
	}
	if err := h.st.DeleteCredential(t.Context(), int64(listed[0]["id"].(float64))); err != nil {
		t.Fatal(err)
	}
	_, out = h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "pki-host", "command": "id"}})
	if res := callResult(t, out); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "inconsistent") {
		t.Fatalf("mismatched authority: %v", res)
	}
	if srv.FailedAuths() != authsBefore {
		t.Fatal("a certificate from a mismatched authority reached the host")
	}

	// The trail names every certificate presented; nothing anywhere carries
	// the authority's private key.
	var evs []map[string]any
	h.want(h.do("GET", "/api/audit", adminKey, nil, &evs), 200)
	var issued []string
	for _, e := range evs {
		d := e["detail"].(string)
		if e["action"] == store.ActionSSHCertIssued {
			if e["actor"] != "bot" {
				t.Fatalf("issued under %v", e["actor"])
			}
			issued = append(issued, d)
		}
		if e["action"] == "credential.create" && strings.Contains(d, "kind:ssh_ca") && !strings.Contains(d, " ca:SHA256:") {
			t.Fatalf("credential.create without the authority's fingerprint: %s", d)
		}
		for _, line := range []string{caLine, strangerLine, "PRIVATE KEY"} {
			if strings.Contains(d, line) {
				t.Fatalf("authority key in the trail: %s", d)
			}
		}
	}
	// cert-host, root-host and stranger-host each had a certificate issued;
	// the mismatched row never got as far.
	if len(issued) != 3 {
		t.Fatalf("issued rows: %v", issued)
	}
	var first string
	for _, d := range issued {
		if strings.Contains(d, "target:cert-host") {
			first = d
		}
	}
	if !strings.Contains(first, fmt.Sprintf("serial:%d", seen.Serial)) || !strings.Contains(first, `key_id:"pamvmcp:bot:`+callID+`"`) ||
		!strings.Contains(first, `principal:"deploy"`) || !strings.Contains(first, "call:"+callID+" ") || !strings.Contains(first, "ca:"+ssh.FingerprintSHA256(caPub)) {
		t.Fatalf("cert-host issuance: %s", first)
	}
	for _, ev := range mustChain(t, h) {
		for _, line := range []string{caLine, strangerLine, "PRIVATE KEY"} {
			if strings.Contains(ev.Detail, line) {
				t.Fatalf("authority key in the chain: %s", ev.Detail)
			}
		}
	}
	if strings.Contains(res["text"].(string), caLine) {
		t.Fatal("authority key in the result")
	}
}

// TestSSHCertificatesRefusedByHost: certificates the host must refuse — signed
// by a clock an hour behind (expired on arrival), or restricted to a network
// the connection does not come from — are refused by the host, not by
// PAMvMCP, and run nothing.
func TestSSHCertificatesRefusedByHost(t *testing.T) {
	caPEM, caPub, _ := newSSHCA(t)
	srv := sshtest.StartCA(t, "deploy", caPub)
	for name, cfg := range map[string]sshexec.Config{
		"expired":        {Timeout: 5 * time.Second, Now: func() time.Time { return time.Now().Add(-time.Hour) }},
		"source-address": {Timeout: 5 * time.Second, CertSourceAddress: "10.0.0.0/8"},
	} {
		t.Run(name, func(t *testing.T) {
			before := srv.FailedAuths()
			_, run := sshCAHarness(t, cfg)
			if res := run("host", "deploy", caPEM, srv); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "auth failed") {
				t.Fatalf("%v", res)
			}
			if srv.FailedAuths() != before+1 {
				t.Fatal("the host did not refuse it")
			}
		})
	}
	if len(srv.Commands()) != 0 {
		t.Fatalf("host ran %v", srv.Commands())
	}
	// Inside the source-address list the same authority works.
	_, run := sshCAHarness(t, sshexec.Config{Timeout: 5 * time.Second, CertSourceAddress: "127.0.0.1/32,::1"})
	if res := run("host", "deploy", caPEM, srv); res["status"] != "executed" {
		t.Fatalf("%v", res)
	}
	if last := srv.Certs()[len(srv.Certs())-1]; last.CriticalOptions["source-address"] != "127.0.0.1/32,::1" {
		t.Fatalf("%v", last.CriticalOptions)
	}
}

// auditlessStore refuses to record certificate issuance, as a trail that is
// down would.
type auditlessStore struct{ *memstore.Memstore }

func (a auditlessStore) AppendAudit(ctx context.Context, e *store.AuditEvent) error {
	if e.Action == store.ActionSSHCertIssued {
		return fmt.Errorf("trail down")
	}
	return a.Memstore.AppendAudit(ctx, e)
}

// TestSSHCertificateNotPresentedUnaudited: a certificate whose issuance
// cannot be recorded is never presented, so no host login exists that the
// trail cannot trace to its call.
func TestSSHCertificateNotPresentedUnaudited(t *testing.T) {
	caPEM, caPub, _ := newSSHCA(t)
	srv := sshtest.StartCA(t, "deploy", caPub)
	h, run := sshCAHarness(t, sshexec.Config{Timeout: 5 * time.Second})
	// Inventory through the healthy replica, the call through one whose trail
	// refuses the issuance row.
	if res := run("host", "deploy", caPEM, srv); res["status"] != "executed" {
		t.Fatalf("%v", res)
	}
	b := newBrokerOver(t, h.st, sshCAPolicy)
	s, err := api.New(auditlessStore{h.st}, h.vault, h.resolver, api.Options{Version: "test", Agents: h.verifier, Broker: b,
		SessionKey: []byte("0123456789abcdef0123456789abcdef"), SSH: sshexec.Config{Timeout: 5 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	down := &mcpHarness{harness: &harness{t: t, srv: hs, st: h.st}, broker: b, vault: h.vault, verifier: h.verifier, resolver: h.resolver, botKey: h.botKey}
	sid := down.initialize(h.botKey)
	_, out := down.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "host", "command": "id"}})
	if res := callResult(t, out); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "certificate not presented") {
		t.Fatalf("%v", res)
	}
	if len(srv.Certs()) != 1 || strings.Join(srv.Commands(), "|") != "uptime" {
		t.Fatalf("host saw %d certificates, ran %v", len(srv.Certs()), srv.Commands())
	}
}
