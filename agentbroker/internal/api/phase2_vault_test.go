package api_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec/sshtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/internal/vault"
	"github.com/morandeirachema/pamv2/internal/vault/vaulttest"
)

// TestACredentialSealedBeforePhase2ServesACall is part of PAMv2's Phase 2
// done-when: a credential the agent broker's own vault sealed (a v1: token,
// before the shared vault) still serves an agent's call. The in-process sshd
// accepts only the vaulted password, so an executed call proves the secret
// was opened from the v1: token; the same token moved onto another row's
// credential opens nowhere, because it stays bound to the row it was sealed
// for. (That such a database starts and re-wraps is cmd/pam-broker's
// TestADatabaseFromBeforePhase2.)
func TestACredentialSealedBeforePhase2ServesACall(t *testing.T) {
	ctx := context.Background()
	srv := sshtest.Start(t, "root", "vaulted-pw")
	h := newMCPHarnessWith(t, sshPolicy, func(o *api.Options) { o.SSH = sshexec.Config{Timeout: 5 * time.Second} })

	// asLeftBefore makes a target whose one credential is what a database
	// written before Phase 2 holds: the password, sealed v1: for that row.
	asLeftBefore := func(name, password string) (int64, *store.Credential) {
		var tgt map[string]any
		h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": name, "host": srv.Host, "port": srv.Port}, &tgt), 201)
		id := int64(tgt["id"].(float64))
		h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"username": "root", "secret": "placeholder"}, nil), 201)
		h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)
		creds, err := h.st.ListCredentials(ctx, id)
		if err != nil || len(creds) != 1 {
			t.Fatalf("credentials of %s: %v %v", name, creds, err)
		}
		c := creds[0]
		old, err := vaulttest.SealV1(h.masterKey, password, store.CredentialAAD(id, c.ID))
		if err != nil {
			t.Fatal(err)
		}
		if err := h.st.RotateCredentialSecret(ctx, c.ID, c.SecretEnc, old, time.Now()); err != nil {
			t.Fatal(err)
		}
		c.SecretEnc = old
		return id, &c
	}
	_, sshd := asLeftBefore("sshd", "vaulted-pw")
	if vault.IsCurrent(sshd.SecretEnc) {
		t.Fatal("the credential is not a v1: token")
	}

	sid := h.initialize(h.botKey)
	call := func(target string) map[string]any {
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": target, "command": "uptime"}})
		return callResult(t, out)
	}
	res := call("sshd")
	if res["status"] != "executed" || res["result"].(map[string]any)["output"] != "ran: uptime\n" {
		t.Fatalf("a call with a v1: credential: %v", res)
	}
	if strings.Contains(fmt.Sprint(res), "vaulted-pw") {
		t.Fatal("the credential leaked into the result")
	}

	// The binding to the row holds for a v1: token as for any other: moved onto
	// another target's credential, it does not open there.
	_, twins := asLeftBefore("twins", "vaulted-pw")
	if err := h.st.RotateCredentialSecret(ctx, twins.ID, twins.SecretEnc, sshd.SecretEnc, time.Now()); err != nil {
		t.Fatal(err)
	}
	if res := call("twins"); res["status"] == "executed" {
		t.Fatalf("a v1: token moved to another row opened: %v", res)
	}
}
