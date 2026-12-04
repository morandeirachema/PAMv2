package storetest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testRewrap covers the Phase 29 walk: every vault token of the four kinds is
// visited once with the identifiers its AAD is derived from, a returned token
// replaces the stored one, an unchanged return writes nothing, and an error
// from the callback leaves every token exactly as it was, whichever store.
func testRewrap(t *testing.T, st store.Store) {
	ctx := context.Background()
	tg := mkTarget(t, st, "rw-target")
	for _, tok := range []string{"v1:cred-a", "v1:cred-b"} {
		id, err := st.ReserveCredentialID(ctx)
		must(t, err)
		must(t, st.CreateCredential(ctx, &store.Credential{ID: id, TargetID: tg.ID, Username: "u", Kind: store.CredPassword, SecretEnc: tok}))
	}
	must(t, st.PutKeyMaterial(ctx, "audit_hmac_key", "v1:hmac"))
	must(t, st.PutKeyMaterial(ctx, "audit_sign_seed", "v1:seed"))
	must(t, st.PutCallOutcome(ctx, "call-1", "v1:outcome", time.Now().Add(time.Hour)))
	must(t, st.PutCallResult(ctx, &store.CallResult{CallID: "call-2", SessionID: "sess-a", Agent: "bot", Tool: "ssh_exec", SHA256: "ab", Bytes: 2, Sealed: "v1:result", ExpiresAt: time.Now().Add(time.Hour)}))

	// Every token is visited with its identifiers; a new token replaces it.
	seen := map[string]int{}
	must(t, st.Rewrap(ctx, func(it store.RewrapItem) (string, error) {
		seen[it.Kind]++
		switch it.Kind {
		case store.RewrapCredential:
			if it.TargetID != tg.ID || it.ID == 0 {
				t.Fatalf("credential item without its ids: %+v", it)
			}
		case store.RewrapKeyMaterial:
			if it.Name == "" {
				t.Fatalf("key material item without its name: %+v", it)
			}
		case store.RewrapCallOutcome:
			if it.CallID != "call-1" {
				t.Fatalf("outcome item without its call: %+v", it)
			}
		case store.RewrapCallResult:
			if it.CallID != "call-2" || it.SessionID != "sess-a" {
				t.Fatalf("result item without its call and session: %+v", it)
			}
		default:
			t.Fatalf("unknown kind %q", it.Kind)
		}
		return it.Token + "-new", nil
	}))
	if seen[store.RewrapCredential] != 2 || seen[store.RewrapKeyMaterial] != 2 || seen[store.RewrapCallOutcome] != 1 || seen[store.RewrapCallResult] != 1 {
		t.Fatalf("visits: %v", seen)
	}
	creds, _ := st.ListCredentials(ctx, tg.ID)
	for _, c := range creds {
		got, _ := st.GetCredential(ctx, c.ID)
		if got.SecretEnc != "v1:cred-a-new" && got.SecretEnc != "v1:cred-b-new" {
			t.Fatalf("credential not rewrapped: %q", got.SecretEnc)
		}
	}
	if v, _ := st.GetKeyMaterial(ctx, "audit_sign_seed"); v != "v1:seed-new" {
		t.Fatalf("key material not rewrapped: %q", v)
	}
	if v, _ := st.GetCallOutcome(ctx, "call-1"); v != "v1:outcome-new" {
		t.Fatalf("outcome not rewrapped: %q", v)
	}
	if r, _ := st.GetCallResult(ctx, "call-2"); r == nil || r.Sealed != "v1:result-new" || r.SessionID != "sess-a" {
		t.Fatalf("retained result not rewrapped: %+v", r)
	}

	// Returning the token unchanged is a no-op walk.
	must(t, st.Rewrap(ctx, func(it store.RewrapItem) (string, error) { return it.Token, nil }))
	if v, _ := st.GetKeyMaterial(ctx, "audit_hmac_key"); v != "v1:hmac-new" {
		t.Fatalf("no-op walk changed a token: %q", v)
	}

	// An error part-way leaves EVERY token as it was, including the ones the
	// callback had already rewritten before it failed (pgstore: rollback;
	// memstore: nothing applied).
	boom := errors.New("third key opens under neither")
	n := 0
	err := st.Rewrap(ctx, func(it store.RewrapItem) (string, error) {
		n++
		if n == 3 {
			return "", boom
		}
		return it.Token + "-broken", nil
	})
	if !errors.Is(err, boom) {
		t.Fatalf("callback error not returned: %v", err)
	}
	for _, c := range creds {
		got, _ := st.GetCredential(ctx, c.ID)
		if got.SecretEnc != "v1:cred-a-new" && got.SecretEnc != "v1:cred-b-new" {
			t.Fatalf("a failed walk changed a credential: %q", got.SecretEnc)
		}
	}
	for name, want := range map[string]string{"audit_hmac_key": "v1:hmac-new", "audit_sign_seed": "v1:seed-new"} {
		if v, _ := st.GetKeyMaterial(ctx, name); v != want {
			t.Fatalf("a failed walk changed %s: %q", name, v)
		}
	}
	if v, _ := st.GetCallOutcome(ctx, "call-1"); v != "v1:outcome-new" {
		t.Fatalf("a failed walk changed the outcome: %q", v)
	}
	if r, _ := st.GetCallResult(ctx, "call-2"); r == nil || r.Sealed != "v1:result-new" {
		t.Fatalf("a failed walk changed the retained result: %+v", r)
	}

	// VaultTokens (gap G48) visits the same tokens with the same identifiers,
	// read-only, and stops at the first error.
	visited := map[string]string{}
	must(t, st.VaultTokens(ctx, func(it store.RewrapItem) error {
		visited[it.Kind+"/"+it.Name+it.CallID+fmt.Sprint(it.ID)] = it.Token
		if it.Kind == store.RewrapCredential && (it.TargetID != tg.ID || it.ID == 0) {
			t.Fatalf("credential item without its ids: %+v", it)
		}
		if it.Kind == store.RewrapCallResult && it.SessionID != "sess-a" {
			t.Fatalf("result item without its session: %+v", it)
		}
		return nil
	}))
	if len(visited) != 6 {
		t.Fatalf("VaultTokens visited %d tokens, want 6: %v", len(visited), visited)
	}
	for k, tok := range visited {
		if !strings.HasSuffix(tok, "-new") {
			t.Fatalf("%s: %q", k, tok)
		}
	}
	calls := 0
	if err := st.VaultTokens(ctx, func(store.RewrapItem) error { calls++; return boom }); !errors.Is(err, boom) || calls != 1 {
		t.Fatalf("VaultTokens did not stop at the first error: %v after %d", err, calls)
	}
}
