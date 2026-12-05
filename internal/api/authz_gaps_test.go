package api_test

// Three authorization gaps from the 2026-07-30 sweep, each a case where one path
// to a credential ran gates that a sibling path skipped.

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
)

// TestRotateAndReconcileObeyApproval proves rotation and remediating reconcile
// honour the same four-eyes gate as reveal, checkout and connect.
//
// Both skipped it, so `manage_credentials` alone changed a production password on
// a target the holder could neither connect to nor reveal, outside any approval
// window. The agent-facing rotate_credential tool was gated for exactly this in
// Phase 52c; the human endpoints were not.
func TestRotateAndReconcileObeyApproval(t *testing.T) {
	srv, _ := newTestServerOpts(t, nil, api.Options{RequireApproval: true})
	_, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
		"name": "lnx", "host": "10.0.0.5", "port": 22, "os_type": "linux", "protocol": "ssh"})
	tid := int64(jsonMap(t, td)["id"].(float64))
	_, cd := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{
		"target_id": tid, "username": "root", "secret": "pw"})
	cid := int64(jsonMap(t, cd)["id"].(float64))

	if code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", cid), testAPIKey, nil); code != http.StatusForbidden {
		t.Fatalf("rotate under approval policy: want 403, got %d %s", code, body)
	}
	if code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/reconcile?remediate=true", cid), testAPIKey, nil); code != http.StatusForbidden {
		t.Fatalf("remediating reconcile under approval policy: want 403, got %d %s", code, body)
	}
}

// TestAppSecretGrantObeysCredentialGates proves granting an application a secret
// runs the same gates as revealing it.
//
// The handler's own doc comment says "only a principal who could reveal the secret
// itself may hand it out", but it never loaded the credential — so the grant
// laundered a secret past the approval window, the per-target grants and the
// vendor contract, because GET /v1/app-secrets/{id} then vends the plaintext on
// the app's own grant alone.
func TestAppSecretGrantObeysCredentialGates(t *testing.T) {
	srv, _ := newTestServerOpts(t, nil, api.Options{RequireApproval: true, AppSecretsEnabled: true})
	_, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
		"name": "lnx", "host": "10.0.0.5", "port": 22, "os_type": "linux", "protocol": "ssh"})
	tid := int64(jsonMap(t, td)["id"].(float64))
	_, cd := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{
		"target_id": tid, "username": "root", "secret": "pw"})
	cid := int64(jsonMap(t, cd)["id"].(float64))
	_, ad := do(t, srv, http.MethodPost, "/v1/apps", testAPIKey, map[string]any{"name": "billing"})
	aid := int64(jsonMap(t, ad)["id"].(float64))

	// Reveal is refused without an approved request; the grant must be too, or it
	// is a way around the gate.
	if code, _ := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/reveal", cid), testAPIKey, nil); code != http.StatusForbidden {
		t.Fatalf("reveal under approval policy: want 403, got %d", code)
	}
	if code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/v1/apps/%d/grants", aid), testAPIKey,
		map[string]any{"credential_id": cid}); code != http.StatusForbidden {
		t.Fatalf("app-secret grant under approval policy: want 403, got %d %s", code, body)
	}
}

// TestAgentRequiresOwner proves an agent cannot be created without an owner.
//
// The broker's four-eyes refusal is keyed on the owner, so an ownerless agent
// silently disabled it: one approver could create an agent, have it request a
// privileged tool call, and approve that call themselves.
func TestAgentRequiresOwner(t *testing.T) {
	// The /v1/agents routes exist only with the broker enabled.
	srv, _ := newTestServerOpts(t, nil, brokerOpts(t, &fakeWinRM{}, brokerRules))
	if code, body := do(t, srv, http.MethodPost, "/v1/agents", testAPIKey,
		map[string]any{"name": "ownerless-bot"}); code != http.StatusUnprocessableEntity {
		t.Fatalf("creating an agent with no owner: want 422, got %d %s", code, body)
	}
	if code, body := do(t, srv, http.MethodPost, "/v1/agents", testAPIKey,
		map[string]any{"name": "owned-bot", "owner": "alice"}); code != http.StatusCreated {
		t.Fatalf("creating an agent with an owner: want 201, got %d %s", code, body)
	}
}

// TestAppSecretGrantIsUndoneOnlyByWhoCouldMakeIt proves the two routes that
// change an application's grant ask what the route that makes one asks: may
// this caller retrieve the credential. Granting was gated on that; revoking
// the grant, and setting or clearing its alias, asked only for the
// reveal_secret capability, so somebody whose reach stops at their own safe
// could take any application's access to any credential away. With External
// Secrets in front, a revoked grant or a cleared alias answers 404 and the
// operator deletes the workload's Kubernetes Secret. Found by the 2026-12
// review going through every route a non-administrator can call.
func TestAppSecretGrantIsUndoneOnlyByWhoCouldMakeIt(t *testing.T) {
	srv, _ := newTestServerOpts(t, nil, api.Options{AppSecretsEnabled: true})
	_, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
		"name": "prod-db", "host": "10.0.0.9", "port": 22, "os_type": "linux", "protocol": "ssh"})
	tid := int64(jsonMap(t, td)["id"].(float64))
	_, cd := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{
		"target_id": tid, "username": "app", "secret": "pw"})
	cid := int64(jsonMap(t, cd)["id"].(float64))
	// The target is gated: only its DBA is granted it.
	if code, d := do(t, srv, http.MethodPost, fmt.Sprintf("/api/targets/%d/grants", tid), testAPIKey,
		map[string]any{"subject_type": "user", "subject": "the-dba"}); code != http.StatusCreated {
		t.Fatalf("grant: %d %s", code, d)
	}
	_, ad := do(t, srv, http.MethodPost, "/v1/apps", testAPIKey, map[string]any{"name": "billing"})
	aid := int64(jsonMap(t, ad)["id"].(float64))
	code, gd := do(t, srv, http.MethodPost, fmt.Sprintf("/v1/apps/%d/grants", aid), testAPIKey, map[string]any{"credential_id": cid})
	if code != http.StatusCreated {
		t.Fatalf("app grant: %d %s", code, gd)
	}
	gid := int64(jsonMap(t, gd)["id"].(float64))
	if code, d := do(t, srv, http.MethodPost, fmt.Sprintf("/v1/apps/%d/grants/%d/alias", aid, gid), testAPIKey,
		map[string]any{"alias": "prod-db-password"}); code != http.StatusOK {
		t.Fatalf("alias: %d %s", code, d)
	}

	// Somebody who may reveal secrets in general, and has no grant on this target.
	outsider := seedProfileUser(t, srv, "revealer", "outsider", "reveal_secret", "read_inventory")
	if code, _ := do(t, srv, http.MethodPost, fmt.Sprintf("/v1/apps/%d/grants", aid), outsider, map[string]any{"credential_id": cid}); code != http.StatusForbidden {
		t.Fatalf("the outsider made a grant on a credential they cannot retrieve: %d", code)
	}
	if code, d := do(t, srv, http.MethodPost, fmt.Sprintf("/v1/apps/%d/grants/%d/alias", aid, gid), outsider,
		map[string]any{"alias": ""}); code != http.StatusForbidden {
		t.Errorf("the outsider cleared the alias of a grant they could not have made: %d %s", code, d)
	}
	if code, d := do(t, srv, http.MethodDelete, fmt.Sprintf("/v1/apps/%d/grants/%d", aid, gid), outsider, nil); code != http.StatusForbidden {
		t.Errorf("the outsider revoked a grant they could not have made: %d %s", code, d)
	}
	// It is still there, and an administrator can still undo it.
	_, ld := do(t, srv, http.MethodGet, fmt.Sprintf("/v1/apps/%d/grants", aid), testAPIKey, nil)
	if !strings.Contains(string(ld), "prod-db-password") {
		t.Errorf("the grant or its alias is gone: %s", ld)
	}
	if code, d := do(t, srv, http.MethodDelete, fmt.Sprintf("/v1/apps/%d/grants/%d", aid, gid), testAPIKey, nil); code != http.StatusNoContent {
		t.Errorf("an administrator could not revoke the grant: %d %s", code, d)
	}
}
