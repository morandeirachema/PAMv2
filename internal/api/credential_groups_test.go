package api_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/rotate"
	"github.com/morandeirachema/pamv2/internal/store"
)

// fleet is a set of targets, each with its own current password, as a group
// rotation sees them. A rotation must present the target's current password,
// as a real one does, and a target can be told to refuse.
type fleet struct {
	mu      sync.Mutex
	pw      map[string]string // target name -> current password
	refuses map[string]bool
}

func newFleet() *fleet { return &fleet{pw: map[string]string{}, refuses: map[string]bool{}} }

func (f *fleet) Rotate(_ context.Context, t store.Target, _, old, newSecret string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refuses[t.Name] {
		return fmt.Errorf("%s: permission denied", t.Name)
	}
	if f.pw[t.Name] != old {
		return fmt.Errorf("%s: authentication failed", t.Name)
	}
	f.pw[t.Name] = newSecret
	return nil
}

func (f *fleet) Verify(_ context.Context, t store.Target, _, secret string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pw[t.Name] != secret {
		return fmt.Errorf("%s: authentication failed", t.Name)
	}
	return nil
}

func (f *fleet) get(name string) string { f.mu.Lock(); defer f.mu.Unlock(); return f.pw[name] }

// groupFixture is a server with three password credentials on three targets,
// each target holding its credential's password, all in one group.
func groupFixture(t *testing.T) (srv *httptest.Server, do2 func(method, path string, body any) (int, []byte), f *fleet, st store.Store, creds []int64, groupID int64) {
	t.Helper()
	f = newFleet()
	s, st := newTestServerOpts(t, nil, api.Options{
		Rotators: map[string]rotate.Rotator{"ssh": f}, Verifiers: map[string]rotate.Verifier{"ssh": f},
		SecretVersions: 3,
	})
	do2 = func(method, path string, body any) (int, []byte) {
		t.Helper()
		return do(t, s, method, path, testAPIKey, body)
	}
	for _, pw := range []string{"node-a-pw", "node-b-pw", "node-c-pw"} {
		creds = append(creds, seedTargetCred(t, s, "ssh", "", pw))
		f.pw["t-"+pw] = pw
	}
	code, data := do2(http.MethodPost, "/api/credential-groups", map[string]any{"name": "cluster-admin"})
	if code != http.StatusCreated {
		t.Fatalf("create group: %d %s", code, data)
	}
	groupID = int64(jsonMap(t, data)["id"].(float64))
	for _, c := range creds {
		if code, data := do2(http.MethodPost, fmt.Sprintf("/api/credential-groups/%d/members", groupID), map[string]any{"credential_id": c}); code != http.StatusNoContent {
			t.Fatalf("add member: %d %s", code, data)
		}
	}
	return s, do2, f, st, creds, groupID
}

func revealed(t *testing.T, do2 func(string, string, any) (int, []byte), cred int64) string {
	t.Helper()
	code, data := do2(http.MethodPost, fmt.Sprintf("/api/credentials/%d/reveal", cred), nil)
	if code != http.StatusOK {
		t.Fatalf("reveal %d: %d %s", cred, code, data)
	}
	return jsonMap(t, data)["secret"].(string)
}

// TestAGroupRotatesToOneSecret is Phase 315, after Idira's September-October
// 2026 updates. Three accounts that share a secret by design are rotated
// together: every target and every vaulted copy then hold one new password,
// each keeps the secret it replaced as a version, and each has one
// credential.rotate row. Rotating any one member rotates the group.
func TestAGroupRotatesToOneSecret(t *testing.T) {
	_, do2, f, st, creds, gid := groupFixture(t)
	if code, data := do2(http.MethodPost, fmt.Sprintf("/api/credential-groups/%d/rotate", gid), nil); code != http.StatusOK {
		t.Fatalf("rotate group: %d %s", code, data)
	}
	shared := f.get("t-node-a-pw")
	for i, name := range []string{"t-node-a-pw", "t-node-b-pw", "t-node-c-pw"} {
		if f.get(name) != shared || shared == "node-a-pw" {
			t.Fatalf("%s holds %q, want the one new password", name, f.get(name))
		}
		if v := revealed(t, do2, creds[i]); v != shared {
			t.Fatalf("credential %d vaults %q, want the shared new password", creds[i], v)
		}
		if code, data := do2(http.MethodGet, fmt.Sprintf("/api/credentials/%d/versions", creds[i]), nil); code != http.StatusOK || !strings.Contains(string(data), `"rotate"`) {
			t.Fatalf("credential %d kept no version: %d %s", creds[i], code, data)
		}
	}
	if n := len(auditRows(t, st, "credential.rotate")); n != 3 {
		t.Fatalf("want one credential.rotate row per member, got %d", n)
	}
	// Rotating one member, from its own route, rotates the group.
	if code, data := do2(http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", creds[1]), nil); code != http.StatusOK {
		t.Fatalf("rotate one member: %d %s", code, data)
	}
	second := f.get("t-node-b-pw")
	if second == shared || f.get("t-node-a-pw") != second || f.get("t-node-c-pw") != second {
		t.Fatalf("rotating one member did not move the group together: %q %q %q", f.get("t-node-a-pw"), second, f.get("t-node-c-pw"))
	}
	if n := len(auditRows(t, st, "credential.rotate")); n != 6 {
		t.Fatalf("after the second rotation want 6 credential.rotate rows, got %d", n)
	}
}

// TestAGroupRotationIsAllOrNothing: the second target refuses, so the first —
// already changed — is put back, the third is never touched, and the vault
// still holds every old password. A member that no longer logs in with what
// the vault holds, or one that is checked out, stops the rotation before
// anything changes.
func TestAGroupRotationIsAllOrNothing(t *testing.T) {
	_, do2, f, st, creds, gid := groupFixture(t)
	f.refuses["t-node-b-pw"] = true
	code, data := do2(http.MethodPost, fmt.Sprintf("/api/credential-groups/%d/rotate", gid), nil)
	if code != http.StatusBadGateway || !strings.Contains(string(data), "put back") {
		t.Fatalf("a refusing member: %d %s, want 502 saying the others were put back", code, data)
	}
	for i, pw := range []string{"node-a-pw", "node-b-pw", "node-c-pw"} {
		if f.get("t-"+pw) != pw || revealed(t, do2, creds[i]) != pw {
			t.Fatalf("after the refusal, %s holds %q and the vault %q; want both %q", "t-"+pw, f.get("t-"+pw), revealed(t, do2, creds[i]), pw)
		}
	}
	auditHas(t, st, "credential.group_rotate_failed", "rolled_back:1")
	delete(f.refuses, "t-node-b-pw")

	f.pw["t-node-c-pw"] = "changed-by-hand"
	if code, data := do2(http.MethodPost, fmt.Sprintf("/api/credential-groups/%d/rotate", gid), nil); code != http.StatusFailedDependency || !strings.Contains(string(data), "reconcile") {
		t.Fatalf("an out-of-sync member: %d %s, want 424", code, data)
	}
	if f.get("t-node-a-pw") != "node-a-pw" {
		t.Fatal("an out-of-sync member still let the rotation change another")
	}
	f.pw["t-node-c-pw"] = "node-c-pw"

	if code, data := do2(http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkout", creds[0]), map[string]any{}); code != http.StatusCreated {
		t.Fatalf("checkout: %d %s", code, data)
	}
	if code, data := do2(http.MethodPost, fmt.Sprintf("/api/credential-groups/%d/rotate", gid), nil); code != http.StatusFailedDependency || !strings.Contains(string(data), "checked out") {
		t.Fatalf("a checked-out member: %d %s, want 424", code, data)
	}
}

// TestGroupMembership: only password credentials join, a credential belongs to
// one group, and a credential alone in its group rotates alone.
func TestGroupMembership(t *testing.T) {
	srv, do2, f, _, creds, gid := groupFixture(t)
	code, data := do2(http.MethodPost, "/api/credential-groups", map[string]any{"name": "solo"})
	if code != http.StatusCreated {
		t.Fatalf("second group: %d %s", code, data)
	}
	solo := int64(jsonMap(t, data)["id"].(float64))
	if code, _ := do2(http.MethodPost, fmt.Sprintf("/api/credential-groups/%d/members", solo), map[string]any{"credential_id": creds[2]}); code != http.StatusConflict {
		t.Fatalf("a credential in two groups: %d, want 409", code)
	}
	file := seedTargetCred(t, srv, "ssh", "totp", rfcSeed)
	if code, _ := do2(http.MethodPost, fmt.Sprintf("/api/credential-groups/%d/members", solo), map[string]any{"credential_id": file}); code != http.StatusUnprocessableEntity {
		t.Fatalf("a TOTP credential joining a group: %d, want 422", code)
	}
	// Move node-c into a group of its own: it now rotates alone.
	if code, _ := do2(http.MethodDelete, fmt.Sprintf("/api/credential-groups/%d/members/%d", gid, creds[2]), nil); code != http.StatusNoContent {
		t.Fatalf("remove member: %d", code)
	}
	if code, _ := do2(http.MethodPost, fmt.Sprintf("/api/credential-groups/%d/members", solo), map[string]any{"credential_id": creds[2]}); code != http.StatusNoContent {
		t.Fatalf("join the solo group: %d", code)
	}
	if code, data := do2(http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", creds[2]), nil); code != http.StatusOK {
		t.Fatalf("rotate the lone member: %d %s", code, data)
	}
	if f.get("t-node-c-pw") == "node-c-pw" || f.get("t-node-a-pw") != "node-a-pw" || f.get("t-node-b-pw") != "node-b-pw" {
		t.Fatalf("a lone member's rotation touched the others: a=%q b=%q c=%q", f.get("t-node-a-pw"), f.get("t-node-b-pw"), f.get("t-node-c-pw"))
	}
	// Deleting a group leaves its credentials in place.
	if code, _ := do2(http.MethodDelete, fmt.Sprintf("/api/credential-groups/%d", gid), nil); code != http.StatusNoContent {
		t.Fatalf("delete group: %d", code)
	}
	if v := revealed(t, do2, creds[0]); v != "node-a-pw" {
		t.Fatalf("a credential of a deleted group reads %q", v)
	}
}

// TestAnAgentCannotRotateAGroup: the broker's rotate_credential tool is
// granted one credential, and rotating a grouped one would change every
// member, so it is refused rather than widened (Phase 315).
func TestAnAgentCannotRotateAGroup(t *testing.T) {
	fake := &fakeWinRM{}
	srv, st := newTestServerOpts(t, nil, brokerOpts(t, fake, brokerVendorRules))
	seedWinRMTarget(t, srv, "win-grp", "vaulted-pw")
	creds, err := st.ListCredentials(context.Background(), 0, 0, 0)
	if err != nil || len(creds) != 1 {
		t.Fatalf("seed: %v %d", err, len(creds))
	}
	other := seedTargetCred(t, srv, "ssh", "", "node-pw")
	code, data := do(t, srv, http.MethodPost, "/api/credential-groups", testAPIKey, map[string]any{"name": "shared"})
	if code != http.StatusCreated {
		t.Fatalf("group: %d %s", code, data)
	}
	gid := int64(jsonMap(t, data)["id"].(float64))
	for _, c := range []int64{creds[0].ID, other} {
		if code, d := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credential-groups/%d/members", gid), testAPIKey, map[string]any{"credential_id": c}); code != http.StatusNoContent {
			t.Fatalf("member: %d %s", code, d)
		}
	}
	_, ad := do(t, srv, http.MethodPost, "/v1/agents", testAPIKey, map[string]any{"name": "rot-bot", "owner": "alice"})
	tok, _ := jsonMap(t, ad)["token"].(string)
	_, rd := doBearer(t, srv, http.MethodPost, "/v1/tool-calls", tok, map[string]any{"tool": "rotate_credential", "args": map[string]any{"credential_id": creds[0].ID}})
	if m := jsonMap(t, rd); m["status"] == "executed" || !strings.Contains(string(rd), "shares its secret") {
		t.Fatalf("an agent rotating a grouped credential: %s", rd)
	}
}
