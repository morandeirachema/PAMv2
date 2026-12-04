package api_test

// secret_versions_test.go covers Phase 302: with PAM_SECRET_VERSIONS a
// rotation keeps the secret it replaces, and that secret can be put back.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/rotate"
	"github.com/morandeirachema/pamv2/internal/store"
)

// versionsServer is a server keeping `keep` versions, with one ssh credential
// holding "original-secret" on a target the fake connector stands in for.
func versionsServer(t *testing.T, keep int) (*httptest.Server, store.Store, *fakeConnector, int64) {
	t.Helper()
	fc := &fakeConnector{}
	srv, st := newTestServerOpts(t, nil, api.Options{
		Rotators:       map[string]rotate.Rotator{"ssh": fc},
		Verifiers:      map[string]rotate.Verifier{"ssh": fc},
		SecretVersions: keep,
	})
	return srv, st, fc, seedTargetCred(t, srv, "ssh", "", "original-secret")
}

// rotateOnce rotates the credential and returns the secret the target now has.
func rotateOnce(t *testing.T, srv *httptest.Server, fc *fakeConnector, credID int64) string {
	t.Helper()
	if code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", credID), testAPIKey, nil); code != http.StatusOK {
		t.Fatalf("rotate: %d %s", code, body)
	}
	return fc.newSecret()
}

// reveal returns the credential's current vaulted secret.
func reveal(t *testing.T, srv *httptest.Server, credID int64) string {
	t.Helper()
	code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/reveal", credID), testAPIKey, nil)
	if code != http.StatusOK {
		t.Fatalf("reveal: %d %s", code, body)
	}
	return jsonMap(t, body)["secret"].(string)
}

// versionsOf lists the credential's kept versions.
func versionsOf(t *testing.T, srv *httptest.Server, credID int64) []map[string]any {
	t.Helper()
	code, body := do(t, srv, http.MethodGet, fmt.Sprintf("/api/credentials/%d/versions", credID), testAPIKey, nil)
	if code != http.StatusOK {
		t.Fatalf("list versions: %d %s", code, body)
	}
	return jsonArray(t, body)
}

// TestARotationThatWentWrongIsUndoneFromTheVault is the phase in one test.
// The credential is rotated; then the target is put back to the password it
// had before — a restore from last night's snapshot. The vault now holds a
// secret the account does not have. Before this phase the one that works
// existed nowhere. Now it is the newest kept version: restoring it makes the
// vault right again, the restore says the secret logged in, and what it
// displaced is kept so the restore itself can be undone.
func TestARotationThatWentWrongIsUndoneFromTheVault(t *testing.T) {
	srv, st, fc, credID := versionsServer(t, 3)
	rotated := rotateOnce(t, srv, fc, credID)
	if rotated == "" || rotated == "original-secret" {
		t.Fatalf("rotation set %q", rotated)
	}
	versions := versionsOf(t, srv, credID)
	if len(versions) != 1 || versions[0]["reason"] != "rotate" || versions[0]["replaced_by"] != "bootstrap-admin" {
		t.Fatalf("versions after one rotation = %v", versions)
	}
	// The list never carries a secret.
	_, raw := do(t, srv, http.MethodGet, fmt.Sprintf("/api/credentials/%d/versions", credID), testAPIKey, nil)
	if strings.Contains(string(raw), "original-secret") || strings.Contains(string(raw), "secret_enc") || strings.Contains(string(raw), "v2:") {
		t.Fatalf("the version list carries secret material: %s", raw)
	}

	// The target goes back to what it had before the rotation.
	fc.setActual("original-secret")
	vid := int64(versions[0]["id"].(float64))
	code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/versions/%d/restore", credID, vid), testAPIKey, nil)
	if code != http.StatusOK {
		t.Fatalf("restore: %d %s", code, body)
	}
	if m := jsonMap(t, body); m["verified"] != "yes" || int64(m["restored_version"].(float64)) != vid {
		t.Fatalf("restore response = %s, want verified yes", body)
	}
	if got := reveal(t, srv, credID); got != "original-secret" {
		t.Fatalf("vaulted secret after the restore = %q, want the one the target has", got)
	}
	// What the restore displaced is kept; the version it used is consumed.
	after := versionsOf(t, srv, credID)
	if len(after) != 1 || after[0]["reason"] != "restore" || int64(after[0]["id"].(float64)) == vid {
		t.Fatalf("versions after the restore = %v, want only the displaced secret", after)
	}
	if code, _ := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/versions/%d/restore", credID, vid), testAPIKey, nil); code != http.StatusNotFound {
		t.Fatalf("restoring a version twice: status %d, want 404", code)
	}
	rows := auditRows(t, st, "credential.version_restore")
	if len(rows) != 1 || !strings.Contains(rows[0].Detail, fmt.Sprintf("credential:%d ", credID)) ||
		!strings.Contains(rows[0].Detail, fmt.Sprintf(" version:%d ", vid)) || !strings.HasSuffix(rows[0].Detail, " verified:yes") {
		t.Fatalf("credential.version_restore rows = %+v", rows)
	}
	// And the restore can itself be undone: putting the displaced secret back
	// does not verify — the target no longer has it — and says so.
	back := int64(after[0]["id"].(float64))
	code, body = do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/versions/%d/restore", credID, back), testAPIKey, nil)
	if code != http.StatusOK || jsonMap(t, body)["verified"] != "no" {
		t.Fatalf("restoring a secret the target does not have: %d %s, want 200 with verified no", code, body)
	}
	if got := reveal(t, srv, credID); got != rotated {
		t.Fatalf("vaulted secret after undoing the restore = %q, want %q", got, rotated)
	}
}

// TestSecretVersionsAreBoundedAndOffByDefault: only the newest N are kept,
// and with the setting off a rotation keeps nothing, as it always has.
func TestSecretVersionsAreBoundedAndOffByDefault(t *testing.T) {
	srv, _, fc, credID := versionsServer(t, 2)
	for i := 0; i < 4; i++ {
		rotateOnce(t, srv, fc, credID)
	}
	if n := len(versionsOf(t, srv, credID)); n != 2 {
		t.Fatalf("versions kept after four rotations = %d, want 2", n)
	}

	srv, st, fc, credID := versionsServer(t, 0)
	rotateOnce(t, srv, fc, credID)
	if n := len(versionsOf(t, srv, credID)); n != 0 {
		t.Fatalf("versions kept with the setting off = %d, want 0", n)
	}
	if all, err := st.ListCredentialSecretVersions(context.Background(), 0); err != nil || len(all) != 0 {
		t.Fatalf("store holds %d versions with the setting off (err %v)", len(all), err)
	}
}

// TestAVersionBelongsToItsCredentialAndItsGates: a version id of another
// credential answers as one that does not exist; restoring and listing need
// manage_credentials.
func TestAVersionBelongsToItsCredentialAndItsGates(t *testing.T) {
	srv, _, fc, credID := versionsServer(t, 3)
	rotateOnce(t, srv, fc, credID)
	vid := int64(versionsOf(t, srv, credID)[0]["id"].(float64))
	other := seedTargetCred(t, srv, "ssh", "", "another-secret")

	if code, _ := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/versions/%d/restore", other, vid), testAPIKey, nil); code != http.StatusNotFound {
		t.Fatalf("restoring credential A's version onto credential B: status %d, want 404", code)
	}
	if got := reveal(t, srv, other); got != "another-secret" {
		t.Fatalf("credential B's secret changed: %q", got)
	}
	auditor := seedUser(t, srv, "theo", "auditor")
	if code, _ := do(t, srv, http.MethodGet, fmt.Sprintf("/api/credentials/%d/versions", credID), auditor, nil); code != http.StatusForbidden {
		t.Fatalf("an auditor listing versions: status %d, want 403", code)
	}
	if code, _ := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/versions/%d/restore", credID, vid), auditor, nil); code != http.StatusForbidden {
		t.Fatalf("an auditor restoring a version: status %d, want 403", code)
	}
}

// TestADoubleLockedSecretIsNeverKept: DoubleLock promises an administrator
// cannot read that secret alone. Rotation clears the lock — so a version kept
// of the locked secret would be restorable and revealable by exactly the
// person the lock existed to stop. None is kept; and while a credential is
// locked, nothing is restored onto it.
func TestADoubleLockedSecretIsNeverKept(t *testing.T) {
	srv, _, fc, credID := versionsServer(t, 3)
	rotateOnce(t, srv, fc, credID) // one ordinary version exists
	vid := int64(versionsOf(t, srv, credID)[0]["id"].(float64))
	path := fmt.Sprintf("/api/credentials/%d", credID)
	if code, body := do(t, srv, http.MethodPost, path+"/doublelock", testAPIKey,
		map[string]any{"holder": "alice", "password": "correct horse battery staple"}); code != http.StatusNoContent {
		t.Fatalf("enable doublelock: %d %s", code, body)
	}
	if code, _ := do(t, srv, http.MethodPost, fmt.Sprintf("%s/versions/%d/restore", path, vid), testAPIKey, nil); code != http.StatusConflict {
		t.Fatalf("restoring onto a DoubleLocked credential: status %d, want 409", code)
	}
	// Rotating the locked credential keeps no version of the locked secret.
	rotateOnce(t, srv, fc, credID)
	if n := len(versionsOf(t, srv, credID)); n != 1 {
		t.Fatalf("versions after rotating a DoubleLocked credential = %d, want still 1 (the pre-lock one)", n)
	}
}
