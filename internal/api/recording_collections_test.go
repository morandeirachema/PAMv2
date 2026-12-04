package api_test

// recording_collections_test.go covers Phase 295: a recording collection gives
// a named person exactly the recordings it names — replayed through the same
// audited, hash-checked path — without the estate-wide read_audit capability.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/store"
)

// caseFiles is a server with three stamped recordings on disk.
func caseFiles(t *testing.T) (*httptest.Server, store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	srv, st := newTestServerOpts(t, nil, api.Options{RecordingDir: dir})
	for _, name := range []string{"100_db-01_alice.cast", "200_db-01_bob.cast", "300_web-01_carol.cast"} {
		body := "{\"version\":2}\n[0.1,\"o\",\"session " + name + "\"]\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(body))
		if err := st.AppendAudit(context.Background(), &store.AuditEvent{
			Actor: "alice", Action: "session.record",
			Detail: fmt.Sprintf("target:db-01 cred_user:root file:%s bytes:%d sha256:%s chain:ab", name, len(body), hex.EncodeToString(sum[:])),
		}); err != nil {
			t.Fatal(err)
		}
	}
	return srv, st, dir
}

// newCollection creates a collection as the bootstrap admin and returns its id.
func newCollection(t *testing.T, srv *httptest.Server, body map[string]any) int64 {
	t.Helper()
	code, data := do(t, srv, http.MethodPost, "/api/recording-collections", testAPIKey, body)
	if code != http.StatusCreated {
		t.Fatalf("create collection %v: status %d body %s", body, code, data)
	}
	return int64(jsonMap(t, data)["id"].(float64))
}

// fill adds recordings and members to a collection as the bootstrap admin.
func fill(t *testing.T, srv *httptest.Server, id int64, recordings, members []string) {
	t.Helper()
	for _, rec := range recordings {
		if code, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/recording-collections/%d/recordings", id), testAPIKey, map[string]any{"recording": rec}); code != http.StatusNoContent {
			t.Fatalf("add recording %s: status %d body %s", rec, code, data)
		}
	}
	for _, who := range members {
		if code, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/recording-collections/%d/members", id), testAPIKey, map[string]any{"username": who}); code != http.StatusNoContent {
			t.Fatalf("add member %s: status %d body %s", who, code, data)
		}
	}
}

// TestACollectionMemberReplaysItsRecordingsAndNoOthers is the phase in one
// test. Vera holds the plain `user` role — no read_audit — and is put on a
// case holding two of three recordings. She lists and replays those two,
// hash-verified like any replay; the third, the estate-wide listing and the
// ordinary replay route all stay closed to her.
func TestACollectionMemberReplaysItsRecordingsAndNoOthers(t *testing.T) {
	srv, st, _ := caseFiles(t)
	vera := seedUser(t, srv, "vera", "user")
	id := newCollection(t, srv, map[string]any{"name": "case-041", "description": "the db-01 incident"})
	fill(t, srv, id, []string{"100_db-01_alice.cast", "200_db-01_bob.cast"}, []string{"vera"})

	// What she is shown: her collection, its two recordings, and no member list.
	code, data := do(t, srv, http.MethodGet, "/api/me/recording-collections", vera, nil)
	if code != http.StatusOK {
		t.Fatalf("my collections: status %d body %s", code, data)
	}
	mine := jsonArray(t, data)
	if len(mine) != 1 || mine[0]["name"] != "case-041" || mine[0]["description"] != "the db-01 incident" {
		t.Fatalf("my collections = %s", data)
	}
	if _, shown := mine[0]["members"]; shown {
		t.Fatalf("a member was shown who else is on the case: %s", data)
	}
	recs := mine[0]["recordings"].([]any)
	if len(recs) != 2 {
		t.Fatalf("recordings shown = %v, want 2", recs)
	}
	first := recs[0].(map[string]any)
	if first["name"] != "100_db-01_alice.cast" || first["kind"] != "asciicast" || first["available"] != true {
		t.Fatalf("first recording = %v", first)
	}

	// She replays one of hers — byte-exact, hash in the trail.
	url := fmt.Sprintf("%s/api/me/recording-collections/%d/recordings/100_db-01_alice.cast", srv.URL, id)
	pc, body, sum, audited := playbackGet(t, url, vera)
	if pc != http.StatusOK || !strings.Contains(string(body), "session 100_db-01_alice.cast") || sum == "" || audited != "true" {
		t.Fatalf("member replay: status %d audited %q body %s", pc, audited, body)
	}
	// The trail says under which authority, then the playback itself.
	views := auditRows(t, st, "recording.collection.view")
	if len(views) != 1 || views[0].Actor != "vera" || views[0].Detail != fmt.Sprintf("collection:%d name:case-041 file:100_db-01_alice.cast", id) {
		t.Fatalf("recording.collection.view rows = %+v", views)
	}
	if n := len(auditRows(t, st, "session.playback")); n != 1 {
		t.Fatalf("session.playback rows = %d, want 1", n)
	}

	// The recording that is NOT on her case, through her collection: closed.
	if pc, _, _, _ := playbackGet(t, fmt.Sprintf("%s/api/me/recording-collections/%d/recordings/300_web-01_carol.cast", srv.URL, id), vera); pc != http.StatusNotFound {
		t.Fatalf("a recording outside the collection: status %d, want 404", pc)
	}
	// And membership did not make her an auditor anywhere else.
	for _, path := range []string{"/api/recordings", "/api/recordings/100_db-01_alice.cast", "/api/recording-collections", "/api/audit"} {
		if code, _ := do(t, srv, http.MethodGet, path, vera, nil); code != http.StatusForbidden {
			t.Fatalf("GET %s as a collection member: status %d, want 403", path, code)
		}
	}
}

// TestEveryCollectionRefusalLooksTheSame: someone who is not on a case must
// learn nothing from the read route — not that the collection exists, not
// what it holds, not which recordings are on disk. Every refusal is the same
// status and the same body; the reason goes to the audit trail.
func TestEveryCollectionRefusalLooksTheSame(t *testing.T) {
	srv, st, _ := caseFiles(t)
	vera := seedUser(t, srv, "vera", "user")
	mallory := seedUser(t, srv, "mallory", "user")
	id := newCollection(t, srv, map[string]any{"name": "case-041"})
	fill(t, srv, id, []string{"100_db-01_alice.cast"}, []string{"vera"})

	type probe struct{ who, path, reason string }
	probes := []probe{
		{mallory, fmt.Sprintf("/api/me/recording-collections/%d/recordings/100_db-01_alice.cast", id), "not-a-member"},
		{mallory, fmt.Sprintf("/api/me/recording-collections/%d/recordings/999_nope_x.cast", id), "not-a-member"},
		{mallory, "/api/me/recording-collections/987654/recordings/100_db-01_alice.cast", "no-such-collection"},
		{vera, fmt.Sprintf("/api/me/recording-collections/%d/recordings/300_web-01_carol.cast", id), "not-in-collection"},
		{vera, fmt.Sprintf("/api/me/recording-collections/%d/recordings/999_nope_x.cast", id), "not-in-collection"},
	}
	var wantBody string
	for i, p := range probes {
		code, body := do(t, srv, http.MethodGet, p.path, p.who, nil)
		if code != http.StatusNotFound {
			t.Fatalf("probe %d (%s): status %d body %s, want 404", i, p.reason, code, body)
		}
		if i == 0 {
			wantBody = string(body)
		} else if string(body) != wantBody {
			t.Fatalf("probe %d (%s) answered %q, distinguishable from %q", i, p.reason, body, wantBody)
		}
	}
	denied := auditRows(t, st, "recording.collection.denied")
	if len(denied) != len(probes) {
		t.Fatalf("recording.collection.denied rows = %d, want %d", len(denied), len(probes))
	}
	// ListAudit is newest first; the reasons are all there.
	for _, p := range probes {
		found := false
		for _, row := range denied {
			if strings.HasSuffix(row.Detail, "reason:"+p.reason) {
				found = true
			}
		}
		if !found {
			t.Fatalf("no recording.collection.denied row with reason %s: %+v", p.reason, denied)
		}
	}
	// Nothing was replayed, and mallory sees no collections at all.
	if n := len(auditRows(t, st, "session.playback")); n != 0 {
		t.Fatalf("session.playback rows = %d after refusals only, want 0", n)
	}
	if code, data := do(t, srv, http.MethodGet, "/api/me/recording-collections", mallory, nil); code != http.StatusOK || len(jsonArray(t, data)) != 0 {
		t.Fatalf("a non-member's collections: status %d body %s, want an empty list", code, data)
	}
}

// TestACollectionEndsWhenItExpiresOrTheMemberIsRemoved: access through a
// collection is exactly as long-lived as the collection says, and removing a
// member, a recording or the collection ends it at once.
func TestACollectionEndsWhenItExpiresOrTheMemberIsRemoved(t *testing.T) {
	srv, st, _ := caseFiles(t)
	vera := seedUser(t, srv, "vera", "user")
	replay := func(id int64, name string) int {
		code, _, _, _ := playbackGet(t, fmt.Sprintf("%s/api/me/recording-collections/%d/recordings/%s", srv.URL, id, name), vera)
		return code
	}

	// Expiry: written straight to the store, since the API refuses a past one.
	past := time.Now().Add(-time.Minute).UTC()
	expired := &store.RecordingCollection{Name: "closed-case", CreatedBy: "admin", ExpiresAt: &past}
	if err := st.CreateRecordingCollection(context.Background(), expired); err != nil {
		t.Fatal(err)
	}
	fill(t, srv, expired.ID, []string{"100_db-01_alice.cast"}, []string{"vera"})
	if code := replay(expired.ID, "100_db-01_alice.cast"); code != http.StatusNotFound {
		t.Fatalf("replay through an expired collection: status %d, want 404", code)
	}
	if code, data := do(t, srv, http.MethodGet, "/api/me/recording-collections", vera, nil); code != http.StatusOK || len(jsonArray(t, data)) != 0 {
		t.Fatalf("an expired collection is still listed to its member: %s", data)
	}
	// The managing side still lists it, marked.
	code, data := do(t, srv, http.MethodGet, "/api/recording-collections", testAPIKey, nil)
	if code != http.StatusOK || !strings.Contains(string(data), `"expired":true`) {
		t.Fatalf("admin list: status %d body %s, want the expired collection marked", code, data)
	}
	if code, _ := do(t, srv, http.MethodPost, "/api/recording-collections", testAPIKey, map[string]any{"name": "born-dead", "expires_at": past}); code != http.StatusUnprocessableEntity {
		t.Fatalf("creating a collection that has already expired: status %d, want 422", code)
	}

	// A live one, then each way of ending access.
	id := newCollection(t, srv, map[string]any{"name": "open-case", "expires_at": time.Now().Add(time.Hour).UTC()})
	fill(t, srv, id, []string{"100_db-01_alice.cast", "200_db-01_bob.cast"}, []string{"vera"})
	if code := replay(id, "100_db-01_alice.cast"); code != http.StatusOK {
		t.Fatalf("replay through a live collection: status %d", code)
	}
	if code, _ := do(t, srv, http.MethodDelete, fmt.Sprintf("/api/recording-collections/%d/recordings/100_db-01_alice.cast", id), testAPIKey, nil); code != http.StatusNoContent {
		t.Fatalf("remove recording: status %d", code)
	}
	if code := replay(id, "100_db-01_alice.cast"); code != http.StatusNotFound {
		t.Fatalf("replay of a recording taken out of the collection: status %d, want 404", code)
	}
	if code := replay(id, "200_db-01_bob.cast"); code != http.StatusOK {
		t.Fatalf("the recording left in the collection: status %d", code)
	}
	if code, _ := do(t, srv, http.MethodDelete, fmt.Sprintf("/api/recording-collections/%d/members/vera", id), testAPIKey, nil); code != http.StatusNoContent {
		t.Fatalf("remove member: status %d", code)
	}
	if code := replay(id, "200_db-01_bob.cast"); code != http.StatusNotFound {
		t.Fatalf("replay after being removed from the collection: status %d, want 404", code)
	}
	fill(t, srv, id, nil, []string{"vera"})
	if code, _ := do(t, srv, http.MethodDelete, fmt.Sprintf("/api/recording-collections/%d", id), testAPIKey, nil); code != http.StatusNoContent {
		t.Fatalf("delete collection: status %d", code)
	}
	if code := replay(id, "200_db-01_bob.cast"); code != http.StatusNotFound {
		t.Fatalf("replay after the collection was deleted: status %d, want 404", code)
	}
}

// TestManagingACollectionNeedsBothCapabilities: handing out access to
// recordings is an access grant AND a delegation of audit visibility. Either
// capability alone is refused — in particular manage_users alone, which could
// otherwise build a collection, join it and read recordings it was never given.
func TestManagingACollectionNeedsBothCapabilities(t *testing.T) {
	srv, st, _ := caseFiles(t)
	if code, _ := do(t, srv, http.MethodPost, "/api/profiles", testAPIKey, map[string]any{"name": "helpdesk", "capabilities": []string{"manage_users"}}); code != http.StatusCreated {
		t.Fatalf("create profile: status %d", code)
	}
	helpdesk := seedUser(t, srv, "hank", "helpdesk")
	auditor := seedUser(t, srv, "theo", "auditor")
	id := newCollection(t, srv, map[string]any{"name": "case-041"})

	attempts := []struct {
		method, path string
		body         map[string]any
	}{
		{http.MethodPost, "/api/recording-collections", map[string]any{"name": "mine"}},
		{http.MethodPost, fmt.Sprintf("/api/recording-collections/%d/recordings", id), map[string]any{"recording": "100_db-01_alice.cast"}},
		{http.MethodPost, fmt.Sprintf("/api/recording-collections/%d/members", id), map[string]any{"username": "hank"}},
		{http.MethodDelete, fmt.Sprintf("/api/recording-collections/%d/recordings/100_db-01_alice.cast", id), nil},
		{http.MethodDelete, fmt.Sprintf("/api/recording-collections/%d/members/vera", id), nil},
		{http.MethodDelete, fmt.Sprintf("/api/recording-collections/%d", id), nil},
	}
	for _, a := range attempts {
		for who, tok := range map[string]string{"manage_users only": helpdesk, "read_audit only": auditor} {
			if code, body := do(t, srv, a.method, a.path, tok, a.body); code != http.StatusForbidden {
				t.Fatalf("%s %s with %s: status %d body %s, want 403", a.method, a.path, who, code, body)
			}
		}
	}
	// The auditor may SEE how recording access was handed out; helpdesk may not.
	if code, _ := do(t, srv, http.MethodGet, "/api/recording-collections", auditor, nil); code != http.StatusOK {
		t.Fatalf("an auditor listing collections: status %d, want 200", code)
	}
	if code, _ := do(t, srv, http.MethodGet, "/api/recording-collections", helpdesk, nil); code != http.StatusForbidden {
		t.Fatalf("manage_users alone listing collections: status %d, want 403", code)
	}
	// Nothing changed, and the collection is still empty.
	got, err := st.GetRecordingCollection(context.Background(), id)
	if err != nil || len(got.Recordings) != 0 || len(got.Members) != 0 {
		t.Fatalf("collection after refused attempts: %+v err %v", got, err)
	}
	if all, _ := st.ListRecordingCollections(context.Background()); len(all) != 1 {
		t.Fatalf("collections after refused attempts = %d, want 1", len(all))
	}
}

// TestACollectionNamesOnlyRealRecordings: a collection may outlive a
// recording, but it cannot be seeded with a name that never was one, and a
// recording later removed from disk is reported as unavailable, not hidden.
func TestACollectionNamesOnlyRealRecordings(t *testing.T) {
	srv, st, dir := caseFiles(t)
	vera := seedUser(t, srv, "vera", "user")
	id := newCollection(t, srv, map[string]any{"name": "case-041"})

	for name, want := range map[string]int{
		"999_never_was.cast": http.StatusNotFound,
		"../../etc/passwd":   http.StatusUnprocessableEntity,
		".chain":             http.StatusUnprocessableEntity,
		"notes.txt":          http.StatusUnprocessableEntity,
	} {
		if code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/recording-collections/%d/recordings", id), testAPIKey, map[string]any{"recording": name}); code != want {
			t.Fatalf("adding %q: status %d body %s, want %d", name, code, body, want)
		}
	}
	fill(t, srv, id, []string{"100_db-01_alice.cast"}, []string{"vera"})
	if code, _ := do(t, srv, http.MethodPost, fmt.Sprintf("/api/recording-collections/%d/recordings", id), testAPIKey, map[string]any{"recording": "100_db-01_alice.cast"}); code != http.StatusConflict {
		t.Fatalf("adding a recording twice: status %d, want 409", code)
	}
	if code, _ := do(t, srv, http.MethodPost, "/api/recording-collections", testAPIKey, map[string]any{"name": "case-041"}); code != http.StatusConflict {
		t.Fatalf("a second collection of the same name: status %d, want 409", code)
	}

	// The recording is pruned. The collection still names it; the member is
	// told it is gone rather than shown a shorter list.
	if err := os.Remove(filepath.Join(dir, "100_db-01_alice.cast")); err != nil {
		t.Fatal(err)
	}
	_, data := do(t, srv, http.MethodGet, "/api/me/recording-collections", vera, nil)
	recs := jsonArray(t, data)[0]["recordings"].([]any)
	if len(recs) != 1 || recs[0].(map[string]any)["available"] != false {
		t.Fatalf("a pruned recording in a collection = %v, want it listed as unavailable", recs)
	}
	if code, _, _, _ := playbackGet(t, fmt.Sprintf("%s/api/me/recording-collections/%d/recordings/100_db-01_alice.cast", srv.URL, id), vera); code != http.StatusNotFound {
		t.Fatalf("replaying a pruned recording: status %d, want 404", code)
	}
	if n := len(auditRows(t, st, "recording.collection.view")); n != 0 {
		t.Fatalf("recording.collection.view rows = %d for a recording that was never served, want 0", n)
	}

	// Every change to the collection is on the trail.
	for action, want := range map[string]int{
		"recording.collection.create": 1, "recording.collection.item_add": 1, "recording.collection.member_add": 1,
	} {
		if n := len(auditRows(t, st, action)); n != want {
			t.Fatalf("%s rows = %d, want %d", action, n, want)
		}
	}
}
