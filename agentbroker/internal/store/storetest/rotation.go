package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testCredentialRotation: a rotation replaces the sealed secret and stamps
// RotatedAt only while the row still holds the envelope the rotation opened
// (Phase 36); a stale envelope is ErrConflict and changes nothing, an unknown
// row is ErrNotFound; a credential never rotated reads RotatedAt back nil and
// its secret counts from creation.
func testCredentialRotation(t *testing.T, st store.Store) {
	ctx := context.Background()
	tg := mkTarget(t, st, "rot")
	c := &store.Credential{TargetID: tg.ID, Username: "app", Kind: store.CredPassword, SecretEnc: "v1:old"}
	must(t, st.CreateCredential(ctx, c))
	got, err := st.GetCredential(ctx, c.ID)
	must(t, err)
	if got.RotatedAt != nil || !got.SecretSince().Equal(got.CreatedAt) {
		t.Fatalf("never rotated: %+v", got)
	}
	at := time.Now().UTC().Truncate(time.Millisecond)
	wantErr(t, st.RotateCredentialSecret(ctx, c.ID, "v1:stale", "v1:new", at), store.ErrConflict)
	got, _ = st.GetCredential(ctx, c.ID)
	if got.SecretEnc != "v1:old" || got.RotatedAt != nil {
		t.Fatalf("a refused rotation changed the row: %+v", got)
	}
	must(t, st.RotateCredentialSecret(ctx, c.ID, "v1:old", "v1:new", at))
	got, _ = st.GetCredential(ctx, c.ID)
	if got.SecretEnc != "v1:new" || got.RotatedAt == nil || !got.RotatedAt.Equal(at) || !got.SecretSince().Equal(at) {
		t.Fatalf("rotated: %+v", got)
	}
	// The same envelope twice: the second rotation opened a secret that is no
	// longer there.
	wantErr(t, st.RotateCredentialSecret(ctx, c.ID, "v1:old", "v1:other", at.Add(time.Second)), store.ErrConflict)
	list, err := st.ListCredentials(ctx, tg.ID)
	must(t, err)
	if len(list) != 1 || list[0].SecretEnc != "v1:new" || list[0].RotatedAt == nil || !list[0].RotatedAt.Equal(at) {
		t.Fatalf("listing: %+v", list)
	}
	// A caller's copy cannot move the stored stamp.
	*list[0].RotatedAt = at.Add(time.Hour)
	again, _ := st.GetCredential(ctx, c.ID)
	if !again.RotatedAt.Equal(at) {
		t.Fatalf("stored stamp moved through a returned pointer: %v", again.RotatedAt)
	}
	wantErr(t, st.RotateCredentialSecret(ctx, 999999, "v1:new", "v1:x", at), store.ErrNotFound)
}
