package storetest

import (
	"context"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testCredentialTemplate: an ephemeral_role credential keeps the template role
// it names (Phase 35), by id, in a listing and through a reserved id; every
// other kind reads it back empty.
func testCredentialTemplate(t *testing.T, st store.Store) {
	ctx := context.Background()
	tg := mkTarget(t, st, "warehouse")
	c := &store.Credential{TargetID: tg.ID, Username: "pam_admin", Kind: store.CredEphemeralRole, Template: "reporting_ro", SecretEnc: "v1:sealed"}
	must(t, st.CreateCredential(ctx, c))
	got, err := st.GetCredential(ctx, c.ID)
	must(t, err)
	if got.Kind != store.CredEphemeralRole || got.Template != "reporting_ro" || got.Username != "pam_admin" || got.SecretEnc != "v1:sealed" {
		t.Fatalf("%+v", got)
	}
	rid, err := st.ReserveCredentialID(ctx)
	must(t, err)
	r := &store.Credential{ID: rid, TargetID: tg.ID, Username: "pam_admin2", Kind: store.CredEphemeralRole, Template: "Etl_Writer", SecretEnc: "v1:x"}
	must(t, st.CreateCredential(ctx, r))
	p := &store.Credential{TargetID: tg.ID, Username: "app", Kind: store.CredPassword, SecretEnc: "v1:p"}
	must(t, st.CreateCredential(ctx, p))
	list, err := st.ListCredentials(ctx, tg.ID)
	must(t, err)
	if len(list) != 3 || list[0].Template != "reporting_ro" || list[1].Template != "Etl_Writer" || list[2].Template != "" {
		t.Fatalf("%+v", list)
	}
}
