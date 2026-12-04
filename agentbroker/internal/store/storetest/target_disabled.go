package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testTargetDisabled (Phase 46): the mark is conditional both ways, so of two
// writers exactly one disables and exactly one enables; every read path
// returns it; nothing that hangs from the target (credentials, grants, pins)
// and no other target changes; enabling clears all three fields; and a caller
// editing the time it was handed cannot edit the stored row.
func testTargetDisabled(t *testing.T, st store.Store) {
	ctx := context.Background()
	tg := &store.Target{Name: "stoppable", Kind: store.TargetKindMCP, URL: "https://up/mcp"}
	must(t, st.CreateTarget(ctx, tg))
	other := mkTarget(t, st, "bystander")
	c := &store.Credential{TargetID: tg.ID, Username: "svc", Kind: store.CredBearer}
	must(t, st.CreateCredential(ctx, c))
	must(t, st.CreateGrant(ctx, &store.TargetGrant{TargetID: tg.ID, Agent: "bot"}))
	now := time.Now().UTC().Truncate(time.Microsecond)
	must(t, st.ReplacePins(ctx, tg.ID, []store.UpstreamPin{{TargetID: tg.ID, ToolName: "query", Hash: "h", Description: "q", Schema: []byte(`{"type":"object"}`), PinnedAt: now, PinnedBy: "admin"}}))
	pinsBefore, err := st.PinsVersion(ctx)
	must(t, err)

	if got, err := st.GetTarget(ctx, tg.ID); err != nil || got.Disabled() || got.DisabledBy != "" || got.DisabledReason != "" {
		t.Fatalf("a new target: %+v %v", got, err)
	}
	wantErr(t, st.EnableTarget(ctx, tg.ID), store.ErrConflict)
	wantErr(t, st.EnableTarget(ctx, 999999), store.ErrNotFound)
	wantErr(t, st.DisableTarget(ctx, 999999, now, "bob", "x"), store.ErrNotFound)

	must(t, st.DisableTarget(ctx, tg.ID, now, "bob", "incident 46"))
	// The second writer loses and changes nothing.
	wantErr(t, st.DisableTarget(ctx, tg.ID, now.Add(time.Hour), "carol", "me too"), store.ErrConflict)
	stopped := func(where string, got *store.Target) {
		t.Helper()
		if !got.Disabled() || !got.DisabledAt.Equal(now) || got.DisabledBy != "bob" || got.DisabledReason != "incident 46" {
			t.Fatalf("%s: %+v", where, got)
		}
		if got.Name != "stoppable" || got.Kind != store.TargetKindMCP || got.URL != "https://up/mcp" {
			t.Fatalf("%s: disabling changed the target: %+v", where, got)
		}
	}
	byID, err := st.GetTarget(ctx, tg.ID)
	must(t, err)
	stopped("by id", byID)
	byName, err := st.GetTargetByName(ctx, "stoppable")
	must(t, err)
	stopped("by name", byName)
	list, err := st.ListTargets(ctx)
	must(t, err)
	for i := range list {
		switch list[i].ID {
		case tg.ID:
			stopped("listed", &list[i])
		case other.ID:
			if list[i].Disabled() {
				t.Fatalf("another target was disabled: %+v", list[i])
			}
		}
	}
	// The row is the store's: editing what a read returned edits nothing.
	*byID.DisabledAt = now.Add(-24 * time.Hour)
	again, err := st.GetTarget(ctx, tg.ID)
	must(t, err)
	stopped("after a caller edited its copy", again)

	// What hangs from the target is where it was.
	if creds, err := st.ListCredentials(ctx, tg.ID); err != nil || len(creds) != 1 || creds[0].ID != c.ID {
		t.Fatalf("credentials of a disabled target: %+v %v", creds, err)
	}
	if grants, err := st.ListGrants(ctx, tg.ID); err != nil || len(grants) != 1 || grants[0].Agent != "bot" {
		t.Fatalf("grants of a disabled target: %+v %v", grants, err)
	}
	if pins, err := st.ListPins(ctx, tg.ID); err != nil || len(pins) != 1 || pins[0].ToolName != "query" {
		t.Fatalf("pins of a disabled target: %+v %v", pins, err)
	}
	if v, err := st.PinsVersion(ctx); err != nil || v != pinsBefore {
		t.Fatalf("disabling moved the pins fingerprint: %q -> %q %v", pinsBefore, v, err)
	}

	must(t, st.EnableTarget(ctx, tg.ID))
	wantErr(t, st.EnableTarget(ctx, tg.ID), store.ErrConflict)
	got, err := st.GetTarget(ctx, tg.ID)
	must(t, err)
	if got.Disabled() || got.DisabledAt != nil || got.DisabledBy != "" || got.DisabledReason != "" {
		t.Fatalf("an enabled target keeps its stop: %+v", got)
	}
	// A second stop is a new one, not the first restored.
	later := now.Add(time.Minute)
	must(t, st.DisableTarget(ctx, tg.ID, later, "carol", "again"))
	got, err = st.GetTarget(ctx, tg.ID)
	must(t, err)
	if !got.DisabledAt.Equal(later) || got.DisabledBy != "carol" || got.DisabledReason != "again" {
		t.Fatalf("the second stop: %+v", got)
	}
	// Deleting a disabled target is still deleting it.
	must(t, st.DeleteTarget(ctx, tg.ID))
	wantErr(t, st.DisableTarget(ctx, tg.ID, now, "bob", "x"), store.ErrNotFound)
}
