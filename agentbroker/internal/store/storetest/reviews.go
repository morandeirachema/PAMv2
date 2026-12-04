package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testReviews covers the Phase 25 slice: a certification is absent until
// written, replaced by a second decision on the same finding, kept apart from
// the same id under another kind, hidden once its period has ended, and listed
// by kind then id.
func testReviews(t *testing.T, st store.Store) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	list, err := st.ListCertifications(ctx, now)
	must(t, err)
	if len(list) != 0 {
		t.Fatalf("fresh store lists %d", len(list))
	}
	must(t, st.PutCertification(ctx, &store.Certification{Kind: "grant_standing", SubjectID: 7, By: "admin", At: now, Until: now.Add(time.Hour), Note: "keep"}))
	must(t, st.PutCertification(ctx, &store.Certification{Kind: "agent_idle", SubjectID: 7, By: "admin", At: now, Until: now.Add(time.Hour)}))
	must(t, st.PutCertification(ctx, &store.Certification{Kind: "agent_idle", SubjectID: 3, By: "carol", At: now, Until: now.Add(-time.Second), Note: "already over"}))
	list, err = st.ListCertifications(ctx, now)
	must(t, err)
	if len(list) != 2 || list[0].Kind != "agent_idle" || list[0].SubjectID != 7 || list[1].Kind != "grant_standing" || list[1].SubjectID != 7 || list[1].Note != "keep" || list[1].By != "admin" {
		t.Fatalf("list: %+v", list)
	}
	if !list[1].At.Equal(now) || !list[1].Until.Equal(now.Add(time.Hour)) {
		t.Fatalf("times: %+v", list[1])
	}
	// A second decision replaces the first: one row, the new note and period.
	must(t, st.PutCertification(ctx, &store.Certification{Kind: "grant_standing", SubjectID: 7, By: "carol", At: now, Until: now.Add(2 * time.Hour), Note: "still fine"}))
	list, _ = st.ListCertifications(ctx, now)
	if len(list) != 2 || list[1].By != "carol" || list[1].Note != "still fine" || !list[1].Until.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("replace: %+v", list)
	}
	// The period ending hides the row; the expired one never showed.
	list, _ = st.ListCertifications(ctx, now.Add(90*time.Minute))
	if len(list) != 1 || list[0].Kind != "grant_standing" {
		t.Fatalf("after one period: %+v", list)
	}
	list, _ = st.ListCertifications(ctx, now.Add(3*time.Hour))
	if len(list) != 0 {
		t.Fatalf("after every period: %+v", list)
	}
}
