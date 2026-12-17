package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// directoryGroupContract is PAMv2's Phase 33 in the store: a request for a
// directory group has no target and names one subject only; it owes the
// directory a change exactly when store.DirectoryGroupDue says so; what the
// directory holds is recorded by compare-and-set, once; an access cut ends a
// person's memberships, ignoring case; and each group's reading replaces the
// one before. It leaves no request pending or approved behind it, for the
// contract's later counts.
func directoryGroupContract(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	tg := &store.Target{Name: "dg-host", Host: "10.9.0.1", Port: 22, OSType: "linux", Protocol: "ssh"}
	if err := st.CreateTarget(ctx, tg); err != nil {
		t.Fatalf("CreateTarget: %v", err)
	}
	defer func() { _ = st.DeleteTarget(ctx, tg.ID) }()

	if err := st.CreateAccessRequest(ctx, &store.AccessRequest{Requester: "dg-alice", TargetID: tg.ID, DirectoryGroup: "tier0",
		Status: "pending", ExpiresAt: now.Add(time.Hour)}); err == nil {
		t.Fatal("a request naming a target and a group was stored")
	}
	mk := func(requester string, notBefore *time.Time, expires time.Time) *store.AccessRequest {
		t.Helper()
		ar := &store.AccessRequest{Requester: requester, DirectoryGroup: "tier0", Reason: "change 42", Status: "pending",
			NotBefore: notBefore, ExpiresAt: expires, GroupMemberDN: "CN=forged", GroupAttempts: 9, GroupPersonRow: requester == "dg-alice"}
		if err := st.CreateAccessRequest(ctx, ar); err != nil {
			t.Fatalf("CreateAccessRequest(group): %v", err)
		}
		return ar
	}
	get := func(id int64) *store.AccessRequest {
		t.Helper()
		got, err := st.GetAccessRequest(ctx, id)
		if err != nil {
			t.Fatalf("GetAccessRequest(%d): %v", id, err)
		}
		return got
	}
	due := func(at time.Time) map[int64]bool {
		t.Helper()
		rows, err := st.DueDirectoryGroupRequests(ctx, at, 0)
		if err != nil {
			t.Fatalf("DueDirectoryGroupRequests: %v", err)
		}
		out := map[int64]bool{}
		for i, r := range rows {
			if r.DirectoryGroup == "" {
				t.Fatalf("a request for a target is due: %+v", r)
			}
			if i > 0 && rows[i-1].ID > r.ID {
				t.Fatalf("due requests out of order: %d before %d", rows[i-1].ID, r.ID)
			}
			if !store.DirectoryGroupDue(&rows[i], at) {
				t.Fatalf("the store says %d is due and the rule says it is not: %+v", r.ID, r)
			}
			out[r.ID] = true
		}
		return out
	}
	approve := func(id int64) {
		t.Helper()
		if err := st.SetApprovalState(ctx, id, "dg-carol", "approver", "approved", "dg-carol", &now); err != nil {
			t.Fatalf("SetApprovalState: %v", err)
		}
	}

	a := mk("dg-alice", nil, now.Add(time.Hour))
	if got := get(a.ID); got.TargetID != 0 || got.DirectoryGroup != "tier0" || got.GroupAddedAt != nil || got.GroupMemberDN != "" || got.GroupAttempts != 0 || !got.GroupPersonRow {
		t.Fatalf("a request for a group reads back as %+v", got)
	}
	if due(now)[a.ID] {
		t.Fatal("a pending request is due")
	}
	approve(a.ID)
	if !due(now)[a.ID] {
		t.Fatal("an approved request whose window has begun is not due")
	}
	// An approved group is no approval to connect: it names no target.
	if ok, err := st.HasActiveApproval(ctx, "dg-alice", 0, now); err != nil || ok {
		t.Fatalf("an approved group admits a connection: %v %v", ok, err)
	}
	if active, err := st.ActiveApprovals(ctx, "dg-alice", 0, now, 0); err != nil || len(active) != 0 {
		t.Fatalf("an approved group is an active approval: %+v %v", active, err)
	}
	later := now.Add(30 * time.Minute)
	b := mk("dg-bob", &later, now.Add(2*time.Hour))
	approve(b.ID)
	if due(now)[b.ID] || !due(later)[b.ID] {
		t.Fatal("a window that has not begun is due, or one that has is not")
	}
	if get(b.ID).GroupPersonRow {
		t.Fatal("a person with no row reads back as one with a row")
	}
	if !due(now.Add(3 * time.Hour))[b.ID] {
		t.Fatal("an approved request whose window passed before it was added is not due")
	}

	// A change the directory did not take waits for its next attempt.
	if n, err := st.DeferDirectoryGroupChange(ctx, a.ID, now.Add(time.Minute), "directory down"); err != nil || n != 1 {
		t.Fatalf("DeferDirectoryGroupChange: %d %v", n, err)
	}
	if n, err := st.DeferDirectoryGroupChange(ctx, a.ID, now.Add(time.Minute), "still down"); err != nil || n != 2 {
		t.Fatalf("DeferDirectoryGroupChange again: %d %v", n, err)
	}
	if got := get(a.ID); got.GroupAttempts != 2 || got.GroupLastError != "still down" || got.GroupNextAttempt == nil {
		t.Fatalf("after two deferrals: %+v", got)
	}
	if due(now)[a.ID] || !due(now.Add(time.Minute))[a.ID] {
		t.Fatal("a deferred change is due before its next attempt, or not after it")
	}

	// What an addition is about to put there is on the request before the
	// directory is asked, and may be said again on a retry.
	if err := st.MarkDirectoryGroupAdding(ctx, a.ID, "CN=Tier0,DC=example,DC=com", "CN=old-alice,DC=example,DC=com"); err != nil {
		t.Fatalf("MarkDirectoryGroupAdding: %v", err)
	}
	if err := st.MarkDirectoryGroupAdding(ctx, a.ID, "CN=Tier0,DC=example,DC=com", "CN=dg-alice,DC=example,DC=com"); err != nil {
		t.Fatalf("MarkDirectoryGroupAdding again: %v", err)
	}
	if got := get(a.ID); got.GroupMemberDN != "CN=dg-alice,DC=example,DC=com" || got.GroupDN != "CN=Tier0,DC=example,DC=com" || got.GroupAddedAt != nil || got.GroupAttempts != 2 {
		t.Fatalf("after the attempt is recorded: %+v", got)
	}
	if err := st.MarkDirectoryGroupAdding(ctx, 999999, "x", "y"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("adding on no request: %v", err)
	}

	// Added once, by compare-and-set.
	if err := st.MarkDirectoryGroupAdded(ctx, a.ID, "CN=Tier0,DC=example,DC=com", "CN=dg-alice,DC=example,DC=com", now); err != nil {
		t.Fatalf("MarkDirectoryGroupAdded: %v", err)
	}
	got := get(a.ID)
	if !got.GroupHeld() || got.GroupDN != "CN=Tier0,DC=example,DC=com" || got.GroupMemberDN != "CN=dg-alice,DC=example,DC=com" ||
		got.GroupAttempts != 0 || got.GroupNextAttempt != nil || got.GroupLastError != "" {
		t.Fatalf("after the add: %+v", got)
	}
	if err := st.MarkDirectoryGroupAdded(ctx, a.ID, "x", "y", now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a second add: %v, want ErrConflict", err)
	}
	if err := st.MarkDirectoryGroupAdding(ctx, a.ID, "x", "y"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("an attempt recorded on an added request: %v, want ErrConflict", err)
	}
	for _, id := range []int64{999999} {
		if err := st.MarkDirectoryGroupAdded(ctx, id, "x", "y", now); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("add on no request: %v", err)
		}
		if err := st.MarkDirectoryGroupRemoved(ctx, id, now, "x"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("remove on no request: %v", err)
		}
	}
	if due(now)[a.ID] || !due(now.Add(time.Hour))[a.ID] {
		t.Fatal("a held membership is due inside its window, or not at its end")
	}

	// A request for a target is none of this.
	tr := &store.AccessRequest{Requester: "dg-alice", TargetID: tg.ID, Reason: "x", Status: "pending", ExpiresAt: now.Add(time.Hour)}
	if err := st.CreateAccessRequest(ctx, tr); err != nil {
		t.Fatalf("CreateAccessRequest(target): %v", err)
	}
	approve(tr.ID)
	if err := st.MarkDirectoryGroupAdded(ctx, tr.ID, "x", "y", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("add on a target's request: %v, want ErrNotFound", err)
	}
	if got := get(tr.ID); got.DirectoryGroup != "" || got.TargetID != tg.ID {
		t.Fatalf("a target's request reads back as %+v", got)
	}

	open, err := st.ListDirectoryGroupRequests(ctx, true, 0)
	if err != nil || len(open) != 2 || open[0].ID != b.ID || open[1].ID != a.ID {
		t.Fatalf("open requests for a group: %+v err %v, want %d then %d", open, err, b.ID, a.ID)
	}

	// An access cut ends what the person holds or may yet hold, ignoring case.
	if n, err := st.EndDirectoryGroupRequests(ctx, "DG-Alice", "locked"); err != nil || n != 1 {
		t.Fatalf("EndDirectoryGroupRequests: %d %v", n, err)
	}
	if n, err := st.EndDirectoryGroupRequests(ctx, "dg-alice", "user-deleted"); err != nil || n != 0 {
		t.Fatalf("a second cut ended %d (%v), want 0", n, err)
	}
	if got := get(a.ID); got.GroupEndReason != "locked" || !due(now)[a.ID] {
		t.Fatalf("after the cut: %+v due=%v", got, due(now)[a.ID])
	}
	if err := st.MarkDirectoryGroupRemoved(ctx, a.ID, now, "window-ended"); err != nil {
		t.Fatalf("MarkDirectoryGroupRemoved: %v", err)
	}
	if got := get(a.ID); got.GroupHeld() || got.GroupRemovedAt == nil || got.GroupEndReason != "locked" {
		t.Fatalf("the removal kept the cut's reason? %+v", got)
	}
	if err := st.MarkDirectoryGroupRemoved(ctx, a.ID, now, "x"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a second removal: %v, want ErrConflict", err)
	}
	if _, err := st.DeferDirectoryGroupChange(ctx, a.ID, now, "x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("defer on an ended membership: %v, want ErrNotFound", err)
	}
	if due(now.Add(time.Hour))[a.ID] {
		t.Fatal("an ended membership is due")
	}

	// A cancelled request never added is due once, to be closed.
	if err := st.CancelAccessRequest(ctx, b.ID, "dg-carol", now); err != nil {
		t.Fatalf("CancelAccessRequest: %v", err)
	}
	if !due(now)[b.ID] {
		t.Fatal("a cancelled request never added is not due")
	}
	if err := st.MarkDirectoryGroupRemoved(ctx, b.ID, now, "cancelled"); err != nil {
		t.Fatal(err)
	}
	if open, _ := st.ListDirectoryGroupRequests(ctx, true, 0); len(open) != 0 {
		t.Fatalf("ended requests are still open: %+v", open)
	}
	if all, _ := st.ListDirectoryGroupRequests(ctx, false, 1); len(all) != 1 || all[0].ID != b.ID {
		t.Fatalf("all requests for a group, newest, one: %+v", all)
	}
	for _, id := range []int64{tr.ID, a.ID} {
		if err := st.CancelAccessRequest(ctx, id, "dg-carol", now); err != nil {
			t.Fatal(err)
		}
	}

	// Each group's reading replaces the one before.
	put := func(r store.DirectoryGroupReconcile) {
		t.Helper()
		if err := st.PutDirectoryGroupReconcile(ctx, r); err != nil {
			t.Fatalf("PutDirectoryGroupReconcile: %v", err)
		}
	}
	put(store.DirectoryGroupReconcile{Group: "tier0", GroupDN: "CN=Tier0,DC=example,DC=com", ReconciledAt: now, Members: 3, Held: 1,
		Outside: []string{"CN=eve,DC=example,DC=com", "CN=mallory,DC=example,DC=com"}, Unseen: []string{"CN=bob,DC=example,DC=com"}})
	if recs, err := st.ListDirectoryGroupReconciles(ctx); err != nil || len(recs) != 1 || len(recs[0].Outside) != 2 || len(recs[0].Unseen) != 1 || recs[0].Unseen[0] != "CN=bob,DC=example,DC=com" {
		t.Fatalf("a reading reads back as %+v (%v)", recs, err)
	}
	put(store.DirectoryGroupReconcile{Group: "tier0", GroupDN: "CN=Tier0,DC=example,DC=com", ReconciledAt: now.Add(time.Minute), Error: "unreachable"})
	put(store.DirectoryGroupReconcile{Group: "dmz-admins", GroupDN: "CN=DMZ,DC=example,DC=com", ReconciledAt: now, Members: 1, Held: 1})
	recs, err := st.ListDirectoryGroupReconciles(ctx)
	if err != nil || len(recs) != 2 || recs[0].Group != "dmz-admins" || recs[1].Group != "tier0" {
		t.Fatalf("ListDirectoryGroupReconciles: %+v err %v", recs, err)
	}
	if r := recs[1]; len(r.Outside) != 0 || len(r.Unseen) != 0 || r.Error != "unreachable" || r.Members != 0 || !r.ReconciledAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("the second reading did not replace the first: %+v", r)
	}
}
