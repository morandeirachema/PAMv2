package storetest

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testBackchannel covers the Phase 67 questions put to approvers'
// authenticators: one per call and approver; a claim that hands a due
// request to exactly one of many claimers and holds it for the lease; the
// mark that lets one approver be asked one question at a time, whoever
// races; a take that exactly one caller wins; deletion by call and a sweep.
func testBackchannel(t *testing.T, st store.Store) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	mk := func(call, approver string, due, expires time.Time) *store.BackchannelRequest {
		t.Helper()
		r := &store.BackchannelRequest{CallID: call, Approver: approver, Issuer: "https://idp.example", Subject: approver + "-sub", Interval: 5, NextAt: due, ExpiresAt: expires}
		must(t, st.CreateBackchannelRequest(ctx, r))
		if r.ID == 0 || r.CreatedAt.IsZero() {
			t.Fatalf("id and created_at not assigned: %+v", r)
		}
		return r
	}
	a := mk("c1", "bob", now, now.Add(time.Hour))
	wantErr(t, st.CreateBackchannelRequest(ctx, &store.BackchannelRequest{CallID: "c1", Approver: "bob", Issuer: "i", Subject: "s", NextAt: now, ExpiresAt: now.Add(time.Hour)}), store.ErrConflict)
	b := mk("c2", "bob", now.Add(-time.Minute), now.Add(time.Hour))
	c := mk("c1", "carol", now.Add(time.Minute), now.Add(time.Hour))  // not due yet
	d := mk("c3", "dave", now.Add(-time.Hour), now.Add(-time.Second)) // due, but expired
	all, err := st.ListBackchannelRequests(ctx)
	must(t, err)
	if len(all) != 4 || all[0].ID != a.ID || all[3].ID != d.ID || all[0].Asking || all[0].AuthReqEnc != "" || all[0].AskedAt != nil ||
		all[0].Subject != "bob-sub" || all[0].Interval != 5 || !all[0].NextAt.Equal(now) || !all[0].ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("read back: %+v", all)
	}

	// A claim hands out what is due and not expired, the longest due first
	// when there is a limit, and holds each for the lease.
	one, err := st.ClaimBackchannelRequests(ctx, now, time.Minute, 1)
	must(t, err)
	if len(one) != 1 || one[0].ID != b.ID || !one[0].NextAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("a claim limited to one: %+v", one)
	}
	rest, err := st.ClaimBackchannelRequests(ctx, now, time.Minute, 10)
	must(t, err)
	if len(rest) != 1 || rest[0].ID != a.ID {
		t.Fatalf("the rest of what is due: %+v", rest)
	}
	if again, _ := st.ClaimBackchannelRequests(ctx, now.Add(30*time.Second), time.Minute, 10); len(again) != 0 {
		t.Fatalf("claimed inside the lease: %+v", again)
	}
	later, err := st.ClaimBackchannelRequests(ctx, now.Add(time.Minute), time.Hour, 10)
	must(t, err)
	if len(later) != 3 || later[0].ID != a.ID || later[1].ID != b.ID || later[2].ID != c.ID {
		t.Fatalf("after the lease, by id: %+v", later)
	}
	// Twenty claimers of one due request: it goes to one.
	e := mk("c4", "erin", now.Add(2*time.Minute), now.Add(time.Hour))
	var wg sync.WaitGroup
	var got atomic.Int32
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rows, err := st.ClaimBackchannelRequests(ctx, now.Add(2*time.Minute), time.Minute, 10)
			if err != nil {
				t.Error(err)
			}
			got.Add(int32(len(rows)))
		}()
	}
	wg.Wait()
	if got.Load() != 1 {
		t.Fatalf("one due request was claimed %d times", got.Load())
	}

	// An approver holds one question at a time.
	must(t, st.BeginBackchannelAsk(ctx, a.ID))
	must(t, st.BeginBackchannelAsk(ctx, a.ID)) // again is no error
	wantErr(t, st.BeginBackchannelAsk(ctx, b.ID), store.ErrConflict)
	must(t, st.BeginBackchannelAsk(ctx, c.ID)) // another approver's
	wantErr(t, st.BeginBackchannelAsk(ctx, 1<<40), store.ErrNotFound)

	// What a step learned is kept; the mark is not its to change.
	asked := now.Add(time.Second)
	a.AuthReqEnc, a.Interval, a.NextAt, a.AskedAt, a.ExpiresAt, a.Asking = "sealed", 10, now.Add(10*time.Second), &asked, now.Add(2*time.Minute), false
	must(t, st.SaveBackchannelRequest(ctx, a))
	wantErr(t, st.SaveBackchannelRequest(ctx, &store.BackchannelRequest{ID: 1 << 40, NextAt: now, ExpiresAt: now}), store.ErrNotFound)
	all, _ = st.ListBackchannelRequests(ctx)
	if r := all[0]; r.AuthReqEnc != "sealed" || r.Interval != 10 || !r.NextAt.Equal(now.Add(10*time.Second)) || r.AskedAt == nil || !r.AskedAt.Equal(asked) ||
		!r.ExpiresAt.Equal(now.Add(2*time.Minute)) || !r.Asking || r.CallID != "c1" || r.Approver != "bob" {
		t.Fatalf("saved: %+v", r)
	}

	// Twenty takers: one gets the row. Then the approver's next question
	// may be asked, and of two that race for it one wins.
	var won atomic.Int32
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := st.TakeBackchannelRequest(ctx, a.ID)
			switch {
			case err == nil && r.ID == a.ID && r.AuthReqEnc == "sealed" && r.Subject == "bob-sub":
				won.Add(1)
			case !errors.Is(err, store.ErrNotFound):
				t.Errorf("take: %v %+v", err, r)
			}
		}()
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatalf("%d takers won", won.Load())
	}
	f := mk("c5", "bob", now, now.Add(time.Hour))
	won.Store(0)
	for _, id := range []int64{b.ID, f.ID} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch err := st.BeginBackchannelAsk(ctx, id); {
			case err == nil:
				won.Add(1)
			case !errors.Is(err, store.ErrConflict):
				t.Errorf("begin: %v", err)
			}
		}()
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatalf("%d of an approver's two questions were marked at once", won.Load())
	}

	// By call, and by expiry.
	n, err := st.DeleteBackchannelRequests(ctx, "c1")
	must(t, err)
	if n != 1 { // carol's: bob's was taken
		t.Fatalf("deleted %d of c1", n)
	}
	n, err = st.SweepBackchannelRequests(ctx, now)
	must(t, err)
	if n != 1 { // dave's
		t.Fatalf("swept %d", n)
	}
	all, _ = st.ListBackchannelRequests(ctx)
	if len(all) != 3 || all[0].ID != b.ID || all[1].ID != e.ID || all[2].ID != f.ID {
		t.Fatalf("what is left: %+v", all)
	}
	if n, _ := st.SweepBackchannelRequests(ctx, now.Add(2*time.Hour)); n != 3 {
		t.Fatalf("swept %d at the end", n)
	}
}
