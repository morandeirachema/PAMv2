package api_test

import (
	"context"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// readCounter is a store that counts the estate reads the privilege ranking
// can make.
type readCounter struct {
	store.Store
	reads atomic.Int64
}

func (c *readCounter) ListUsers(ctx context.Context, limit int, after int64) ([]store.User, error) {
	c.reads.Add(1)
	return c.Store.ListUsers(ctx, limit, after)
}
func (c *readCounter) ListTargets(ctx context.Context, limit int, after int64) ([]store.Target, error) {
	c.reads.Add(1)
	return c.Store.ListTargets(ctx, limit, after)
}
func (c *readCounter) ListSafes(ctx context.Context, limit int, after int64) ([]store.Safe, error) {
	c.reads.Add(1)
	return c.Store.ListSafes(ctx, limit, after)
}
func (c *readCounter) ListCredentials(ctx context.Context, targetID int64, limit int, after int64) ([]store.Credential, error) {
	c.reads.Add(1)
	return c.Store.ListCredentials(ctx, targetID, limit, after)
}
func (c *readCounter) ListTargetGrants(ctx context.Context, targetID int64) ([]store.TargetGrant, error) {
	c.reads.Add(1)
	return c.Store.ListTargetGrants(ctx, targetID)
}
func (c *readCounter) ListSessions(ctx context.Context) ([]store.Session, error) {
	c.reads.Add(1)
	return c.Store.ListSessions(ctx)
}
func (c *readCounter) ReachGrantSnapshot(ctx context.Context, subjects []store.GrantSubject) ([]store.SubjectGrant, []int64, error) {
	c.reads.Add(1)
	return c.Store.ReachGrantSnapshot(ctx, subjects)
}

// TestTheRankingReadsTheEstateOnce is finding EB (PAMv2's Phase 14): the
// privilege ranking reads the estate once for everyone, so a thousand people
// cost it the store reads ten do; before, each person and each agent read
// the targets, the safes and the grants anew. The ranking itself is the same:
// every person listed, each with their grant.
func TestTheRankingReadsTheEstateOnce(t *testing.T) {
	reads := func(people int) (int64, int) {
		t.Helper()
		ctx := context.Background()
		st := &readCounter{Store: memstore.New()}
		srv, _ := newTestServerStoreOpts(t, nil, st, api.Options{})
		var targets []int64
		for i := 0; i < 3; i++ {
			tg := &store.Target{Name: fmt.Sprintf("web-%02d", i), Host: "10.0.0.1", Port: 22, OSType: "linux", Protocol: "ssh"}
			if err := st.CreateTarget(ctx, tg); err != nil {
				t.Fatal(err)
			}
			targets = append(targets, tg.ID)
		}
		for i := 0; i < people; i++ {
			name := fmt.Sprintf("person-%04d", i)
			if err := st.CreateUser(ctx, &store.User{Username: name, Role: "user", Active: true, TokenHash: auth.TokenHash(name)}); err != nil {
				t.Fatal(err)
			}
			if err := st.CreateTargetGrant(ctx, &store.TargetGrant{TargetID: targets[i%3], SubjectType: "user", Subject: name}); err != nil {
				t.Fatal(err)
			}
		}
		if err := st.CreateTargetGrant(ctx, &store.TargetGrant{TargetID: targets[0], SubjectType: store.GrantSubjectAgent, Subject: "bot"}); err != nil {
			t.Fatal(err)
		}
		st.reads.Store(0)
		code, body := do(t, srv, http.MethodGet, "/api/access/ranking?limit=500", testAPIKey, nil)
		if code != http.StatusOK {
			t.Fatalf("ranking: %d %s", code, body)
		}
		n := st.reads.Load()
		m := jsonMap(t, body)
		total := int(m["total"].(float64))
		for _, x := range m["subjects"].([]any) {
			s := x.(map[string]any)
			if s["kind"] == "person" && s["targets"].(float64) != 1 {
				t.Fatalf("%v reaches %v targets, want its one grant", s["name"], s["targets"])
			}
		}
		return n, total
	}
	few, fewTotal := reads(10)
	many, manyTotal := reads(1000)
	if fewTotal != 11 || manyTotal != 1001 {
		t.Fatalf("ranked %d and %d subjects, want 11 and 1001 (people and the agent)", fewTotal, manyTotal)
	}
	if many != few {
		t.Fatalf("the ranking made %d store reads for 10 people and %d for 1000: it reads the estate per subject", few, many)
	}
}
