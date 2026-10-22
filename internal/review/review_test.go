package review

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/morandeirachema/pamvmcp/internal/store"
)

type fake struct {
	keys    []store.AgentKey
	grants  []store.TargetGrant
	targets []store.Target
	creds   []store.Credential
	users   []store.User
	err     error
}

func (f *fake) ListAgentKeys(context.Context) ([]store.AgentKey, error) { return f.keys, f.err }
func (f *fake) ListGrants(context.Context, int64) ([]store.TargetGrant, error) {
	return f.grants, f.err
}
func (f *fake) ListTargets(context.Context) ([]store.Target, error) { return f.targets, f.err }
func (f *fake) ListCredentials(context.Context, int64) ([]store.Credential, error) {
	return f.creds, f.err
}
func (f *fake) ListUsers(context.Context) ([]store.User, error) { return f.users, f.err }

func kinds(fs []Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Kind + ":" + f.Subject
	}
	return out
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Every rule fires on its own row and on nothing else; the listing order is
// by kind then id.
func TestEachRule(t *testing.T) {
	now := time.Date(2026, 10, 22, 12, 0, 0, 0, time.UTC)
	idle, credAge := 30*24*time.Hour, 90*24*time.Hour
	old := now.Add(-40 * 24 * time.Hour)
	fresh := now.Add(-time.Hour)
	exp := now.Add(24 * time.Hour)
	retired := old
	f := &fake{
		users: []store.User{{Username: "alice"}},
		keys: []store.AgentKey{
			{ID: 1, Name: "idle-never", Owner: "alice", CreatedAt: old, ExpiresAt: &exp},
			{ID: 2, Name: "idle-used", Owner: "alice", CreatedAt: old, LastUsedAt: &old, ExpiresAt: &exp},
			{ID: 3, Name: "fresh-noexp", Owner: "alice", CreatedAt: fresh},
			{ID: 4, Name: "orphan", Owner: "Bob", CreatedAt: fresh, ExpiresAt: &exp},
			{ID: 5, Name: "gone", Owner: "bob", CreatedAt: old, RetiredAt: &retired},
			{ID: 6, Name: "suspended-idle", Owner: "alice", CreatedAt: old, Disabled: true},
		},
		targets: []store.Target{{ID: 10, Name: "web", CreatedAt: old}, {ID: 11, Name: "lonely", CreatedAt: fresh}, {ID: 12, Name: "expired-only", CreatedAt: old}},
		grants: []store.TargetGrant{
			{ID: 20, TargetID: 10, Agent: "idle-used", CreatedAt: old, LastUsedAt: &old, GrantedBy: "admin"},
			{ID: 21, TargetID: 10, Agent: "fresh-noexp", CreatedAt: fresh, ExpiresAt: &exp},
			{ID: 22, TargetID: 12, Agent: "fresh-noexp", CreatedAt: old, ExpiresAt: &old},
		},
		creds: []store.Credential{
			{ID: 30, TargetID: 10, Username: "root", Kind: store.CredPassword, CreatedAt: now.Add(-100 * 24 * time.Hour)},
			{ID: 31, TargetID: 10, Kind: store.CredBearer, CreatedAt: fresh},
		},
	}
	got, err := Findings(context.Background(), f, now, idle, credAge)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"agent_idle:idle-never", "agent_idle:idle-used",
		"agent_orphaned:orphan",
		"key_no_expiry:fresh-noexp",
		"grant_unused:idle-used@web", "grant_standing:idle-used@web",
		"credential_old:web/root",
		"target_unreachable:lonely", "target_unreachable:expired-only",
	}
	if g := kinds(got); !equal(g, want) {
		t.Fatalf("got %v\nwant %v", g, want)
	}
	// Evidence names the reason in days.
	if got[0].Evidence != "never used; created 40d ago" || got[1].Evidence != "last used 40d ago" || got[2].Evidence != "owner Bob is no longer a user; status active" {
		t.Fatalf("evidence: %q %q %q", got[0].Evidence, got[1].Evidence, got[2].Evidence)
	}
	if got[5].Evidence != "no expiry; granted by admin 40d ago" || got[6].Evidence != "created 100d ago; rotation age 90d" {
		t.Fatalf("evidence: %q %q", got[5].Evidence, got[6].Evidence)
	}
	// The row ids are the ones a decision acts on.
	if got[4].ID != 20 || got[6].ID != 30 || got[7].ID != 11 || got[2].ID != 4 {
		t.Fatalf("ids: %+v", got)
	}
}

// The idle boundary is strict: exactly the period is not stale, one second
// more is.
func TestIdleBoundary(t *testing.T) {
	now := time.Date(2026, 10, 22, 12, 0, 0, 0, time.UTC)
	idle := 30 * 24 * time.Hour
	exp := now.Add(time.Hour)
	at := now.Add(-idle)
	f := &fake{users: []store.User{{Username: "a"}}, keys: []store.AgentKey{{ID: 1, Name: "edge", Owner: "a", CreatedAt: at, ExpiresAt: &exp}}}
	got, _ := Findings(context.Background(), f, now, idle, idle)
	if len(got) != 0 {
		t.Fatalf("exactly idle must not fire: %+v", got)
	}
	f.keys[0].CreatedAt = at.Add(-time.Second)
	got, _ = Findings(context.Background(), f, now, idle, idle)
	if len(got) != 1 || got[0].Kind != KindAgentIdle {
		t.Fatalf("one second past idle must fire: %+v", got)
	}
	used := now.Add(-idle)
	f.keys[0].LastUsedAt = &used
	if got, _ = Findings(context.Background(), f, now, idle, idle); len(got) != 0 {
		t.Fatalf("used exactly idle ago must not fire: %+v", got)
	}
}

// A source error is an error, never an empty review.
func TestSourceError(t *testing.T) {
	f := &fake{err: errors.New("down")}
	if _, err := Findings(context.Background(), f, time.Now(), time.Hour, time.Hour); err == nil {
		t.Fatal("expected an error")
	}
	if Known("nope") || !Known(KindGrantUnused) {
		t.Fatal("Known")
	}
}
