package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestTheServersResolverSetsNoDoorOption: a resolver built as the server
// builds it is unchanged by Phase 8's door options: its bootstrap key is a
// permanent administrator named bootstrap-admin, and the break-glass key and
// narrow sessions resolve, for the server's own doors to judge.
func TestTheServersResolverSetsNoDoorOption(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	if err := st.CreateUser(ctx, &store.User{Username: "root", Role: "admin", Active: true, TokenHash: TokenHash("root-token")}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, &store.Session{Username: "root", Role: "admin", Scope: SessionScopeMFAPending, TokenHash: TokenHash("mfa"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	r, err := NewResolver(st, "boot-key", TokenHash("glass-key"))
	if err != nil {
		t.Fatal(err)
	}
	if p, err := r.Resolve(ctx, "boot-key"); err != nil || p.Name != "bootstrap-admin" || !p.Bootstrap {
		t.Fatalf("bootstrap key with an administrator present: %+v %v", p, err)
	}
	if p, err := r.Resolve(ctx, "glass-key"); err != nil || !p.BreakGlass {
		t.Fatalf("break-glass key: %+v %v", p, err)
	}
	if p, err := r.Resolve(ctx, "mfa"); err != nil || !p.MFAPending {
		t.Fatalf("an MFA-pending session: %+v %v", p, err)
	}
}

// TestDoorOptions: the options the agent broker's doors set. The bootstrap
// key acts under the name given and stops once an administrator exists, the
// answer re-read every five seconds and a refusal recorded at most once a
// minute; an unreadable answer refuses; only whole identities resolve.
func TestDoorOptions(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	if err := st.CreateSession(ctx, &store.Session{Username: "root", Role: "admin", Scope: SessionScopeWatch, TokenHash: TokenHash("watch"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, &store.Session{Username: "root", Role: "admin", Scope: SessionScopeBreakGlass, TokenHash: TokenHash("glass-session"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, &store.Session{Username: "root", Role: "admin", TokenHash: TokenHash("whole"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	admin, broken, refusals, asked := false, false, 0, 0
	gate := BootstrapGate{
		AdminExists: func(context.Context) (bool, error) {
			asked++
			if broken {
				return false, errors.New("store down")
			}
			return admin, nil
		},
		Refused: func(context.Context) { refusals++ },
	}
	r, err := NewResolver(st, "boot-key", TokenHash("glass-key"))
	if err != nil {
		t.Fatal(err)
	}
	r.NamedBootstrap("admin").WholeIdentitiesOnly().BootstrapOnly(gate).WithClock(func() time.Time { return now })

	if p, err := r.Resolve(ctx, "boot-key"); err != nil || p.Name != "admin" || !p.Bootstrap {
		t.Fatalf("bootstrap key with no administrator: %+v %v", p, err)
	}
	admin = true
	if _, err := r.Resolve(ctx, "boot-key"); err != nil {
		t.Fatal("the answer was re-read before five seconds passed")
	}
	now = now.Add(5 * time.Second)
	for i := 0; i < 3; i++ {
		if p, err := r.Resolve(ctx, "boot-key"); err == nil {
			t.Fatalf("bootstrap key once an administrator exists: %+v", p)
		}
	}
	if refusals != 1 || asked != 2 {
		t.Fatalf("refusals recorded %d (want 1), answers read %d (want 2)", refusals, asked)
	}
	now = now.Add(time.Minute)
	_, _ = r.Resolve(ctx, "boot-key")
	if refusals != 2 {
		t.Fatalf("a refusal a minute later was not recorded: %d", refusals)
	}
	admin, broken = false, true
	now = now.Add(5 * time.Second)
	if _, err := r.Resolve(ctx, "boot-key"); err == nil {
		t.Fatal("an unreadable answer let the bootstrap key in")
	}

	for _, refused := range []string{"glass-key", "glass-session", "watch"} {
		if p, err := r.Resolve(ctx, refused); err == nil {
			t.Errorf("%s resolved at a whole-identities door: %+v", refused, p)
		}
	}
	if p, err := r.Resolve(ctx, "whole"); err != nil || p.Name != "root" {
		t.Fatalf("a whole session: %+v %v", p, err)
	}
}

// TestAccountableAndCapsOf read the people and profiles Resolve reads.
func TestAccountableAndCapsOf(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	future := time.Now().Add(time.Hour)
	for _, u := range []store.User{
		{Username: "Ada", Role: "admin", Active: true, TokenHash: TokenHash("a")},
		{Username: "off", Role: "admin", TokenHash: TokenHash("o")},
		{Username: "lou", Role: "admin", Active: true, LockedReason: "left", LockedUntil: &future, TokenHash: TokenHash("l")},
	} {
		if err := st.CreateUser(ctx, &u); err != nil {
			t.Fatal(err)
		}
		if u.Username == "off" {
			if err := st.UpdateUserActive(ctx, u.ID, false); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := st.CreateProfile(ctx, &store.Profile{Name: "keeper", Capabilities: []string{"read_inventory", "manage_agents"}}); err != nil {
		t.Fatal(err)
	}
	r, _ := NewResolver(nil, "", "")
	if ok, err := r.Accountable(ctx, "ada"); ok || err != nil {
		t.Fatal("a resolver over nobody found someone accountable")
	}
	r.Over(st, nil)
	for name, want := range map[string]bool{"ada": true, "ADA": true, "off": false, "lou": false, "nobody": false} {
		if ok, err := r.Accountable(ctx, name); err != nil || ok != want {
			t.Errorf("Accountable(%s) = %v %v, want %v", name, ok, err, want)
		}
	}
	if caps, err := r.CapsOf(ctx, "approver"); err != nil || !caps[CapApprove] || caps[CapManageUsers] {
		t.Fatalf("a role's capabilities: %v %v", caps, err)
	}
	if _, err := r.CapsOf(ctx, "keeper"); err == nil {
		t.Fatal("a profile resolved with no profile source")
	}
	r.Over(st, st)
	if caps, err := r.CapsOf(ctx, "keeper"); err != nil || !caps[CapManageAgents] || caps[CapManageUsers] {
		t.Fatalf("a profile's capabilities: %v %v", caps, err)
	}
}

// TestALoginIdleTooLongStops is PAMv2's Phase 12: with an idle timeout a
// full portal login unused for it is refused, one in use is stamped and goes
// on, and a narrow token and every login without the setting are as before.
func TestALoginIdleTooLongStops(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	now := time.Now()
	for _, s := range []*store.Session{
		{Username: "root", Role: "admin", TokenHash: TokenHash("busy"), ExpiresAt: now.Add(time.Hour)},
		{Username: "root", Role: "admin", Scope: SessionScopeWatch, TokenHash: TokenHash("watch"), ExpiresAt: now.Add(time.Hour)},
	} {
		if err := st.CreateSession(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	clock := now
	r, _ := NewResolver(st, "", "")
	r.WithLoginIdle(10 * time.Minute).WithClock(func() time.Time { return clock })
	// In use every few minutes: never idle, and stamped as used.
	for i := 0; i < 5; i++ {
		clock = clock.Add(4 * time.Minute)
		if _, err := r.Resolve(ctx, "busy"); err != nil {
			t.Fatalf("a login in use, at +%v: %v", clock.Sub(now), err)
		}
	}
	// Left alone past the timeout: refused.
	clock = clock.Add(11 * time.Minute)
	if p, err := r.Resolve(ctx, "busy"); err == nil {
		t.Fatalf("an idle login resolved: %+v", p)
	}
	// A narrow token keeps its own lifetime.
	if _, err := r.Resolve(ctx, "watch"); err != nil {
		t.Fatalf("a watch token under the idle timeout: %v", err)
	}
	// Without the setting, as before.
	plain, _ := NewResolver(st, "", "")
	if err := st.CreateSession(ctx, &store.Session{Username: "root", Role: "admin", TokenHash: TokenHash("old"), ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := plain.Resolve(ctx, "old"); err != nil {
		t.Fatalf("a login with no idle timeout: %v", err)
	}
}
