package auth

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// The options a door other than the server's own sets on its Resolver before
// it serves (PAMv2's Phase 8). They were the agent broker's resolver
// (internal/agents/auth), a shim over this one since Phase 4, which gave way:
// the agent broker's doors resolve people here, with these set, and the
// server's resolver, which sets none of them, behaves exactly as before.
//
//   - BootstrapOnly: the bootstrap key mints the first administrator and then
//     stops working (PAMvMCP Phase 29, PAM_API_KEY_MODE=bootstrap).
//   - NamedBootstrap: the name the bootstrap principal acts under.
//   - WholeIdentitiesOnly: a token minted for one ceremony (MFA pending or
//     enrolment, a tunnel, a terminal, a watch, a ticket, the extension) and
//     the break-glass key or its session do not act at this door; they are
//     the server's to honour where they were minted for.
//   - Over: whom the resolver reads people and profiles from.
//
// Accountable and CapsOf read the same people and profiles Resolve does.

const (
	bootstrapCheckEvery = 5 * time.Second
	bootstrapAuditEvery = time.Minute
)

// BootstrapGate is what the bootstrap-only rule reads and writes outside the
// resolver.
type BootstrapGate struct {
	// AdminExists answers "is there a person with the admin role". An error
	// counts as yes: refusing the bootstrap key is the closed failure.
	AdminExists func(ctx context.Context) (bool, error)
	// Refused records a refusal of the bootstrap key; it is called at most
	// once a minute per resolver, so a scanner cannot flood the trail.
	Refused func(ctx context.Context)
}

// doorOptions are a Resolver's door options and the bootstrap gate's state.
type doorOptions struct {
	// loginIdle is the server's idle timeout for a full portal login
	// (WithLoginIdle); 0 is none.
	loginIdle time.Duration
	gate      *BootstrapGate
	name      string
	wholeOnly bool
	now       func() time.Time

	mu          sync.Mutex
	checkedAt   time.Time
	hasAdmin    bool
	lastRefused time.Time
}

// BootstrapOnly makes the bootstrap key valid only while gate.AdminExists
// answers no; afterwards it is an opaque refusal, recorded through
// gate.Refused. The answer is re-read at most every five seconds. Call it
// before the resolver serves.
func (r *Resolver) BootstrapOnly(gate BootstrapGate) *Resolver {
	r.door.gate = &gate
	return r
}

// NamedBootstrap names the principal the bootstrap key resolves to (the
// server's is "bootstrap-admin"). Call it before the resolver serves.
func (r *Resolver) NamedBootstrap(name string) *Resolver {
	r.door.name = name
	return r
}

// WholeIdentitiesOnly refuses every principal that is not a whole identity:
// a narrowly scoped token and the break-glass key or its session. Call it
// before the resolver serves.
func (r *Resolver) WholeIdentitiesOnly() *Resolver {
	r.door.wholeOnly = true
	return r
}

// WithClock injects the clock the bootstrap gate's two timers and
// Accountable read (tests). Call it before the resolver serves.
func (r *Resolver) WithClock(now func() time.Time) *Resolver {
	r.door.now = now
	return r
}

// Over has the resolver read people from dir and custom profiles from
// profiles (nil: the four built-in roles only). Call it before the resolver
// serves.
func (r *Resolver) Over(dir Directory, profiles ProfileSource) *Resolver {
	r.dir, r.profiles = dir, profiles
	return r
}

func (r *Resolver) clock() time.Time {
	if r.door.now != nil {
		return r.door.now()
	}
	return time.Now()
}

func (r *Resolver) bootstrapName() string {
	if r.door.name != "" {
		return r.door.name
	}
	return "bootstrap-admin"
}

// bootstrapRefused reports whether the bootstrap gate refuses the key now,
// and records the refusal when it is due.
func (r *Resolver) bootstrapRefused(ctx context.Context) bool {
	g := r.door.gate
	if g == nil {
		return false
	}
	d := &r.door
	d.mu.Lock()
	now := r.clock()
	if d.checkedAt.IsZero() || now.Sub(d.checkedAt) >= bootstrapCheckEvery {
		exists, err := g.AdminExists(ctx)
		d.hasAdmin = exists || err != nil
		d.checkedAt = now
	}
	refused := d.hasAdmin
	due := refused && (d.lastRefused.IsZero() || now.Sub(d.lastRefused) >= bootstrapAuditEvery)
	if due {
		d.lastRefused = now
	}
	d.mu.Unlock()
	if due && g.Refused != nil {
		g.Refused(ctx)
	}
	return refused
}

// Accountable reports whether the person called name can still act: a row of
// that name, whatever its case, that is active and not locked. An agent acts
// only while its owner is accountable (PAMv2's Phase 4): a person deleted,
// deactivated or locked takes their agents with them. An error is no answer,
// and the caller refuses.
func (r *Resolver) Accountable(ctx context.Context, name string) (bool, error) {
	if r.dir == nil {
		return false, nil
	}
	rows, err := r.dir.ListUsersNamed(ctx, name)
	if err != nil {
		return false, err
	}
	now := r.clock()
	for _, u := range rows {
		if strings.EqualFold(u.Username, name) && u.Active && !u.LockedAt(now) {
			return true, nil
		}
	}
	return false, nil
}

// CapsOf is what a role or a custom profile grants, read as Resolve reads
// it, for the rule that no one grants or manages more than they hold
// (Principal.Covers).
func (r *Resolver) CapsOf(ctx context.Context, roleOrProfile string) (CapSet, error) {
	if role, err := ParseGrantRole(roleOrProfile); err == nil {
		return role.CapabilitySet(), nil
	}
	if r.profiles == nil {
		return nil, ErrUnauthorized
	}
	p, err := r.profiles.GetProfile(ctx, roleOrProfile)
	if err != nil {
		return nil, err
	}
	return ParseCapabilities(p.Capabilities)
}

// PersonalTokens is the slice of a store a token a person made for themselves
// is resolved with (PAMv2's Phase 11). A Directory that has it resolves them;
// one that has not, such as the agent broker's own people in memory, does not.
type PersonalTokens interface {
	GetPersonalTokenByHash(ctx context.Context, tokenHashHex string) (*store.PersonalToken, error)
	TouchPersonalToken(ctx context.Context, id int64, at time.Time) error
}

// personalToken resolves a personal token by its hash: ok is false when no
// personal token has it. One that has expired, or whose owner's row is gone,
// inactive or locked, is refused; otherwise it is its owner, with exactly
// their rights, their IP allowlist and device binding, marked as presented
// by that token.
func (r *Resolver) personalToken(ctx context.Context, hash string) (*Principal, bool, error) {
	src, has := r.dir.(PersonalTokens)
	if !has {
		return nil, false, nil
	}
	pt, err := src.GetPersonalTokenByHash(ctx, hash)
	if err != nil {
		return nil, false, nil
	}
	now := time.Now()
	if !now.Before(pt.ExpiresAt) {
		return nil, true, ErrUnauthorized
	}
	rows, err := r.dir.ListUsersNamed(ctx, pt.Username)
	if err != nil || refusedByRow(rows, now) {
		return nil, true, ErrUnauthorized
	}
	u := rowFor(rows, pt.Username)
	if u == nil || u.Username != pt.Username || !u.Active || u.LockedAt(now) {
		return nil, true, ErrUnauthorized
	}
	p, err := r.principalFor(ctx, u.Username, u.Role, false)
	if err != nil {
		return nil, true, ErrUnauthorized
	}
	p.IPAllowlist, p.DeviceFingerprint, p.Groups = u.IPAllowlist, u.DeviceFingerprint, CanonicalGroups(u.Groups, u.SignInGroups)
	p.PersonalToken = pt.ID
	if pt.LastUsedAt == nil || now.Sub(*pt.LastUsedAt) >= time.Minute {
		_ = src.TouchPersonalToken(ctx, pt.ID, now)
	}
	return p, true, nil
}

// SessionToucher is the slice of a store a login's idle timeout stamps its
// use with (PAMv2's Phase 12).
type SessionToucher interface {
	TouchSession(ctx context.Context, id int64, at time.Time) error
}

// WithLoginIdle refuses a full portal login unused for d
// (PAM_LOGIN_IDLE_MIN, PAMv2's Phase 12); 0 is none. A narrow token keeps its
// own short lifetime. Call it before the resolver serves.
func (r *Resolver) WithLoginIdle(d time.Duration) *Resolver {
	r.door.loginIdle = d
	return r
}

// loginActive reports whether s may still act under the idle timeout, and
// stamps its use: at most every quarter of the timeout, and at least once a
// minute, so a login in use is never taken for an idle one.
func (r *Resolver) loginActive(ctx context.Context, s *store.Session) bool {
	idle := r.door.loginIdle
	if idle <= 0 || s.Scope != "" {
		return true
	}
	last := s.CreatedAt
	if s.LastUsedAt != nil && s.LastUsedAt.After(last) {
		last = *s.LastUsedAt
	}
	now := r.clock()
	since := now.Sub(last)
	if since >= idle {
		return false
	}
	every := idle / 4
	if every > time.Minute {
		every = time.Minute
	}
	if since >= every {
		if t, ok := r.dir.(SessionToucher); ok {
			_ = t.TouchSession(ctx, s.ID, now)
		}
	}
	return true
}

// PersonNamed is the principal of the person whose local row is named name
// (PAMv2's Phase 12), for a sign-in that proved who they are without a key
// this resolver reads, such as a registered SSH public key at the proxy. The
// row is read now, so a lock, a deactivation or a deletion stops it at once;
// the principal carries the row's role, IP allowlist and device binding.
func (r *Resolver) PersonNamed(ctx context.Context, name string) (*Principal, error) {
	if r.dir == nil {
		return nil, ErrUnauthorized
	}
	rows, err := r.dir.ListUsersNamed(ctx, name)
	if err != nil {
		return nil, ErrUnauthorized
	}
	now := r.clock()
	u := rowFor(rows, name)
	if u == nil || u.Username != name || refusedByRow(rows, now) || !u.Active || u.LockedAt(now) {
		return nil, ErrUnauthorized
	}
	p, err := r.principalFor(ctx, u.Username, u.Role, false)
	if err != nil {
		return nil, ErrUnauthorized
	}
	p.IPAllowlist, p.DeviceFingerprint, p.Groups = u.IPAllowlist, u.DeviceFingerprint, CanonicalGroups(u.Groups, u.SignInGroups)
	return p, nil
}
