package api_test

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
)

// undoFails is a store whose trail cannot record a binding, a target's stop
// or the kill switch, and whose undo of that change fails too when the test
// says so: a database lost between the change and its row.
type undoFails struct {
	*memstore.Memstore
	bind, unbind, enable, disable atomic.Bool
	puts                          atomic.Int64 // kill-switch writes that still succeed
}

func (u *undoFails) AppendAudit(ctx context.Context, e *store.AuditEvent) error {
	switch e.Action {
	case store.ActionUserSubjectBound, store.ActionUserSubjectUnbound, store.ActionTargetDisabled, store.ActionTargetEnabled,
		store.ActionKillSwitchEngaged, store.ActionKillSwitchReleased:
		return errors.New("trail down")
	}
	return u.Memstore.AppendAudit(ctx, e)
}

func (u *undoFails) BindUserSubject(ctx context.Context, b *store.UserSubject) error {
	if u.bind.Load() {
		return errors.New("store unreachable")
	}
	return u.Memstore.BindUserSubject(ctx, b)
}

func (u *undoFails) UnbindUserSubject(ctx context.Context, userID, id int64) error {
	if u.unbind.Load() {
		return errors.New("store unreachable")
	}
	return u.Memstore.UnbindUserSubject(ctx, userID, id)
}

func (u *undoFails) EnableTarget(ctx context.Context, id int64) error {
	if u.enable.Load() {
		return errors.New("store unreachable")
	}
	return u.Memstore.EnableTarget(ctx, id)
}

func (u *undoFails) DisableTarget(ctx context.Context, id int64, at time.Time, by, reason string) error {
	if u.disable.Load() {
		return errors.New("store unreachable")
	}
	return u.Memstore.DisableTarget(ctx, id, at, by, reason)
}

func (u *undoFails) PutSetting(ctx context.Context, key, value string) error {
	if key == "killswitch" && u.puts.Add(-1) < 0 {
		return errors.New("store unreachable")
	}
	return u.Memstore.PutSetting(ctx, key, value)
}

// TestAnUndoThatFailsIsSaid (gap G62): a change whose trail row cannot be
// written is undone, and the human told nothing changed. When the undo fails
// too, the change may stand with no record of it, and the human is told
// exactly that and where to look, never that nothing changed. The binding's
// removal is the case that matters most: it lets a person approve the calls
// made for them again.
func TestAnUndoThatFailsIsSaid(t *testing.T) {
	r := newUserRig(t)
	r.inventory()
	jv, err := jwtid.New([]jwtid.Issuer{{Issuer: r.idp.URL, JWKSURL: r.idp.JWKSURL(), Audience: "pamvmcp", Delegation: jwtid.DelegationUser}})
	if err != nil {
		t.Fatal(err)
	}
	st := &undoFails{Memstore: r.st}
	st.puts.Store(1 << 30)
	s, err := api.New(st, r.vault, r.resolver, api.Options{Version: "test", Agents: r.verifier, Broker: newBrokerOver(t, r.st, userPolicy),
		SessionKey: []byte("0123456789abcdef0123456789abcdef"), SSH: sshexec.Config{Timeout: 5 * time.Second}, Issuers: func() *jwtid.Verifier { return jv }})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	down := &mcpHarness{harness: &harness{t: t, srv: hs, st: r.st}}
	dana := r.userID("dana")
	said := func(what string, code int, e map[string]any, wants ...string) {
		t.Helper()
		msg := fmt.Sprint(e["error"])
		if code != 503 || strings.Contains(msg, "not changed") || strings.Contains(msg, "nothing was bound") || strings.Contains(msg, "was kept") {
			t.Fatalf("%s: %d %q", what, code, msg)
		}
		for _, w := range wants {
			if !strings.Contains(msg, w) {
				t.Fatalf("%s: %q does not say %q", what, msg, w)
			}
		}
	}
	var e map[string]any

	// A binding the trail cannot record, and that cannot be taken back.
	st.unbind.Store(true)
	code := down.do("POST", fmt.Sprintf("/api/users/%d/subjects", dana), adminKey, map[string]any{"issuer": r.idp.URL, "subject": danaSub}, &e).StatusCode
	said("a binding that could not be taken back", code, e, "could not be taken back", "may stand with no record", "GET /api/users")
	if u, err := r.st.UserBySubject(t.Context(), r.idp.URL, danaSub); err != nil || u.Username != "dana" {
		t.Fatalf("the binding the answer says may stand: %+v %v", u, err)
	}
	st.unbind.Store(false)

	// Its removal, unrecorded and not put back: dana may approve again.
	subjects, _ := r.st.ListUserSubjects(t.Context())
	st.bind.Store(true)
	code = down.do("DELETE", fmt.Sprintf("/api/users/%d/subjects/%d", dana, subjects[0].ID), adminKey, nil, &e).StatusCode
	said("an unbinding that could not be put back", code, e, "could not be put back", "may approve the calls made for it", "GET /api/users")
	if _, err := r.st.UserBySubject(t.Context(), r.idp.URL, danaSub); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the binding the answer says may be gone: %v", err)
	}
	st.bind.Store(false)

	// A target's stop, and its end.
	st.enable.Store(true)
	code = down.do("POST", fmt.Sprintf("/api/targets/%d/disable", r.spare), adminKey, map[string]any{"reason": "incident"}, &e).StatusCode
	said("a stop that could not be undone", code, e, "may now be disabled", fmt.Sprintf("GET /api/targets/%d", r.spare))
	if tg, _ := r.st.GetTarget(t.Context(), int64(r.spare)); !tg.Disabled() {
		t.Fatal("the target the answer says may be disabled is not")
	}
	st.enable.Store(false)
	st.disable.Store(true)
	code = down.do("POST", fmt.Sprintf("/api/targets/%d/enable", r.spare), adminKey, nil, &e).StatusCode
	said("an end of a stop that could not be undone", code, e, "may now be enabled")
	if tg, _ := r.st.GetTarget(t.Context(), int64(r.spare)); tg.Disabled() {
		t.Fatal("the target the answer says may be enabled is not")
	}
	st.disable.Store(false)

	// The kill switch.
	st.puts.Store(1) // the change is written; putting the old state back is not
	code = down.do("POST", "/api/killswitch", adminKey, map[string]any{"engaged": true, "reason": "drill"}, &e).StatusCode
	said("a kill switch that could not be put back", code, e, "may now be engaged", "GET /api/killswitch")
	var ks map[string]any
	st.puts.Store(1 << 30)
	r.want(r.do("GET", "/api/killswitch", adminKey, nil, &ks), 200)
	if ks["engaged"] != true {
		t.Fatalf("the switch the answer says may be engaged: %v", ks)
	}

	// The undo that works is still answered as before.
	code = down.do("POST", "/api/killswitch", adminKey, map[string]any{"engaged": false}, &e).StatusCode
	if code != 503 || !strings.Contains(fmt.Sprint(e["error"]), "the kill switch was not changed") {
		t.Fatalf("a release the trail cannot record, undone: %d %v", code, e)
	}
}
