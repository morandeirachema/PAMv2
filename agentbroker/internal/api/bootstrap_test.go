package api_test

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
	"github.com/morandeirachema/pamv2/agentbroker/internal/vault"
)

// TestBootstrapKeyIsBootstrapOnly: with no administrator the bootstrap key
// mints the first one; within the five-second cache it still works; after it
// the key is an opaque 401 and auth.bootstrap_refused is in the trail once,
// however many times it is presented within a minute. In "always" mode it
// keeps working.
func TestBootstrapKeyIsBootstrapOnly(t *testing.T) {
	mk, _ := vault.GenerateMasterKey()
	v, _ := vault.New(mk)
	st := memstore.New()
	now := time.Date(2026, 10, 22, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	resolver := auth.NewResolver(adminKey, st).BootstrapOnly(st).WithClock(clock)
	s, err := api.New(st, v, resolver, api.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	h := &harness{t: t, srv: srv, st: st}

	h.want(h.do("GET", "/api/me", adminKey, nil, nil), 200)
	var admin struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "root-admin", "role": "admin"}, &admin), 201)
	// The cached answer holds for five seconds.
	h.want(h.do("GET", "/api/me", adminKey, nil, nil), 200)
	now = now.Add(6 * time.Second)
	h.want(h.do("GET", "/api/me", adminKey, nil, nil), 401)
	h.want(h.do("GET", "/api/me", adminKey, nil, nil), 401)
	now = now.Add(time.Second)
	h.want(h.do("GET", "/api/targets", adminKey, nil, nil), 401)
	// The minted administrator carries on.
	h.want(h.do("GET", "/api/me", admin.Token, nil, nil), 200)
	// One refusal row per minute, not one per request.
	var trail []store.AuditEvent
	h.want(h.do("GET", "/api/audit?limit=50", admin.Token, nil, &trail), 200)
	refused := 0
	for _, ev := range trail {
		if ev.Action == auth.ActionBootstrapRefused {
			refused++
			if ev.Actor != "bootstrap" {
				t.Fatalf("refusal actor: %+v", ev)
			}
		}
	}
	if refused != 1 {
		t.Fatalf("refusal rows: %d, want 1", refused)
	}
	now = now.Add(time.Minute)
	h.want(h.do("GET", "/api/me", adminKey, nil, nil), 401)
	h.want(h.do("GET", "/api/audit?limit=50", admin.Token, nil, &trail), 200)
	refused = 0
	for _, ev := range trail {
		if ev.Action == auth.ActionBootstrapRefused {
			refused++
		}
	}
	if refused != 2 {
		t.Fatalf("refusal rows after a minute: %d, want 2", refused)
	}

	// "always" (a plain resolver) keeps the key working after an administrator exists.
	st2 := memstore.New()
	s2, err := api.New(st2, v, auth.NewResolver(adminKey, st2), api.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	srv2 := httptest.NewServer(s2.Handler())
	t.Cleanup(srv2.Close)
	h2 := &harness{t: t, srv: srv2, st: st2}
	h2.want(h2.do("POST", "/api/users", adminKey, map[string]any{"username": "root-admin", "role": "admin"}, nil), 201)
	h2.want(h2.do("GET", "/api/me", adminKey, nil, nil), 200)
}
