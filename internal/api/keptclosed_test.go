package api_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
)

// TestWhatClosedATargetGoesAndItStaysClosed is finding FZ through the API: each
// way PAMv2 deletes what closed a target, short of an act on that target,
// leaves it out of reach of a person no grant names, with one row that says
// why. The reach report is the oracle: it is held to the connect decision by
// TestReachMatchesCanConnect.
func TestWhatClosedATargetGoesAndItStaysClosed(t *testing.T) {
	for _, tc := range []struct {
		reason string
		close  func(t *testing.T, e *keptClosedEnv)
		remove func(t *testing.T, e *keptClosedEnv)
	}{
		{"grant-expired",
			func(t *testing.T, e *keptClosedEnv) {
				e.post(t, e.path("/grants"), map[string]any{"subject_type": "user", "subject": "ada", "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
			},
			func(t *testing.T, e *keptClosedEnv) { e.sweep(time.Now().Add(2 * time.Hour)) }},
		{"credential-deleted",
			func(t *testing.T, e *keptClosedEnv) {
				e.ref = e.post(t, "/api/credentials", map[string]any{"target_id": e.target, "username": "ada", "secret_type": "password", "secret": "s3cret-value"})
				e.post(t, e.path("/grants"), map[string]any{"subject_type": "user", "subject": "ada", "credential_id": e.ref})
			},
			func(t *testing.T, e *keptClosedEnv) {
				e.do(t, http.MethodDelete, fmt.Sprintf("/api/credentials/%d", e.ref), nil, http.StatusNoContent)
			}},
		{"safe-deleted",
			func(t *testing.T, e *keptClosedEnv) {
				e.ref = e.post(t, "/api/safes", map[string]any{"name": "prod"})
				e.do(t, http.MethodPut, e.path("/safe"), map[string]any{"safe_id": e.ref}, http.StatusNoContent)
			},
			func(t *testing.T, e *keptClosedEnv) {
				e.do(t, http.MethodDelete, fmt.Sprintf("/api/safes/%d", e.ref), nil, http.StatusNoContent)
			}},
		{"label-rule-deleted",
			func(t *testing.T, e *keptClosedEnv) {
				e.do(t, http.MethodPut, e.path(""), map[string]any{"name": "web-01", "host": "10.0.0.5", "port": 22, "os_type": "linux", "protocol": "ssh", "labels": map[string]string{"env": "prod"}}, http.StatusOK)
				r := &store.LabelRule{Selector: "env=prod", SubjectType: "user", Subject: "ada"}
				if err := e.st.CreateLabelRule(context.Background(), r); err != nil {
					t.Fatal(err)
				}
				e.ref = r.ID
			},
			func(t *testing.T, e *keptClosedEnv) {
				e.do(t, http.MethodDelete, fmt.Sprintf("/api/label-rules/%d", e.ref), nil, http.StatusNoContent)
			}},
		{"certification-revoked",
			func(t *testing.T, e *keptClosedEnv) {
				e.post(t, e.path("/grants"), map[string]any{"subject_type": "user", "subject": "ada"})
				e.ref = e.post(t, "/api/campaigns", map[string]any{"name": "q4"})
			},
			func(t *testing.T, e *keptClosedEnv) {
				items, err := e.st.ListCampaignItems(context.Background(), e.ref)
				if err != nil || len(items) != 1 {
					t.Fatalf("campaign items: %+v err %v", items, err)
				}
				e.do(t, http.MethodPost, fmt.Sprintf("/api/campaigns/%d/items/%d/decision", e.ref, items[0].ID), map[string]any{"decision": "revoke"}, http.StatusNoContent)
			}},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			e := newKeptClosedEnv(t)
			if !e.bobReaches(t) {
				t.Fatal("control: bob must reach a target nothing closes")
			}
			tc.close(t, e)
			if e.bobReaches(t) {
				t.Fatal("control: bob must not reach the target once it is closed")
			}
			tc.remove(t, e)
			if e.bobReaches(t) {
				t.Fatal("the target opened to bob, whom no grant ever named")
			}
			auditHas(t, e.st, "target.require_grant_set", fmt.Sprintf("target:%d require_grant:true reason:%s", e.target, tc.reason))
			// Opened on purpose, and recorded.
			e.do(t, http.MethodPut, e.path("/require-grant"), map[string]any{"require_grant": false}, http.StatusNoContent)
			auditHas(t, e.st, "target.require_grant_set", fmt.Sprintf("target:%d require_grant:false", e.target))
			if !e.bobReaches(t) {
				t.Fatal("bob must reach a target an administrator opened")
			}
		})
	}
}

// TestAnEditNeitherOpensNorClosesATarget holds the edit route to that: a form
// filled in before a grant expired says require_grant false, and must be
// refused rather than open the target or drop the field in silence.
func TestAnEditNeitherOpensNorClosesATarget(t *testing.T) {
	e := newKeptClosedEnv(t)
	body := func(extra map[string]any) map[string]any {
		b := map[string]any{"name": "web-01", "host": "10.0.0.9", "port": 22, "os_type": "linux", "protocol": "ssh"}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}
	e.do(t, http.MethodPut, e.path("/require-grant"), map[string]any{}, http.StatusUnprocessableEntity)
	e.do(t, http.MethodPut, "/api/targets/99999/require-grant", map[string]any{"require_grant": true}, http.StatusNotFound)
	e.do(t, http.MethodPut, e.path("/require-grant"), map[string]any{"require_grant": true}, http.StatusNoContent)
	e.do(t, http.MethodPut, e.path(""), body(map[string]any{"require_grant": false}), http.StatusUnprocessableEntity)
	for _, b := range []map[string]any{body(nil), body(map[string]any{"require_grant": true})} {
		if out := e.do(t, http.MethodPut, e.path(""), b, http.StatusOK); !strings.Contains(out, `"require_grant":true`) {
			t.Fatalf("an edit must answer the target as it is: %s", out)
		}
	}
	if e.bobReaches(t) {
		t.Fatal("an edit opened the target")
	}
	// Whoever cannot manage targets cannot open one.
	if code, data := do(t, e.srv, http.MethodPut, e.path("/require-grant"), "bob-token-0123456789", map[string]any{"require_grant": false}); code != http.StatusForbidden {
		t.Fatalf("bob opening a target: %d %s, want 403", code, data)
	}
	// A target exported while closed must not come back open from the file.
	if out := e.do(t, http.MethodGet, "/api/inventory/targets.csv", nil, http.StatusOK); !strings.Contains(out, "require_grant") || !strings.Contains(out, ",true\n") {
		t.Fatalf("the export must carry require_grant:\n%s", out)
	}
}

type keptClosedEnv struct {
	srv    *httptest.Server
	st     store.Store
	sweep  func(time.Time)
	target int64
	ref    int64
}

func newKeptClosedEnv(t *testing.T) *keptClosedEnv {
	t.Helper()
	handler, srv, st := newLifetimeServer(t)
	e := &keptClosedEnv{srv: srv, st: st, sweep: func(now time.Time) { handler.SweepExpiredGrants(context.Background(), now) }}
	e.target = e.post(t, "/api/targets", map[string]any{"name": "web-01", "host": "10.0.0.5", "port": 22, "os_type": "linux", "protocol": "ssh"})
	if err := st.CreateUser(context.Background(), &store.User{Username: "bob", Role: "user", Active: true, TokenHash: auth.TokenHash("bob-token-0123456789")}); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *keptClosedEnv) path(rest string) string {
	return fmt.Sprintf("/api/targets/%d%s", e.target, rest)
}

func (e *keptClosedEnv) do(t *testing.T, method, path string, body any, want int) string {
	t.Helper()
	code, data := do(t, e.srv, method, path, testAPIKey, body)
	if code != want {
		t.Fatalf("%s %s: %d %s, want %d", method, path, code, data, want)
	}
	return string(data)
}

func (e *keptClosedEnv) post(t *testing.T, path string, body any) int64 {
	t.Helper()
	m := jsonMap(t, []byte(e.do(t, http.MethodPost, path, body, http.StatusCreated)))
	if c, ok := m["campaign"].(map[string]any); ok {
		m = c
	}
	return int64(m["id"].(float64))
}

func (e *keptClosedEnv) bobReaches(t *testing.T) bool {
	t.Helper()
	out := e.do(t, http.MethodGet, "/api/access/reach?kind=user&subject=bob", nil, http.StatusOK)
	return strings.Contains(out, `"target":"web-01"`)
}
