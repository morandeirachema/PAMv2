package api_test

import (
	"net/http"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
)

// TestATCPTargetHoldsNoCredential (PAMv2's Phase 21): a tcp target names its
// port, and holds no credential and no shared account, since nothing is
// injected into a protocol PAMv2 does not speak; a target that holds one
// cannot become a tcp target.
func TestATCPTargetHoldsNoCredential(t *testing.T) {
	srv, _ := newTestServerOpts(t, nil, api.Options{})
	admin := func(method, path string, body any) (int, map[string]any) {
		t.Helper()
		code, data := do(t, srv, method, path, testAPIKey, body)
		out := map[string]any{}
		if len(data) > 0 && data[0] == '{' {
			out = jsonMap(t, data)
		}
		return code, out
	}
	if code, _ := admin(http.MethodPost, "/api/targets", map[string]any{"name": "plc-1", "host": "10.0.0.7", "os_type": "linux", "protocol": "tcp"}); code != http.StatusUnprocessableEntity {
		t.Fatalf("a tcp target with no port: %d", code)
	}
	code, tg := admin(http.MethodPost, "/api/targets", map[string]any{"name": "plc-1", "host": "10.0.0.7", "port": 502, "os_type": "linux", "protocol": "tcp"})
	if code != http.StatusCreated {
		t.Fatalf("a tcp target: %d %v", code, tg)
	}
	tid := tg["id"]
	if code, _ := admin(http.MethodPost, "/api/credentials", map[string]any{"target_id": tid, "username": "root", "secret": "x"}); code != http.StatusUnprocessableEntity {
		t.Fatalf("a credential on a tcp target: %d", code)
	}
	_, acct := admin(http.MethodPost, "/api/shared-accounts", map[string]any{"name": "svc", "username": "svc", "secret": "x"})
	if code, _ := admin(http.MethodPost, "/api/shared-accounts/"+jsonID(acct["id"])+"/targets", map[string]any{"target_id": tid}); code != http.StatusUnprocessableEntity {
		t.Fatalf("a shared account on a tcp target: %d", code)
	}
	_, ssh := admin(http.MethodPost, "/api/targets", map[string]any{"name": "web", "host": "10.0.0.8", "os_type": "linux", "protocol": "ssh"})
	if code, _ := admin(http.MethodPost, "/api/credentials", map[string]any{"target_id": ssh["id"], "username": "root", "secret": "x"}); code != http.StatusCreated {
		t.Fatalf("seed: %d", code)
	}
	if code, _ := admin(http.MethodPut, "/api/targets/"+jsonID(ssh["id"]), map[string]any{"name": "web", "host": "10.0.0.8", "port": 22, "os_type": "linux", "protocol": "tcp"}); code == http.StatusOK {
		t.Fatal("a target holding a credential became a tcp target")
	}
}

func jsonID(v any) string {
	f, _ := v.(float64)
	return itoa(int64(f))
}
