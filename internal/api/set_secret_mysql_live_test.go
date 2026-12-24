package api_test

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/mysqlwire/mysqltest"
)

// TestMySQLLiveSecretChangedOnTheServer is finding FU on a real MySQL and a
// real MariaDB, in CI's mysql job, with the server's own check and rotation:
// an administrator of the database changes the account's password, PAMv2 cannot
// reset it, is told the new one, and rotates it to one nobody typed.
func TestMySQLLiveSecretChangedOnTheServer(t *testing.T) {
	live := mysqltest.RealServer(t)
	live.Account(t, "pamsetsecret", "First-Pa55-1", "")
	srv, _ := newTestServerOpts(t, nil, api.Options{})
	post := func(path string, body any) (int, map[string]any) {
		t.Helper()
		code, data := do(t, srv, http.MethodPost, path, testAPIKey, body)
		return code, jsonMap(t, data)
	}
	code, tg := post("/api/targets", map[string]any{"name": "db-live", "host": live.Host, "port": live.Port, "os_type": "linux", "protocol": "mysql"})
	if code != http.StatusCreated {
		t.Fatalf("target: %d %v", code, tg)
	}
	code, c := post("/api/credentials", map[string]any{"target_id": tg["id"], "username": "pamsetsecret", "secret": "First-Pa55-1"})
	if code != http.StatusCreated {
		t.Fatalf("credential: %d %v", code, c)
	}
	path := fmt.Sprintf("/api/credentials/%.0f", c["id"])
	if _, m := post(path+"/reconcile", nil); m["status"] != "in_sync" {
		t.Fatalf("before the change: %v", m)
	}

	live.Admin(t, "ALTER USER 'pamsetsecret'@'%' IDENTIFIED BY 'Typed-Pa55-2'")
	if _, m := post(path+"/reconcile?remediate=true", nil); m["status"] != "out_of_sync" || m["remediated"] != nil {
		t.Fatalf("remediate=true on a changed password: %v", m)
	}
	if code, m := post(path+"/secret", map[string]any{"secret": "Guess-Pa55-3"}); code != http.StatusUnprocessableEntity {
		t.Fatalf("a password the server refuses: %d %v", code, m)
	}
	if code, m := post(path+"/secret", map[string]any{"secret": "Typed-Pa55-2", "rotate": true}); code != http.StatusOK || m["verified"] != "yes" || m["rotated"] != true {
		t.Fatalf("the password the server has: %d %v", code, m)
	}
	if _, m := post(path+"/reconcile", nil); m["status"] != "in_sync" {
		t.Fatalf("after the rotation: %v", m)
	}
	if code, m := post(path+"/secret", map[string]any{"secret": "Typed-Pa55-2"}); code != http.StatusUnprocessableEntity {
		t.Fatalf("the password somebody typed still opens the account: %d %v", code, m)
	}
}
