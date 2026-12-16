package api_test

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/mysqlwire"
	"github.com/morandeirachema/pamv2/internal/mysqlwire/mysqltest"
)

// TestAMySQLAccountRotatesThroughTheAPI (PAMv2's Phase 29): a mysql target's
// password is rotated by POST /api/credentials/{id}/rotate on a server that
// checks it by scramble, verified, and on record; the vault's new password is
// the one the server takes.
func TestAMySQLAccountRotatesThroughTheAPI(t *testing.T) {
	fake := mysqltest.Start(t, "app", "Old-Pa55-word")
	srv, _ := newTestServerOpts(t, nil, api.Options{})
	code, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{"name": "my-01", "host": fake.Host, "port": fake.Port, "os_type": "linux", "protocol": "mysql"})
	if code != http.StatusCreated {
		t.Fatalf("a mysql target: %d %s", code, td)
	}
	tid := int64(jsonMap(t, td)["id"].(float64))
	code, cd := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": tid, "username": "app", "secret": "Old-Pa55-word"})
	if code != http.StatusCreated {
		t.Fatalf("its credential: %d %s", code, cd)
	}
	cid := int64(jsonMap(t, cd)["id"].(float64))
	if code, b := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", cid), testAPIKey, nil); code != http.StatusOK {
		t.Fatalf("rotate: %d %s", code, b)
	}
	if fake.Password() == "Old-Pa55-word" {
		t.Fatal("the server's password did not change")
	}
	code, rb := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/reveal", cid), testAPIKey, nil)
	if code != http.StatusOK || jsonMap(t, rb)["secret"] != fake.Password() {
		t.Fatalf("the vault holds another password than the server: %d", code)
	}
	if _, err := mysqlwire.Dial(context.Background(), mysqlwire.DialConfig{Addr: fake.Addr, User: "app", Password: "Old-Pa55-word"}); err == nil {
		t.Fatal("the old password still signs in")
	}
}
