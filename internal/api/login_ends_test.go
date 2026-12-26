package api_test

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestADeletedLoginSaysWhetherItEnded: the server's deletes ask for an OAuth
// login to be ended before its row goes, only for an OAuth login, and the row
// carries the answer, also when there is no agent broker to ask.
func TestADeletedLoginSaysWhetherItEnded(t *testing.T) {
	for name, c := range map[string]struct {
		answer             string // "" = no agent broker
		credRow, targetRow string
	}{
		"ended":                 {"true", " kind:oauth_login revoked_at_server:true", " logins_revoked:1"},
		"the server refused":    {"false", " kind:oauth_login revoked_at_server:false", " logins_not_revoked:1"},
		"nothing was connected": {"none", " kind:oauth_login revoked_at_server:none", ""},
		"no agent broker":       {"", " kind:oauth_login revoked_at_server:false", " logins_not_revoked:1"},
	} {
		t.Run(name, func(t *testing.T) {
			var st store.Store
			var asked []int64
			opts := api.Options{}
			if c.answer != "" {
				opts.EndLogin = func(ctx context.Context, id int64) string {
					if _, err := st.GetCredential(ctx, id); err != nil {
						t.Errorf("asked to end login %d after its row was gone", id)
					}
					asked = append(asked, id)
					return c.answer
				}
			}
			st = memstore.New()
			srv, _ := newTestServerStoreOpts(t, nil, st, opts)
			ctx := context.Background()
			tgt := &store.Target{Name: "notes", Host: "notes.example", Port: 443, OSType: "linux", Protocol: "mcp"}
			if err := st.CreateTarget(ctx, tgt); err != nil {
				t.Fatal(err)
			}
			add := func(kind, user string) int64 {
				t.Helper()
				cr := &store.Credential{TargetID: tgt.ID, Username: user, SecretType: kind, SecretEnc: "v2:x", ForUser: user}
				if err := st.CreateCredential(ctx, cr); err != nil {
					t.Fatal(err)
				}
				return cr.ID
			}
			login, plain, second := add("oauth_login", "a"), add("password", "b"), add("oauth_login", "c")
			for _, path := range []string{fmt.Sprintf("/api/credentials/%d", login), fmt.Sprintf("/api/credentials/%d", plain), fmt.Sprintf("/api/targets/%d", tgt.ID)} {
				req, err := http.NewRequest(http.MethodDelete, srv.URL+path, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("X-API-Key", testAPIKey)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusNoContent {
					t.Fatalf("DELETE %s: %d", path, resp.StatusCode)
				}
			}
			if want := []int64{login, second}; c.answer != "" && !slices.Equal(asked, want) {
				t.Errorf("asked to end %v, want %v", asked, want)
			}
			rows, err := st.ListAudit(ctx, 100)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, r := range rows {
				if r.Action == "credential.delete" || r.Action == "target.delete" {
					got = append(got, r.Action+" "+r.Detail)
				}
			}
			slices.Sort(got)
			want := []string{fmt.Sprintf("credential.delete %d%s", login, c.credRow), fmt.Sprintf("credential.delete %d", plain), fmt.Sprintf("target.delete %d%s", tgt.ID, c.targetRow)}
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("the rows: %q\nwant %q", got, want)
			}
		})
	}
}
