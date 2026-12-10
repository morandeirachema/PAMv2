package api_test

import (
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/k8s"
	"github.com/morandeirachema/pamv2/internal/rotate"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// brokenAudit is a store whose audit trail can be switched off after a test
// has set its scene, and a server over it.
func brokenAudit(t *testing.T, opts api.Options) (*failAuditStore, *httptest.Server) {
	t.Helper()
	fs := &failAuditStore{Store: memstore.New()}
	srv, _ := newTestServerStoreOpts(t, nil, fs, opts)
	return fs, srv
}

// TestAUseThatCannotBeRecordedDoesNotHappen is "recorded first, or not done"
// for every path where the API server itself uses a vaulted credential against
// a host. Each case sets its scene with a working audit trail, breaks the
// trail, makes the request, and then checks the one thing that matters: the
// thing standing in for the target was never contacted. Before this test a
// WinRM command and a Kubernetes operation ran and had their result withheld,
// a desktop was logged on to and then closed, and a rotation's checks logged in
// to the dependent hosts and to every group member, each with no row at all.
func TestAUseThatCannotBeRecordedDoesNotHappen(t *testing.T) {
	t.Run("a WinRM command over the REST API", func(t *testing.T) {
		fake := &scriptedWinRM{}
		fs, srv := brokenAudit(t, api.Options{WinRM: fake})
		_, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
			"name": "win-01", "host": "10.0.0.9", "port": 5985, "os_type": "windows", "protocol": "winrm",
		})
		tid := int64(jsonMap(t, td)["id"].(float64))
		do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": tid, "username": "svc", "secret": "s3cret"})

		fs.fail = true
		status, body := do(t, srv, http.MethodPost, "/api/targets/"+strconv.FormatInt(tid, 10)+"/winrm", testAPIKey, map[string]any{"command": "hostname"})
		if status != http.StatusServiceUnavailable || !strings.Contains(string(body), "not run") {
			t.Fatalf("status %d body %s; want 503 saying the command was not run", status, body)
		}
		if calls := fake.seen(); len(calls) != 0 {
			t.Fatalf("the command reached the host although its use could not be recorded: %+v", calls)
		}
	})

	t.Run("a Kubernetes operation", func(t *testing.T) {
		fc := startFakeCluster(t, nil)
		fs, srv := brokenAudit(t, api.Options{K8s: k8s.Config{CA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fc.srv.Certificate().Raw})}, RecordingDir: t.TempDir()})
		_, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
			"name": "cluster-01", "host": fc.host, "port": fc.port, "os_type": "linux", "protocol": "kubernetes",
		})
		tid := int64(jsonMap(t, td)["id"].(float64))
		if status, d := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{
			"target_id": tid, "username": "pam-broker", "secret_type": "k8s_token", "secret": kubeToken,
		}); status != http.StatusCreated {
			t.Fatalf("seed k8s credential: %d %s", status, d)
		}

		fs.fail = true
		status, body := kubectl(t, srv, tid, testAPIKey, map[string]any{"verb": "get", "resource": "pods", "namespace": "prod"})
		if status != http.StatusServiceUnavailable || !strings.Contains(string(body), "not run") {
			t.Fatalf("status %d body %s; want 503 saying the operation was not run", status, body)
		}
		if fc.calls != 0 {
			t.Fatalf("the cluster was called %d time(s) although the use could not be recorded", fc.calls)
		}
	})

	t.Run("a desktop in the console", func(t *testing.T) {
		connectCh := make(chan []string, 1)
		guacdAddr := fakeGuacd(t, connectCh, make(chan string, 1))
		fs, srv := brokenAudit(t, api.Options{GuacdAddr: guacdAddr})
		_, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
			"name": "win-rdp", "host": "10.0.0.9", "port": 3389, "os_type": "windows", "protocol": "rdp",
		})
		tid := int64(jsonMap(t, td)["id"].(float64))
		do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": tid, "username": "Administrator", "secret": "Rdp-S3cret!"})
		_, data := do(t, srv, http.MethodPost, "/api/rdp-token", testAPIKey, nil)
		tok, _ := jsonMap(t, data)["token"].(string)
		if tok == "" {
			t.Fatalf("no rdp token: %s", data)
		}

		fs.fail = true
		resp, err := http.Get(srv.URL + "/api/targets/" + strconv.FormatInt(tid, 10) + "/rdp?token=" + tok)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "not opened") {
			t.Fatalf("status %d body %s; want 503 saying the desktop was not opened", resp.StatusCode, body)
		}
		select {
		case args := <-connectCh:
			t.Fatalf("guacd was told to connect to the target although the use could not be recorded: %v", args)
		case <-time.After(200 * time.Millisecond):
		}
	})

	t.Run("a rotation's checks on the hosts that depend on the credential", func(t *testing.T) {
		fake := &scriptedWinRM{}
		fc := &fakeConnector{}
		fs, srv := brokenAudit(t, api.Options{
			Rotators: map[string]rotate.Rotator{"ssh": fc}, Verifiers: map[string]rotate.Verifier{"ssh": fc},
			WinRM: fake, RotatePrevalidate: true,
		})
		credID := seedTargetCred(t, srv, "ssh", "", "original-secret")
		declareDep(t, srv, credID, map[string]any{"kind": "windows_service", "host": "app-01", "name": "Billing"})

		fs.fail = true
		status, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", credID), testAPIKey, nil)
		if status != http.StatusServiceUnavailable {
			t.Fatalf("status %d body %s; want 503", status, body)
		}
		if calls := fake.seen(); len(calls) != 0 {
			t.Fatalf("a dependent host was logged in to although the use could not be recorded: %+v", calls)
		}
		if fc.newSecret() != "" {
			t.Fatal("the target's password was changed")
		}
	})

	t.Run("the forensics pull after a session", func(t *testing.T) {
		now := time.Now()
		up := startAccountScanSSHServer(t, "root", "s3cret", forensicFixture(now))
		fs := &failAuditStore{Store: memstore.New()}
		masterKey, err := vault.GenerateMasterKey()
		if err != nil {
			t.Fatal(err)
		}
		v, err := vault.New(masterKey)
		if err != nil {
			t.Fatal(err)
		}
		resolver, err := auth.NewResolver(fs, testAPIKey, "")
		if err != nil {
			t.Fatal(err)
		}
		srv, err := api.New(fs, v, resolver, nil, api.Options{
			RecordingDir: t.TempDir(), SessionForensics: true, SessionForensicsTimeout: 10 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		target := &store.Target{Name: "web-01", Host: up.host, Port: up.port, OSType: "linux", Protocol: "ssh"}
		if err := fs.CreateTarget(ctx, target); err != nil {
			t.Fatal(err)
		}
		cred := &store.Credential{TargetID: target.ID, Username: "root", SecretType: store.SecretTypePassword}
		if err := fs.CreateCredential(ctx, cred); err != nil {
			t.Fatal(err)
		}
		enc, err := v.Encrypt(ctx, "s3cret", store.CredentialAAD(target.ID, cred.ID))
		if err != nil {
			t.Fatal(err)
		}
		if err := fs.UpdateCredentialSecretEnc(ctx, cred.ID, enc); err != nil {
			t.Fatal(err)
		}
		req := api.SessionForensicsRequest{TargetID: target.ID, CredentialID: cred.ID, Actor: "alice",
			SessionID: "sess-1", Started: now.Add(-time.Minute), Ended: now}

		fs.fail = true
		srv.CollectSessionForensics(ctx, req)
		if n := up.conns.Load(); n != 0 {
			t.Fatalf("the target was connected to %d time(s) although the use could not be recorded", n)
		}
		// With the trail back the pull does happen: the check above is not
		// satisfied by a pull that never works.
		fs.fail = false
		srv.CollectSessionForensics(ctx, req)
		if up.conns.Load() == 0 {
			t.Fatal("with the audit trail writable the forensics pull never reached the target")
		}
	})

	t.Run("a group rotation's check of each member", func(t *testing.T) {
		f := &countingFleet{fleet: newFleet()}
		fs, srv := brokenAudit(t, api.Options{
			Rotators: map[string]rotate.Rotator{"ssh": f}, Verifiers: map[string]rotate.Verifier{"ssh": f},
		})
		_, data := do(t, srv, http.MethodPost, "/api/credential-groups", testAPIKey, map[string]any{"name": "cluster-admin"})
		gid := int64(jsonMap(t, data)["id"].(float64))
		for _, pw := range []string{"node-a-pw", "node-b-pw"} {
			c := seedTargetCred(t, srv, "ssh", "", pw)
			f.pw["t-"+pw] = pw
			if code, d := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credential-groups/%d/members", gid), testAPIKey, map[string]any{"credential_id": c}); code != http.StatusNoContent {
				t.Fatalf("add member: %d %s", code, d)
			}
		}

		fs.fail = true
		status, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credential-groups/%d/rotate", gid), testAPIKey, nil)
		if status != http.StatusServiceUnavailable {
			t.Fatalf("status %d body %s; want 503", status, body)
		}
		if f.verifies != 0 {
			t.Fatalf("%d member(s) were logged in to although the use could not be recorded", f.verifies)
		}
		if f.get("t-node-a-pw") != "node-a-pw" || f.get("t-node-b-pw") != "node-b-pw" {
			t.Fatal("a member's password was changed")
		}
	})
}

// countingFleet is a fleet that counts how often a member was logged in to.
type countingFleet struct {
	*fleet
	verifies int
}

// Verify counts the login and then behaves as the fleet does.
func (c *countingFleet) Verify(ctx context.Context, t store.Target, user, secret string) error {
	c.mu.Lock()
	c.verifies++
	c.mu.Unlock()
	return c.fleet.Verify(ctx, t, user, secret)
}

// TestCredentialUseIsOneRowBeforeTheRun proves what the row is for: one action
// name, written before the row that says what happened, naming the credential,
// the target, the account and the purpose. "Every use of credential N" is one
// query, whatever the path.
func TestCredentialUseIsOneRowBeforeTheRun(t *testing.T) {
	fake := &scriptedWinRM{}
	srv, st := newTestServerOpts(t, nil, api.Options{WinRM: fake})
	_, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
		"name": "win-01", "host": "10.0.0.9", "port": 5985, "os_type": "windows", "protocol": "winrm",
	})
	tid := int64(jsonMap(t, td)["id"].(float64))
	_, cd := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": tid, "username": "svc", "secret": "s3cret"})
	cid := int64(jsonMap(t, cd)["id"].(float64))
	if status, body := do(t, srv, http.MethodPost, "/api/targets/"+strconv.FormatInt(tid, 10)+"/winrm", testAPIKey, map[string]any{"command": "hostname"}); status != http.StatusOK {
		t.Fatalf("winrm run: %d %s", status, body)
	}

	events, err := st.ListAudit(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	use, run := int64(0), int64(0)
	for _, e := range events {
		switch e.Action {
		case "credential.use":
			use = e.ID
			want := fmt.Sprintf("credential:%d target:win-01 cred_user:svc op:winrm", cid)
			if !strings.HasPrefix(e.Detail, want) {
				t.Fatalf("credential.use detail = %q, want it to start %q", e.Detail, want)
			}
			if e.Actor != "bootstrap-admin" {
				t.Fatalf("credential.use actor = %q, want the caller", e.Actor)
			}
		case "winrm.run":
			run = e.ID
		}
	}
	if use == 0 || run == 0 {
		t.Fatalf("missing rows: credential.use id %d, winrm.run id %d", use, run)
	}
	if use >= run {
		t.Fatalf("credential.use (id %d) was not written before winrm.run (id %d)", use, run)
	}
}
