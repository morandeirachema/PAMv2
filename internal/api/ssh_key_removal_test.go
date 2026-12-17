//go:build linux

package api_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/store"
)

// shellSSHServer is a target whose commands run in this machine's /bin/sh,
// over files under root: its /etc/passwd is root's passwd file, and its
// homes are directories under root. A removal's commands then change real
// files, which the test reads.
type shellSSHServer struct {
	host string
	port int
}

func startShellSSHServer(t *testing.T, user, pass, passwd string) *shellSSHServer {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromSigner(priv)
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if c.User() == user && string(p) == pass {
			return &ssh.Permissions{}, nil
		}
		return nil, io.EOF
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(p)
	srv := &shellSSHServer{host: h, port: port}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				sconn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				defer sconn.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					for req := range chReqs {
						if req.Type != "exec" {
							_ = req.Reply(true, nil)
							continue
						}
						var payload struct{ Command string }
						_ = ssh.Unmarshal(req.Payload, &payload)
						_ = req.Reply(true, nil)
						cmd := strings.ReplaceAll(payload.Command, "/etc/passwd", passwd)
						out, _ := exec.Command("/bin/sh", "-c", cmd).Output() // #nosec G204 -- the commands under test
						_, _ = ch.Write(out)
						_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
						ch.Close()
						break
					}
				}
			}()
		}
	}()
	return srv
}

func authorizedLine(t *testing.T, comment string) (string, string) {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))) + " " + comment, ssh.FingerprintSHA256(sp)
}

// TestAStandingKeyIsRemovedOnASecondPersonsApproval is PAMv2's Phase 35 end to
// end over a real shell and real files: a key found by a scan is asked to be
// removed by one administrator and approved by another; exactly its lines
// leave exactly that file, on record before they do, and the scan after it
// finds it gone. The one who asked cannot approve, a key PAMv2 manages is
// not removed here, and with removal off nothing is.
func TestAStandingKeyIsRemovedOnASecondPersonsApproval(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "root")
	deploy := filepath.Join(root, "home", "deploy")
	for _, d := range []string{home, deploy} {
		if err := os.MkdirAll(filepath.Join(d, ".ssh"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	passwd := filepath.Join(root, "passwd")
	_ = os.WriteFile(passwd, []byte("root:x:0:0:root:"+home+":/bin/sh\ndeploy:x:1000:1000::"+deploy+":/bin/sh\n"), 0o600)
	stranger, strangerFP := authorizedLine(t, "someone@laptop")
	ops, _ := authorizedLine(t, "ops")
	rootKeys := filepath.Join(home, ".ssh", "authorized_keys")
	before := "# root's keys\n" + ops + "\n" + stranger + "\n"
	_ = os.WriteFile(rootKeys, []byte(before), 0o600)
	deployKeys := filepath.Join(deploy, ".ssh", "authorized_keys")
	_ = os.WriteFile(deployKeys, []byte(stranger+"\n"), 0o600)

	for _, on := range []bool{false, true} {
		t.Run(fmt.Sprintf("removal on: %t", on), func(t *testing.T) {
			srv, st := newTestServerOpts(t, nil, api.Options{SSHKeyRemoval: on})
			ctx := context.Background()
			up := startShellSSHServer(t, "root", "pw", passwd)
			code, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{"name": "db-01", "host": up.host, "port": up.port, "os_type": "linux", "protocol": "ssh"})
			if code != http.StatusCreated {
				t.Fatalf("target: %d %s", code, td)
			}
			tid := int64(jsonMap(t, td)["id"].(float64))
			if c, d := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": tid, "username": "root", "secret": "pw"}); c != http.StatusCreated {
				t.Fatalf("login: %d %s", c, d)
			}
			if c, d := do(t, srv, http.MethodPost, fmt.Sprintf("/api/targets/%d/scan-ssh-keys", tid), testAPIKey, nil); c != http.StatusOK {
				t.Fatalf("scan: %d %s", c, d)
			}
			keys, _ := st.ListDiscoveredSSHKeys(ctx, tid)
			var rootStranger, deployStranger int64
			for _, k := range keys {
				if k.Fingerprint == strangerFP && k.Account == "root" {
					rootStranger = k.ID
				}
				if k.Fingerprint == strangerFP && k.Account == "deploy" {
					deployStranger = k.ID
				}
			}
			if rootStranger == 0 || deployStranger == 0 {
				t.Fatalf("the scan's keys: %+v", keys)
			}
			ask := map[string]any{"reason": "a contractor's key, left behind"}
			path := fmt.Sprintf("/api/standing-ssh-keys/%d/removal", rootStranger)
			if !on {
				if c, d := do(t, srv, http.MethodPost, path, testAPIKey, ask); c != http.StatusForbidden {
					t.Fatalf("a removal asked for with removal off: %d %s", c, d)
				}
				if got, _ := os.ReadFile(rootKeys); string(got) != before {
					t.Fatal("a file changed with removal off")
				}
				return
			}
			bob := seedUser(t, srv, "bob", "admin")
			if c, d := do(t, srv, http.MethodPost, path, testAPIKey, map[string]any{"reason": "x"}); c != http.StatusUnprocessableEntity {
				t.Fatalf("a removal without a reason: %d %s", c, d)
			}
			code, rd := do(t, srv, http.MethodPost, path, testAPIKey, ask)
			if code != http.StatusCreated {
				t.Fatalf("asking: %d %s", code, rd)
			}
			var rem store.SSHKeyRemoval
			_ = json.Unmarshal(rd, &rem)
			if rem.State != store.SSHKeyRemovalPending || rem.Account != "root" || rem.File != rootKeys {
				t.Fatalf("the removal asked for: %+v", rem)
			}
			if c, d := do(t, srv, http.MethodPost, path, testAPIKey, ask); c != http.StatusConflict {
				t.Fatalf("asking twice: %d %s", c, d)
			}
			approve := fmt.Sprintf("/api/ssh-key-removals/%d/approve", rem.ID)
			if c, d := do(t, srv, http.MethodPost, approve, testAPIKey, nil); c != http.StatusForbidden {
				t.Fatalf("the one who asked approving: %d %s", c, d)
			}
			if c, d := do(t, srv, http.MethodPost, approve, testAPIKey, nil); c != http.StatusForbidden || !strings.Contains(string(d), "not the bootstrap") {
				t.Fatalf("the bootstrap key approving: %d %s", c, d)
			}
			if got, _ := os.ReadFile(rootKeys); string(got) != before {
				t.Fatal("the file changed before a second person approved")
			}
			code, ad := do(t, srv, http.MethodPost, approve, bob, nil)
			if code != http.StatusOK {
				t.Fatalf("bob approving: %d %s", code, ad)
			}
			_ = json.Unmarshal(ad, &rem)
			if rem.State != store.SSHKeyRemovalRemoved || rem.DecidedBy != "bob" || !strings.Contains(rem.Result, "removed 1 line(s) (3)") || !strings.Contains(rem.Result, "finds it gone") {
				t.Fatalf("the removal: %+v", rem)
			}
			if got, _ := os.ReadFile(rootKeys); string(got) != "# root's keys\n"+ops+"\n" {
				t.Fatalf("root's file after: %q", got)
			}
			if got, _ := os.ReadFile(deployKeys); string(got) != stranger+"\n" {
				t.Fatalf("another account's file changed: %q", got)
			}
			if c, d := do(t, srv, http.MethodPost, approve, bob, nil); c != http.StatusConflict {
				t.Fatalf("approving twice: %d %s", c, d)
			}
			// The trail: asked, approved, the lines named before the change,
			// removed; and the scan after.
			_, ad = do(t, srv, http.MethodGet, "/api/audit?limit=500", testAPIKey, nil)
			var rows []store.AuditEvent
			_ = json.Unmarshal(ad, &rows)
			order := []string{"ssh_key.removal_requested", "ssh_key.removal_approved", "ssh_key.removing", "ssh_key.removed"}
			at := map[string]int64{}
			for _, e := range rows {
				for _, a := range order {
					if e.Action == a && strings.Contains(e.Detail, fmt.Sprintf("removal:%d ", rem.ID)) {
						at[a] = e.ID
					}
				}
			}
			for i, a := range order {
				if at[a] == 0 || (i > 0 && at[a] <= at[order[i-1]]) {
					t.Fatalf("the trail's %s (%v)", a, at)
				}
			}
			scans := 0
			for _, e := range rows {
				if e.Action == "target.ssh_keys_scanned" {
					scans++
				}
			}
			if scans != 2 {
				t.Fatalf("%d scans on record, want the first and the one after", scans)
			}
			keys, _ = st.ListDiscoveredSSHKeys(ctx, tid)
			for _, k := range keys {
				if k.Fingerprint == strangerFP && k.Account == "root" {
					t.Fatalf("the scan after still holds the key: %+v", k)
				}
			}
			// A removal refused, by the one who asked: nothing changes.
			for _, k := range keys {
				if k.Fingerprint == strangerFP && k.Account == "deploy" {
					deployStranger = k.ID
				}
			}
			_, rd = do(t, srv, http.MethodPost, fmt.Sprintf("/api/standing-ssh-keys/%d/removal", deployStranger), bob, ask)
			_ = json.Unmarshal(rd, &rem)
			if c, d := do(t, srv, http.MethodPost, fmt.Sprintf("/api/ssh-key-removals/%d/refuse", rem.ID), bob, nil); c != http.StatusOK {
				t.Fatalf("withdrawing: %d %s", c, d)
			}
			carol := seedUser(t, srv, "carol", "admin")
			if c, d := do(t, srv, http.MethodPost, fmt.Sprintf("/api/ssh-key-removals/%d/approve", rem.ID), carol, nil); c != http.StatusConflict {
				t.Fatalf("approving a refused removal: %d %s", c, d)
			}
			if got, _ := os.ReadFile(deployKeys); string(got) != stranger+"\n" {
				t.Fatalf("a refused removal changed a file: %q", got)
			}
			_, ld := do(t, srv, http.MethodGet, "/api/ssh-key-removals", testAPIKey, nil)
			var list struct {
				Enabled  bool                  `json:"enabled"`
				Removals []store.SSHKeyRemoval `json:"removals"`
			}
			_ = json.Unmarshal(ld, &list)
			if !list.Enabled || len(list.Removals) != 2 || list.Removals[0].State != store.SSHKeyRemovalRefused {
				t.Fatalf("the list: %s", ld)
			}
		})
	}
}

// TestAManagedKeyIsRotatedNotRemoved: a key PAMv2 vaults on that account is
// never asked to be removed here.
func TestAManagedKeyIsRotatedNotRemoved(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "deploy")
	_ = os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	passwd := filepath.Join(root, "passwd")
	_ = os.WriteFile(passwd, []byte("deploy:x:1000:1000::"+home+":/bin/sh\n"), 0o600)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromSigner(priv)
	block, _ := ssh.MarshalPrivateKey(priv, "")
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	_ = os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), []byte(line+"\n"), 0o600)

	srv, st := newTestServerOpts(t, nil, api.Options{SSHKeyRemoval: true})
	up := startShellSSHServer(t, "root", "pw", passwd)
	_, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{"name": "web-01", "host": up.host, "port": up.port, "os_type": "linux", "protocol": "ssh"})
	tid := int64(jsonMap(t, td)["id"].(float64))
	do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": tid, "username": "root", "secret": "pw"})
	do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": tid, "username": "deploy", "secret_type": "ssh_key", "secret": string(pem.EncodeToMemory(block))})
	if c, d := do(t, srv, http.MethodPost, fmt.Sprintf("/api/targets/%d/scan-ssh-keys", tid), testAPIKey, nil); c != http.StatusOK {
		t.Fatalf("scan: %d %s", c, d)
	}
	keys, _ := st.ListDiscoveredSSHKeys(context.Background(), tid)
	if len(keys) != 1 || keys[0].Managed == "" {
		t.Fatalf("the vaulted key: %+v", keys)
	}
	if c, d := do(t, srv, http.MethodPost, fmt.Sprintf("/api/standing-ssh-keys/%d/removal", keys[0].ID), testAPIKey, map[string]any{"reason": "trying to remove a vaulted key"}); c != http.StatusConflict {
		t.Fatalf("removing a managed key: %d %s", c, d)
	}
}

// TestAKeyVaultedAfterTheScanIsNotRemoved: a key asked to be removed and
// then vaulted on its account is PAMv2's by the time of the approval, which
// refuses it from the vault's word, not the old scan's (the review of
// 2026-12-17).
func TestAKeyVaultedAfterTheScanIsNotRemoved(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "deploy")
	_ = os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	passwd := filepath.Join(root, "passwd")
	_ = os.WriteFile(passwd, []byte("deploy:x:1000:1000::"+home+":/bin/sh\n"), 0o600)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromSigner(priv)
	block, _ := ssh.MarshalPrivateKey(priv, "")
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	_ = os.WriteFile(keys, []byte(line+"\n"), 0o600)

	srv, st := newTestServerOpts(t, nil, api.Options{SSHKeyRemoval: true})
	up := startShellSSHServer(t, "root", "pw", passwd)
	_, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{"name": "app-01", "host": up.host, "port": up.port, "os_type": "linux", "protocol": "ssh"})
	tid := int64(jsonMap(t, td)["id"].(float64))
	do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": tid, "username": "root", "secret": "pw"})
	do(t, srv, http.MethodPost, fmt.Sprintf("/api/targets/%d/scan-ssh-keys", tid), testAPIKey, nil)
	found, _ := st.ListDiscoveredSSHKeys(context.Background(), tid)
	if len(found) != 1 || found[0].Managed != "" {
		t.Fatalf("the scan: %+v", found)
	}
	bob := seedUser(t, srv, "bob", "admin")
	_, rd := do(t, srv, http.MethodPost, fmt.Sprintf("/api/standing-ssh-keys/%d/removal", found[0].ID), testAPIKey, map[string]any{"reason": "an unknown key on deploy"})
	var rem store.SSHKeyRemoval
	_ = json.Unmarshal(rd, &rem)
	if c, d := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": tid, "username": "deploy", "secret_type": "ssh_key", "secret": string(pem.EncodeToMemory(block))}); c != http.StatusCreated {
		t.Fatalf("vaulting the key: %d %s", c, d)
	}
	_, ad := do(t, srv, http.MethodPost, fmt.Sprintf("/api/ssh-key-removals/%d/approve", rem.ID), bob, nil)
	_ = json.Unmarshal(ad, &rem)
	if rem.State != store.SSHKeyRemovalFailed || !strings.Contains(rem.Result, "manages this key now") {
		t.Fatalf("approving the removal of a key vaulted since: %+v", rem)
	}
	if got, _ := os.ReadFile(keys); string(got) != line+"\n" {
		t.Fatalf("the vaulted key's file changed: %q", got)
	}
}
