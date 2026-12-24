package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// passwdHost is an SSH host with one account whose password can be changed on
// it, by hand or by chpasswd, as a rotation does. It takes the password it has
// and no other.
type passwdHost struct {
	mu sync.Mutex
	pw string
}

func (h *passwdHost) get() string   { h.mu.Lock(); defer h.mu.Unlock(); return h.pw }
func (h *passwdHost) set(pw string) { h.mu.Lock(); h.pw = pw; h.mu.Unlock() }

func (h *passwdHost) start(t *testing.T) (string, int) {
	t.Helper()
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
		if c.User() == "root" && string(pass) == h.get() {
			return &ssh.Permissions{}, nil
		}
		return nil, fmt.Errorf("permission denied")
	}}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go h.serve(conn, cfg)
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	n, _ := strconv.Atoi(port)
	return host, n
}

// serve runs whoami and chpasswd, and fails any other command.
func (h *passwdHost) serve(conn net.Conn, cfg *ssh.ServerConfig) {
	sconn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer sconn.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer ch.Close()
			for req := range chReqs {
				if req.WantReply {
					_ = req.Reply(req.Type == "exec" || req.Type == "pty-req", nil)
				}
				if req.Type != "exec" {
					continue
				}
				var p struct{ Command string }
				_ = ssh.Unmarshal(req.Payload, &p)
				code := uint32(127)
				switch strings.TrimSpace(p.Command) {
				case e2eKnownCmd:
					_, _ = io.WriteString(ch, e2eMarker+"\n")
					code = 0
				case "chpasswd":
					in, _ := io.ReadAll(ch)
					if user, pw, ok := strings.Cut(strings.TrimSuffix(string(in), "\n"), ":"); ok && user == "root" {
						h.set(pw)
						code = 0
					}
				}
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
				return
			}
		}()
	}
}

// TestAPasswordChangedOnTheHostIsPutRight is finding FU through the whole
// program: the server as it is deployed, its SSH gateway, its own login check
// and its own rotation, against a host whose password somebody changed.
// Sessions stop. Nothing PAMv2 does by itself brings them back. The password
// the host has now is vaulted, sessions open again on the same credential and
// for the same person, and the rotation asked for with it leaves a password
// nobody typed.
func TestAPasswordChangedOnTheHostIsPutRight(t *testing.T) {
	host := &passwdHost{pw: "as-first-vaulted"}
	upHost, upPort := host.start(t)

	setMinimalEnv(t)
	apiAddr, sshAddr := freeAddr(t), freeAddr(t)
	t.Setenv("PAM_LISTEN_ADDR", apiAddr)
	t.Setenv("PAM_SSH_ADDR", sshAddr)
	t.Setenv("PAM_SSH_HOST_KEY", filepath.Join(t.TempDir(), "host.pem"))
	t.Setenv("PAM_AUDIT_HMAC_KEY", b64Bytes(t, 32))
	key := os.Getenv("PAM_API_KEY")
	done := make(chan error, 1)
	go func() { done <- run() }()
	base := "http://" + apiAddr
	waitHealthz(t, http.DefaultClient, base+"/healthz")
	defer shutDown(t, done)
	call := func(want int, method, path string, body any) []byte {
		t.Helper()
		code, resp := apiCall(t, base+path, method, key, body)
		if code != want {
			t.Fatalf("%s %s: %d %s, want %d", method, path, code, resp, want)
		}
		return resp
	}
	target := jsonInt(t, call(201, "POST", "/api/targets", map[string]any{"name": "web-01", "host": upHost, "port": upPort, "os_type": "linux", "protocol": "ssh"}), "id")
	cred := jsonInt(t, call(201, "POST", "/api/credentials", map[string]any{"target_id": target, "username": "root", "secret": "as-first-vaulted"}), "id")
	olivia := jsonString(t, call(201, "POST", "/api/users", map[string]any{"username": "olivia", "role": "user"}), "token")
	call(201, "POST", fmt.Sprintf("/api/targets/%d/grants", target), map[string]any{"subject_type": "user", "subject": "olivia", "credential_id": cred})
	path := fmt.Sprintf("/api/credentials/%d", cred)
	session := func() error {
		out, err := sshExec(sshAddr, "root@web-01", olivia, e2eKnownCmd)
		if err == nil && !strings.Contains(out, e2eMarker) {
			return fmt.Errorf("the host answered %q", out)
		}
		return err
	}
	if err := session(); err != nil {
		t.Fatalf("before the change: %v", err)
	}

	host.set("typed-at-3am")
	if err := session(); err == nil {
		t.Fatal("a session opened with a password the host no longer has")
	}
	if got := jsonString(t, call(200, "POST", path+"/reconcile?remediate=true", nil), "status"); got != "out_of_sync" || host.get() != "typed-at-3am" {
		t.Fatalf("remediate=true: %s, and the host holds %q", got, host.get())
	}
	call(502, "POST", path+"/rotate", nil)
	call(422, "POST", path+"/secret", map[string]any{"secret": "a-guess"})
	if err := session(); err == nil {
		t.Fatal("a guess the host refused opened a session")
	}

	if got := jsonString(t, call(200, "POST", path+"/secret", map[string]any{"secret": "typed-at-3am"}), "verified"); got != "yes" {
		t.Fatalf("verified: %s", got)
	}
	if err := session(); err != nil {
		t.Fatalf("the same person on the same grant, after: %v", err)
	}
	host.set("typed-again")
	call(200, "POST", path+"/secret", map[string]any{"secret": "typed-again", "rotate": true})
	if now := host.get(); now == "typed-again" || now == "" {
		t.Fatalf("the host still holds what a person typed: %q", now)
	}
	if err := session(); err != nil {
		t.Fatalf("after the rotation: %v", err)
	}

	// The trail verifies, and holds none of what was typed.
	trail := string(call(200, "GET", "/api/audit?limit=500", nil))
	for _, s := range []string{"typed-at-3am", "typed-again", "a-guess", host.get()} {
		if strings.Contains(trail, s) {
			t.Fatalf("the trail carries %q", s)
		}
	}
	for _, a := range []string{"credential.set_secret_refused", `"credential.set_secret"`, "op:set-secret"} {
		if !strings.Contains(trail, a) {
			t.Fatalf("the trail has no %s", a)
		}
	}
	call(200, "GET", "/api/audit/verify", nil)
}
