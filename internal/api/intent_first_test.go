package api_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/session"
	"github.com/morandeirachema/pamv2/internal/sshca"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"golang.org/x/crypto/ssh"
)

// failOnAction fails AppendAudit for one action only: a test then sees the
// path that writes it refuse, and nothing before it.
type failOnAction struct {
	store.Store
	action string
}

func (f *failOnAction) AppendAudit(ctx context.Context, e *store.AuditEvent) error {
	if e.Action == f.action {
		return errors.New("audit store unavailable")
	}
	return f.Store.AppendAudit(ctx, e)
}

// TestCertIssueIsRecordedFirst (PAMv2's Phase 6, step 3c): an operator
// certificate opens sessions on every host that trusts the CA, so it leaves
// only once ssh.cert_issued is on the record; when that row cannot be written
// the request is refused (503) and no certificate is in the answer.
func TestCertIssueIsRecordedFirst(t *testing.T) {
	st := &failOnAction{Store: memstore.New(), action: "ssh.cert_issued"}
	srv, _ := newTestServerStoreOpts(t, nil, st, api.Options{CA: sshca.New(mustTestSigner(t))})
	_, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
		"name": "web-op", "host": "10.0.0.9", "port": 22, "os_type": "linux", "protocol": "ssh",
	})
	tid := int64(jsonMap(t, td)["id"].(float64))
	if code, d := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{
		"target_id": tid, "username": "svc", "secret": "pw",
	}); code != http.StatusCreated {
		t.Fatalf("seed credential: %d %s", code, d)
	}
	opPub, opPriv, _ := ed25519.GenerateKey(rand.Reader)
	opSigner, _ := ssh.NewSignerFromKey(opPriv)
	sshPub, _ := ssh.NewPublicKey(opPub)
	_, chd := do(t, srv, http.MethodPost, "/api/ca/ssh/challenge", testAPIKey, map[string]any{})
	challenge, _ := jsonMap(t, chd)["challenge"].(string)
	sig, _ := opSigner.Sign(rand.Reader, []byte(challenge))
	code, body := do(t, srv, http.MethodPost, "/api/ca/ssh/sign", testAPIKey, map[string]any{
		"public_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))), "challenge": challenge,
		"signature": base64.StdEncoding.EncodeToString(ssh.Marshal(sig)), "target": "web-op", "principal": "svc",
	})
	if code != http.StatusServiceUnavailable || strings.Contains(string(body), "certificate") {
		t.Fatalf("a certificate without its record: %d %s", code, body)
	}
}

// TestSessionWatchIsRecordedFirst: watching a live session sends its content,
// so the watch is on the record before a frame leaves; without the record it
// is refused (503), as the graphical watch is.
func TestSessionWatchIsRecordedFirst(t *testing.T) {
	hub := session.NewHub()
	st := &failOnAction{Store: memstore.New(), action: "session.monitor"}
	srv, _ := newTestServerStoreOpts(t, nil, st, api.Options{Live: hub})
	// The status line only: a watch that began would stream until the deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/sessions/sess-1/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-API-Key", testAPIKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("a watch without its record: %d", resp.StatusCode)
	}
}

// TestBreakGlassIsRecordedFirst: a request under the emergency key is on the
// record before it does anything, or it is refused (503); with the record it
// is served.
func TestBreakGlassIsRecordedFirst(t *testing.T) {
	bg := sha256.Sum256([]byte(breakGlassKey))
	for _, tc := range []struct {
		name string
		fail string
		want int
	}{
		{"recorded", "", http.StatusOK},
		{"not recorded", "breakglass.access", http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := &failOnAction{Store: memstore.New(), action: tc.fail}
			srv, _, _ := newTestServerFull(t, nil, st, hex.EncodeToString(bg[:]), api.Options{})
			if code, body := do(t, srv, http.MethodGet, "/api/targets", breakGlassKey, nil); code != tc.want {
				t.Fatalf("break-glass request: want %d, got %d (%s)", tc.want, code, body)
			}
		})
	}
}
