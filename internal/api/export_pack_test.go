package api_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/evidence"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestExportPack: GET /api/audit/export?format=pack (PAMv2's Phase 6) is the
// one trail's period as an evidence pack signed by the trail's signer, which
// the offline check verifies against that key; scoped by actor or action it
// is a selection of the period's rows, verified as one; an altered pack fails.
func TestExportPack(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	sk := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	trail, err := auditchain.New(make([]byte, auditchain.KeySize), sk, st)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.OpenTrail(ctx, st, trail); err != nil {
		t.Fatal(err)
	}
	srv, _ := newTestServerStoreOpts(t, nil, st, api.Options{AuditTrail: trail})
	for _, name := range []string{"web-01", "web-02"} {
		if s, _ := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
			"name": name, "host": "10.0.0.5", "port": 22, "os_type": "linux", "protocol": "ssh",
		}); s != http.StatusCreated {
			t.Fatalf("create target: %d", s)
		}
	}
	if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "bot", Action: "broker.tool_call.executed",
		Detail: "call:c1 args_sha256:" + strings.Repeat("ab", 32)}); err != nil {
		t.Fatal(err)
	}
	kid := auditchain.KeyID(trail.PublicKey())
	dir := t.TempDir()
	pack := func(query string) string {
		t.Helper()
		status, body := do(t, srv, http.MethodGet, "/api/audit/export?format=pack"+query, testAPIKey, nil)
		if status != http.StatusOK {
			t.Fatalf("export %s: %d %s", query, status, body)
		}
		p := filepath.Join(dir, "pack.json")
		if err := os.WriteFile(p, body, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	check := func(p string) (bool, string) {
		var out bytes.Buffer
		ok, err := evidence.CheckFile(p, evidence.FileArgs{Trust: []string{kid}}, &out)
		if err != nil {
			t.Fatal(err)
		}
		return ok, out.String()
	}

	// The whole period: every row of the trail, linked.
	if ok, out := check(pack("")); !ok || !strings.Contains(out, "each linked to the one before it") || !strings.Contains(out, "the server held no arguments") {
		t.Fatalf("the period's pack:\n%s", out)
	}
	// Scoped: a selection of one action's rows.
	p := pack("&action=target.create")
	if ok, out := check(p); !ok || !strings.Contains(out, `a selection of 2 rows`) || !strings.Contains(out, `scope: actor "", action "target.create"`) {
		t.Fatalf("the scoped pack:\n%s", out)
	}
	// Altered, it fails.
	raw, _ := os.ReadFile(p)
	altered := bytes.Replace(raw, []byte("web-01"), []byte("web-09"), 1)
	if bytes.Equal(raw, altered) {
		t.Fatal("the scoped pack does not name web-01")
	}
	if err := os.WriteFile(p, altered, 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, out := check(p); ok || !strings.Contains(out, "FAIL  signature") {
		t.Fatalf("an altered pack verified:\n%s", out)
	}
}
