package main

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	agentstore "github.com/morandeirachema/pamv2/internal/agents/store"
	agentpg "github.com/morandeirachema/pamv2/internal/agents/store/pgstore"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/pgstore"
	"github.com/morandeirachema/pamv2/internal/vault"
	"github.com/morandeirachema/pamv2/internal/vault/vaulttest"
)

// rotationDB creates a database of its own for one test and returns its URL;
// skipped without PAM_TEST_DATABASE_URL.
func rotationDB(t *testing.T) string {
	t.Helper()
	base := os.Getenv("PAM_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set; skipping live Postgres KEK-rotation test")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("pamv2_rotation_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)")
		_ = admin.Close(context.Background())
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

// TestOneRotationMovesBothHalves is finding DN (PAMv2's Phase 14): one
// pam-server -rotate-kek moves the server's secrets and the agent broker's
// tokens (a call outcome under the KEK in use, a retained result it sealed as
// v1: before Phase 2) to the new KEK, and its record says so. Before, the
// agent broker's took a second command, and the start refused until it ran.
// A database where the agent broker never ran gains no schema of its.
func TestOneRotationMovesBothHalves(t *testing.T) {
	ctx := context.Background()
	oldKey, newKey := mustMasterKey(t), mustMasterKey(t)
	oldV, err := vault.New(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	newV, err := vault.New(newKey)
	if err != nil {
		t.Fatal(err)
	}
	rotate := func(dsn string) string {
		t.Helper()
		clearPAMEnv(t)
		t.Setenv("PAM_MASTER_KEY", oldKey)
		t.Setenv("PAM_NEW_MASTER_KEY", newKey)
		t.Setenv("PAM_DATABASE_URL", dsn)
		t.Setenv("PAM_RECORDING_DIR", t.TempDir())
		return captureStdout(t, func() {
			if err := runRotateKEK(); err != nil {
				t.Errorf("runRotateKEK: %v", err)
			}
		})
	}

	// Both databases first: each rotation clears the PAM_* environment.
	dsn, alone := rotationDB(t), rotationDB(t)

	// Both halves in one database.
	srv, err := pgstore.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	agents, err := agentpg.OpenIn(ctx, dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	defer agents.Close()
	target := &store.Target{Name: "web", Host: "127.0.0.1", Port: 22, OSType: "linux", Protocol: "ssh"}
	if err := srv.CreateTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	cred := &store.Credential{TargetID: target.ID, Username: "root", SecretType: "password"}
	if err := srv.CreateCredential(ctx, cred); err != nil {
		t.Fatal(err)
	}
	sealed, _ := oldV.Encrypt(ctx, "server-secret", store.CredentialAAD(target.ID, cred.ID))
	if err := srv.UpdateCredentialSecretEnc(ctx, cred.ID, sealed); err != nil {
		t.Fatal(err)
	}
	outcome, _ := oldV.Encrypt(ctx, "an outcome", agentstore.CallOutcomeAAD("call-1"))
	if err := agents.PutCallOutcome(ctx, "call-1", outcome, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	result, err := vaulttest.SealV1(oldKey, "a retained result", agentstore.CallResultAAD("call-2", "sess-a"))
	if err != nil {
		t.Fatal(err)
	}
	if err := agents.PutCallResult(ctx, &agentstore.CallResult{CallID: "call-2", SessionID: "sess-a", Agent: "bot", Tool: "ssh_exec", SHA256: "ab", Bytes: 2, Sealed: result, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}

	out := rotate(dsn)
	if !strings.Contains(out, "the agent broker's tokens: converted 1, rewrapped 1") {
		t.Fatalf("the agent broker's half is not in the rotation:\n%s", out)
	}
	if got, _ := agents.GetCallOutcome(ctx, "call-1"); func() error { _, err := newV.Decrypt(ctx, got, agentstore.CallOutcomeAAD("call-1")); return err }() != nil {
		t.Fatal("the call outcome is not under the new KEK")
	}
	r, err := agents.GetCallResult(ctx, "call-2")
	if err != nil || !vault.IsCurrent(r.Sealed) {
		t.Fatalf("the v1: result was not converted: %v", err)
	}
	if pt, err := newV.Decrypt(ctx, r.Sealed, agentstore.CallResultAAD("call-2", "sess-a")); err != nil || pt != "a retained result" {
		t.Fatalf("the result under the new KEK: %q %v", pt, err)
	}
	c, _ := srv.GetCredential(ctx, cred.ID)
	if pt, err := newV.Decrypt(ctx, c.SecretEnc, store.CredentialAAD(target.ID, cred.ID)); err != nil || pt != "server-secret" {
		t.Fatalf("the server's credential under the new KEK: %q %v", pt, err)
	}
	evs, _ := srv.ListAudit(ctx, 50)
	var done string
	for _, ev := range evs {
		if ev.Action == "vault.kek_rotated" {
			done = ev.Detail
		}
	}
	if !strings.Contains(done, "agent_broker:converted=1,rewrapped=1") {
		t.Fatalf("the rotation's record: %q", done)
	}

	// The server alone: no agent broker schema appears.
	only, err := pgstore.Open(ctx, alone)
	if err != nil {
		t.Fatal(err)
	}
	only.Close()
	if out := rotate(alone); strings.Contains(out, "agent broker") {
		t.Fatalf("a server-only database walked as the agent broker's:\n%s", out)
	}
	if has, err := agentpg.HasTables(ctx, alone, ""); err != nil || has {
		t.Fatalf("a server-only database gained the agent broker's tables: %v %v", has, err)
	}
}
