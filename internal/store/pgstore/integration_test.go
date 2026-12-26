package pgstore_test

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/pgstore"
	"github.com/morandeirachema/pamv2/internal/store/storetest"
)

// TestPGStoreContract runs the shared store conformance suite against a live
// PostgreSQL, verifying the SQL/migrations that memstore's map-based tests can't
// reach. It skips unless PAM_TEST_DATABASE_URL points at a database (CI provides
// a postgres service; the database is truncated first for repeatability).
func TestPGStoreContract(t *testing.T) {
	url := os.Getenv("PAM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set; skipping live Postgres contract test")
	}
	ctx := context.Background()

	// Open runs the embedded migrations, creating every table.
	st, err := pgstore.Open(ctx, url)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	// Start from an empty dataset so the suite's fixed names don't collide.
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	// Every table of the server's schema but its migration history: a list
	// kept by hand missed the tables added after it (session_share_invites
	// among them), and a second run on the same database failed on the first
	// run's rows (found on the Mac mini, PAMv2's Phase 15; CI's database is
	// new every time).
	rows, err := pool.Query(ctx, `SELECT quote_ident(tablename) FROM pg_tables
		WHERE schemaname = current_schema() AND tablename <> 'schema_migrations' ORDER BY tablename`)
	if err != nil {
		t.Fatalf("list tables: %v", err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(tables) == 0 {
		t.Fatalf("list tables: %v %v", tables, err)
	}
	if _, err := pool.Exec(ctx, "TRUNCATE "+strings.Join(tables, ", ")+" RESTART IDENTITY CASCADE"); err != nil {
		t.Fatalf("truncate: %v", err)
	}

	storetest.RunStoreContract(t, st)
	storetest.RunAuditChainContract(t, st)
	storetest.RunCloseContract(t, st) // last: the deferred Close above is then the third call
}

// TestPGStoreAuditChainTamperDetection proves the primary-audit chain catches a
// database-level edit against a live PostgreSQL: it appends chained events, edits
// one row's detail directly, and confirms VerifyAuditChain flags it.
func TestPGStoreAuditChainTamperDetection(t *testing.T) {
	url := os.Getenv("PAM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set; skipping live Postgres audit-chain test")
	}
	ctx := context.Background()
	st, err := pgstore.Open(ctx, url)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, `TRUNCATE audit_events, audit_anchor RESTART IDENTITY`); err != nil {
		t.Fatalf("truncate: %v", err)
	}

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	st.EnableAuditChain(key)
	for i := 0; i < 4; i++ {
		if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "a", Action: "credential.reveal", Detail: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	if ok, _, err := st.VerifyAuditChain(ctx); err != nil || !ok {
		t.Fatalf("fresh chain: ok=%v err=%v", ok, err)
	}

	// Edit a row in the middle of the chain, as an attacker with DB write access would.
	if _, err := pool.Exec(ctx,
		`UPDATE audit_events SET detail = 'TAMPERED'
		 WHERE id = (SELECT id FROM audit_events WHERE hmac IS NOT NULL ORDER BY id ASC OFFSET 1 LIMIT 1)`); err != nil {
		t.Fatalf("tamper update: %v", err)
	}
	ok, brokeAt, err := st.VerifyAuditChain(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ok || brokeAt == 0 {
		t.Fatalf("tampering not detected: ok=%v brokeAt=%d", ok, brokeAt)
	}
}

// TestPGStoreLeaderLockMutualExclusion proves the advisory-lock leader election
// is real against a live database: while one holder runs under the lock, a
// concurrent acquisition of the SAME key is refused (ran=false), and a DIFFERENT
// key is granted. Memstore can't exercise this (it always runs fn), so it lives
// in the live-Postgres suite.
func TestPGStoreLeaderLockMutualExclusion(t *testing.T) {
	url := os.Getenv("PAM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set; skipping live Postgres leader-lock test")
	}
	ctx := context.Background()
	st, err := pgstore.Open(ctx, url)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	const key = int64(0x70616d5f6c6f636b) // "pam_lock"
	holding := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)

	// Holder acquires the lock and keeps it until we signal release.
	go func() {
		_, err := st.WithLeaderLock(ctx, key, func(context.Context) error {
			close(holding)
			<-release
			return nil
		})
		done <- err
	}()

	<-holding // the holder now owns the lock
	// A concurrent attempt on the same key must be refused without running fn.
	ran, err := st.WithLeaderLock(ctx, key, func(context.Context) error {
		t.Error("fn ran while another holder owned the lock")
		return nil
	})
	if err != nil {
		t.Fatalf("contended WithLeaderLock: unexpected err %v", err)
	}
	if ran {
		t.Fatal("contended WithLeaderLock: want ran=false (lock held), got true")
	}
	// A different key is independent and is granted.
	if ran, err := st.WithLeaderLock(ctx, key+1, func(context.Context) error { return nil }); err != nil || !ran {
		t.Fatalf("different-key WithLeaderLock: ran=%v err=%v", ran, err)
	}

	close(release) // let the holder finish and drop the lock
	if err := <-done; err != nil {
		t.Fatalf("holder WithLeaderLock: %v", err)
	}
	// Once released, the key is acquirable again.
	if ran, err := st.WithLeaderLock(ctx, key, func(context.Context) error { return nil }); err != nil || !ran {
		t.Fatalf("post-release WithLeaderLock: ran=%v err=%v", ran, err)
	}
}

// TestJobsUnderTheirLocksNeverWaitForEachOther is finding GB: as many jobs at
// once as the pool has connections, each under its own lock and each needing a
// connection for its work. When a lock was held on one of the pool's, none of
// them ever got a second, and neither did anything else on the server.
func TestJobsUnderTheirLocksNeverWaitForEachOther(t *testing.T) {
	dsn := os.Getenv("PAM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set; skipping live Postgres lock test")
	}
	const conns = 4 // the pool's default on a machine of four cores or fewer
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("pool_max_conns", strconv.Itoa(conns))
	u.RawQuery = q.Encode()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := pgstore.Open(ctx, u.String())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	var all sync.WaitGroup // every job holds its lock before any does its work
	all.Add(conns)
	errs := make(chan error, conns)
	for i := range conns {
		go func() {
			ran, err := st.WithLeaderLock(ctx, 0x70616d5f676200+int64(i), func(c context.Context) error {
				all.Done()
				all.Wait()
				_, err := st.ListDeleted(c)
				return err
			})
			if err == nil && !ran {
				err = errors.New("the lock was not free")
			}
			if err != nil && !ran {
				all.Done() // it never got in: do not leave the others waiting
			}
			errs <- err
		}()
	}
	for range conns {
		if err := <-errs; err != nil {
			t.Errorf("a job under its lock: %v", err)
		}
	}
}

// TestPGStoreTrailContract runs the one trail's conformance suite (PAMv2's
// Phase 6) against a live PostgreSQL, on an emptied trail.
func TestPGStoreTrailContract(t *testing.T) {
	url := os.Getenv("PAM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set; skipping live Postgres trail test")
	}
	ctx := context.Background()
	st, err := pgstore.Open(ctx, url)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, `TRUNCATE audit_events, broker_audit_events, audit_anchor RESTART IDENTITY`); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	storetest.RunTrailContract(t, st)
}
