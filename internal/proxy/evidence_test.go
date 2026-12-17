package proxy_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/proxy"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/worm"
	"github.com/morandeirachema/pamv2/internal/worm/wormtest"
)

// TestASessionRecordingLandsInTheBucket (PAMv2's Phase 32): a session through
// the gateway is recorded as before, and when it ends its recording is sent
// to the evidence bucket as it is on disk, the bytes whose SHA-256 its
// session.record row names, locked in compliance mode. The local file stays.
func TestASessionRecordingLandsInTheBucket(t *testing.T) {
	host, port := startUpstream(t, upstreamUser, upstreamSecret, targetOutput)
	st := memstore.New()
	v := mustVault(t)
	seedTarget(t, st, v, host, port)
	s := wormtest.New(t)
	s.MakeBucket("evidence", true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b, err := worm.Open(ctx, worm.Config{Endpoint: s.URL, Bucket: "evidence", AccessKey: s.AccessKey, SecretKey: s.SecretKey,
		RetainDays: 90, Keep: []worm.Kind{worm.Recordings}, HTTPClient: s.Client(), AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	keeper := worm.NewKeeper(b, nil)
	go keeper.Run(ctx)
	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	px, err := proxy.New(st, v, resolver, proxy.Config{HostKey: mustSigner(t), RecordingDir: t.TempDir(), Keeper: keeper, DialTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	addr := serveProxy(t, px)
	client, err := dialProxy(t, addr, "web-01", proxyAPIKey)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := sess.Output("whoami"); err != nil || string(out) != targetOutput {
		t.Fatalf("the session: %q %v", out, err)
	}
	sess.Close()
	client.Close()

	_, recDetail := waitForAudit(t, st, "session.record")
	file, sum := fieldAfter(recDetail, "file:"), fieldAfter(recDetail, "sha256:")
	key := b.KeyOf(worm.Recordings, filepath.Base(file))
	for deadline := time.Now().Add(5 * time.Second); len(s.Versions("evidence", key)) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the recording never reached the bucket: %v", s.Requests())
		}
	}
	onDisk, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("the local recording: %v", err)
	}
	kept := s.Versions("evidence", key)[0]
	if !bytes.Equal(kept.Data, onDisk) || kept.Mode != "COMPLIANCE" || !kept.Until.After(time.Now().Add(89*24*time.Hour)) {
		t.Fatalf("what the bucket keeps: mode %s until %s, %d bytes of %d", kept.Mode, kept.Until, len(kept.Data), len(onDisk))
	}
	if d := sha256.Sum256(kept.Data); hex.EncodeToString(d[:]) != sum || !bytes.Contains(onDisk, []byte("hello-from-target")) {
		t.Fatalf("the recording on record: %s", recDetail)
	}
}
