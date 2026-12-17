package worm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/worm/wormtest"
)

// TestTheKeeperTriesAgainAndSaysWhatItCannotKeep: a recording a busy bucket
// cannot take yet is sent again until it can; one that is not the file on
// record, or that the bucket refuses for what it is, is said at once and
// never sent again; and the session that made it is never kept waiting.
func TestTheKeeperTriesAgainAndSaysWhatItCannotKeep(t *testing.T) {
	s := wormtest.New(t)
	b, err := Open(context.Background(), Config{Endpoint: s.URL, Bucket: "evidence", AccessKey: s.AccessKey, SecretKey: s.SecretKey,
		RetainDays: 7, Keep: []Kind{Recordings}, HTTPClient: s.Client(), AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	k := NewKeeper(b, nil)
	k.wait, k.maxWait = 20*time.Millisecond, 50*time.Millisecond
	var mu sync.Mutex
	failed := map[string]error{}
	k.OnFail(func(_ context.Context, name, _ string, err error) {
		mu.Lock()
		defer mu.Unlock()
		failed[name] = err
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go k.Run(ctx)

	dir := t.TempDir()
	write := func(name, body string) (string, string) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(body))
		return p, hex.EncodeToString(sum[:])
	}
	// The bucket is busy: the first tries fail, and the keeper waits.
	s.MakeBucket("evidence", true)
	s.Unavailable(3)
	p, sum := write("a.cast", "frames of a")
	start := time.Now()
	k.Keep(p, sum)
	if d := time.Since(start); d > 50*time.Millisecond {
		t.Fatalf("Keep took %s: a session's end waited on the bucket", d)
	}
	key := b.KeyOf(Recordings, "a.cast")
	for deadline := time.Now().Add(5 * time.Second); len(s.Versions("evidence", key)) == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the recording never reached the bucket: %v", s.Requests())
		}
	}
	if v := s.Versions("evidence", key); v[0].Mode != "COMPLIANCE" || string(v[0].Data) != "frames of a" {
		t.Fatalf("what was kept: %+v", v[0])
	}

	// A file that is not the one on record is said, and not sent.
	p2, _ := write("b.cast", "frames of b")
	k.Keep(p2, sum)
	var got error
	for deadline := time.Now().Add(5 * time.Second); got == nil; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a file not on record was never said")
		}
		mu.Lock()
		got = failed["b.cast"]
		mu.Unlock()
	}
	if !errors.Is(got, ErrNotOnRecord) || len(s.Versions("evidence", b.KeyOf(Recordings, "b.cast"))) != 0 {
		t.Fatalf("a file not on record: %v", got)
	}
	if n := len(s.Requests()); n < 3+2 {
		t.Fatalf("%d requests: the busy answers were not tried again", n)
	}
	var none *Keeper
	none.Keep(p, sum) // a deployment with no bucket keeps nothing
}
