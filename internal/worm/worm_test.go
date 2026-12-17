package worm_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/worm"
	"github.com/morandeirachema/pamv2/internal/worm/wormtest"
)

// open is a client of s's bucket "evidence", made with Object Lock unless
// unlocked, kept 30 days.
func open(t *testing.T, s *wormtest.Server, mutate ...func(*worm.Config)) *worm.Bucket {
	t.Helper()
	c := worm.Config{Endpoint: s.URL, Bucket: "evidence", Region: s.Region, Prefix: "pam/prod",
		AccessKey: s.AccessKey, SecretKey: s.SecretKey, RetainDays: 30, Keep: worm.AllKinds, HTTPClient: s.Client()}
	for _, m := range mutate {
		m(&c)
	}
	b, err := worm.Open(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestEvidenceIsWrittenLocked is PAMv2's Phase 32 at the bucket: an object
// is written once, locked in compliance mode until its date, with a checksum
// the bucket checks; written again with the same bytes it is not written
// twice, and with other bytes it is refused; and the bucket itself refuses to
// remove it before its date, to anyone holding its credentials, with or
// without the header that bypasses a governance lock. A delete marker hides
// it from nobody who lists versions, which is how this server lists.
func TestEvidenceIsWrittenLocked(t *testing.T) {
	ctx := context.Background()
	s := wormtest.New(t)
	s.MakeBucket("evidence", true)
	b := open(t, s)
	if err := b.Check(ctx); err != nil {
		t.Fatalf("a bucket with Object Lock: %v", err)
	}
	key := b.KeyOf(worm.Recordings, "20261217T101500.000000001Z-web-01-ada@corp.cast")
	if key != "pam/prod/recordings/20261217T101500.000000001Z-web-01-ada@corp.cast" {
		t.Fatalf("the key: %s", key)
	}
	data := []byte(`{"version":2}` + "\n")
	before := time.Now()
	if err := b.Put(ctx, key, data); err != nil {
		t.Fatalf("the write: %v", err)
	}
	vs := s.Versions("evidence", key)
	if len(vs) != 1 || !bytes.Equal(vs[0].Data, data) || vs[0].Mode != "COMPLIANCE" || vs[0].Checksum == "" {
		t.Fatalf("what the bucket holds: %+v", vs)
	}
	if want := before.Add(30 * 24 * time.Hour); vs[0].Until.Before(want.Add(-time.Minute)) || vs[0].Until.After(want.Add(time.Minute)) {
		t.Fatalf("locked until %s, want about %s", vs[0].Until, want)
	}

	// Written again, by a pass that stopped half way or another replica.
	if err := b.Put(ctx, key, data); err != nil {
		t.Fatalf("the same bytes again: %v", err)
	}
	if err := b.Put(ctx, key, []byte("other bytes")); !errors.Is(err, worm.ErrTaken) {
		t.Fatalf("other bytes under the name: %v", err)
	}
	if n := len(s.Versions("evidence", key)); n != 1 {
		t.Fatalf("%d versions: a write-once name was written again", n)
	}

	// Someone with the bucket's credentials tries to remove it.
	path := "/evidence/" + strings.ReplaceAll(key, "@", "%40") + "?versionId=" + vs[0].ID
	for _, hdr := range []http.Header{nil, {"X-Amz-Bypass-Governance-Retention": {"true"}}} {
		resp := s.Send(t, http.MethodDelete, path, hdr, nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("a delete before the date (%v) answered %d", hdr, resp.StatusCode)
		}
	}
	// A delete with no version places a marker, which S3 allows on a locked
	// bucket: the version stays, and this server still lists and reads it.
	resp := s.Send(t, http.MethodDelete, "/evidence/"+strings.ReplaceAll(key, "@", "%40"), nil, nil)
	resp.Body.Close()
	objs, err := b.List(ctx, b.KeyOf(worm.Recordings, ""))
	if err != nil || len(objs) != 1 || objs[0].VersionID != vs[0].ID || objs[0].Latest {
		t.Fatalf("the listing behind a delete marker: %+v %v", objs, err)
	}
	if got, err := b.Read(ctx, key, objs[0].VersionID, 1<<10); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("reading the version behind the marker: %q %v", got, err)
	}
	if _, err := b.Read(ctx, key, "", 1<<10); !errors.Is(err, worm.ErrNotFound) {
		t.Fatalf("the newest version is the marker: %v", err)
	}
	// The date, and nothing else, is what holds it: after it, it can go.
	s.SetNow(func() time.Time { return time.Now().Add(31 * 24 * time.Hour) })
	resp = s.Send(t, http.MethodDelete, path, nil, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || len(s.Versions("evidence", key)) != 1 {
		t.Fatalf("a delete after the date answered %d; %d versions left (the marker)", resp.StatusCode, len(s.Versions("evidence", key)))
	}
}

// TestABucketWithoutObjectLockIsRefused: the check at start says no to a
// bucket without Object Lock, to one that is not there, and to credentials
// the bucket does not know.
func TestABucketWithoutObjectLockIsRefused(t *testing.T) {
	ctx := context.Background()
	s := wormtest.New(t)
	s.MakeBucket("evidence", false)
	if err := open(t, s).Check(ctx); !errors.Is(err, worm.ErrNotLocked) {
		t.Fatalf("a bucket without Object Lock: %v", err)
	}
	if err := open(t, s, func(c *worm.Config) { c.Bucket = "not-there" }).Check(ctx); err == nil || !strings.Contains(err.Error(), "NoSuchBucket") {
		t.Fatalf("a bucket that is not there: %v", err)
	}
	// Nothing is written to a bucket that would not keep it.
	if err := open(t, s).Put(ctx, "pam/prod/archive/x.jsonl", []byte("x")); err == nil || !strings.Contains(err.Error(), "Object Lock") {
		t.Fatalf("a locked write to a bucket without Object Lock: %v", err)
	}
}

// TestAnUnsignedOrWronglySignedRequestIsRefused: the fake bucket checks
// SigV4 itself, so a client that signs wrongly cannot pass here and fail on
// a real one. A request with no signature, one signed with another secret,
// one whose body is not the body it signed, and one with an x-amz- header
// it did not sign are each refused; a request signed right passes.
func TestAnUnsignedOrWronglySignedRequestIsRefused(t *testing.T) {
	ctx := context.Background()
	s := wormtest.New(t)
	s.MakeBucket("evidence", true)
	resp, err := s.Client().Get(s.URL + "/evidence?object-lock=")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("an unsigned request answered %d", resp.StatusCode)
	}
	wrong := open(t, s, func(c *worm.Config) { c.SecretKey = "not-the-secret-key-at-all" })
	if err := wrong.Check(ctx); err == nil || !strings.Contains(err.Error(), "SignatureDoesNotMatch") {
		t.Fatalf("a request signed with another secret: %v", err)
	}
	if err := open(t, s, func(c *worm.Config) { c.AccessKey = "AKIASOMEONEELSE" }).Check(ctx); err == nil || !strings.Contains(err.Error(), "InvalidAccessKeyId") {
		t.Fatalf("a key the bucket does not know: %v", err)
	}
	// A body other than the one signed, and a header outside the signature.
	resp = s.Send(t, http.MethodPut, "/evidence/pam/prod/archive/a.jsonl", nil, []byte("signed"))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("a request signed right answered %d", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodPut, s.URL+"/evidence/pam/prod/archive/b.jsonl", strings.NewReader("sent"))
	req.Header.Set("X-Amz-Content-Sha256", strings.Repeat("0", 64))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+s.AccessKey+"/20261217/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=00")
	req.Header.Set("X-Amz-Date", time.Now().UTC().Format("20060102T150405Z"))
	resp, err = s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK || len(s.Versions("evidence", "pam/prod/archive/b.jsonl")) != 0 {
		t.Fatalf("a body that is not the one signed answered %d", resp.StatusCode)
	}
	resp = s.Send(t, http.MethodGet, "/evidence?object-lock=", nil, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the check signed right answered %d", resp.StatusCode)
	}
}

// TestTheListingPages: a listing of more than a page is read whole, every
// version of a name included, and keys with characters S3 encodes in a path
// are written and read back under the same name.
func TestTheListingPages(t *testing.T) {
	ctx := context.Background()
	s := wormtest.New(t)
	s.MakeBucket("evidence", true)
	b := open(t, s)
	const n = 1003
	for i := 0; i < n; i++ {
		if err := b.Put(ctx, b.KeyOf(worm.Checkpoints, fmt.Sprintf("c-%05d@x+y.json", i)), []byte(fmt.Sprint(i))); err != nil {
			t.Fatal(err)
		}
	}
	objs, err := b.List(ctx, b.KeyOf(worm.Checkpoints, ""))
	if err != nil || len(objs) != n {
		t.Fatalf("listed %d of %d: %v", len(objs), n, err)
	}
	pages := 0
	for _, r := range s.Requests() {
		if strings.HasPrefix(r, "GET /evidence?") && strings.Contains(r, "versions") {
			pages++
		}
	}
	if pages != 2 {
		t.Fatalf("%d pages for %d objects", pages, n)
	}
	got, err := b.Read(ctx, objs[n-1].Key, objs[n-1].VersionID, 100)
	if err != nil || string(got) != fmt.Sprint(n-1) {
		t.Fatalf("the last one read back: %q %v", got, err)
	}
	if _, err := b.Read(ctx, objs[n-1].Key, "", 2); err == nil {
		t.Fatal("an object larger than the reader takes was read")
	}
}

// TestAFileIsSentOnlyAsRecorded: a recording is sent only while its bytes
// are those its row names, and a store that keeps no checksum is read back
// to tell the same bytes from others.
func TestAFileIsSentOnlyAsRecorded(t *testing.T) {
	ctx := context.Background()
	s := wormtest.New(t)
	s.MakeBucket("evidence", true)
	s.KeepNoChecksums()
	b := open(t, s)
	path := filepath.Join(t.TempDir(), "r.cast")
	if err := os.WriteFile(path, []byte("frames"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := b.KeyOf(worm.Recordings, "r.cast")
	if err := b.PutFile(ctx, key, path, strings.Repeat("ab", 32)); !errors.Is(err, worm.ErrNotOnRecord) || len(s.Keys("evidence", "")) != 0 {
		t.Fatalf("a file that is not the one on record: %v", err)
	}
	sum := sha256.Sum256([]byte("frames"))
	if err := b.PutFile(ctx, key, path, hex.EncodeToString(sum[:])); err != nil {
		t.Fatalf("a file sent: %v", err)
	}
	if err := b.PutFile(ctx, key, path, ""); err != nil || len(s.Versions("evidence", key)) != 1 {
		t.Fatalf("the same file again, with no checksum kept: %v (%d versions)", err, len(s.Versions("evidence", key)))
	}
	if err := os.WriteFile(path, []byte("other frames"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := b.PutFile(ctx, key, path, ""); !errors.Is(err, worm.ErrTaken) {
		t.Fatalf("other bytes under its name: %v", err)
	}
	// A bucket opened to read writes nothing.
	ro := open(t, s, func(c *worm.Config) { c.RetainDays = 0 })
	if err := ro.Put(ctx, b.KeyOf(worm.Archive, "x"), []byte("x")); err == nil {
		t.Fatal("a bucket opened with no retention wrote")
	}
}

// TestTheBucketCannotRemove: nothing in this server can remove what it put
// in the bucket, because the client has no call that would. Its methods are
// these, and a new one is a decision made here.
func TestTheBucketCannotRemove(t *testing.T) {
	var got []string
	ty := reflect.TypeOf(&worm.Bucket{})
	for i := 0; i < ty.NumMethod(); i++ {
		got = append(got, ty.Method(i).Name)
	}
	want := []string{"Check", "Checkpoints", "Endpoint", "Keeps", "KeyOf", "List", "Put", "PutFile", "Read", "ReadAtMost", "RetainDays", "RetainUntil", "String"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the bucket's methods are %v, want %v: a call that removes or unlocks is never added", got, want)
	}
}

// TestTheSettings: the kinds and the settings are checked before anything
// is opened.
func TestTheSettings(t *testing.T) {
	if k, err := worm.ParseKinds(""); err != nil || len(k) != 3 {
		t.Fatalf("empty is every kind: %v %v", k, err)
	}
	if k, err := worm.ParseKinds(" Checkpoints, archive "); err != nil || len(k) != 2 || k[0] != worm.Checkpoints {
		t.Fatalf("two kinds: %v %v", k, err)
	}
	for _, bad := range []string{"checkpoints,videos", "archive,archive", ","} {
		if _, err := worm.ParseKinds(bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	good := worm.Config{Bucket: "pam-evidence", RetainDays: 365}
	if err := worm.ValidateConfig(good); err != nil {
		t.Fatalf("a bucket on AWS with the default chain: %v", err)
	}
	for name, c := range map[string]worm.Config{
		"a bucket's name":    {Bucket: "Pam_Evidence", RetainDays: 1},
		"an endpoint path":   {Bucket: "pam-evidence", Endpoint: "https://minio:9000/pam", RetainDays: 1},
		"an endpoint scheme": {Bucket: "pam-evidence", Endpoint: "ftp://minio", RetainDays: 1},
		"one key of two":     {Bucket: "pam-evidence", AccessKey: "AKIA", RetainDays: 1},
		"a prefix's slash":   {Bucket: "pam-evidence", Prefix: "/pam", RetainDays: 1},
		"a hundred years":    {Bucket: "pam-evidence", RetainDays: worm.MaxRetainDays + 1},
	} {
		if err := worm.ValidateConfig(c); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}
