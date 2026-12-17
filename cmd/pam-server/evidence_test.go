package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/checkpoint"
	"github.com/morandeirachema/pamv2/internal/config"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/worm"
	"github.com/morandeirachema/pamv2/internal/worm/wormtest"
)

// TestTheOfflineChecksReadTheBucket (PAMv2's Phase 32): pam-server
// -verify-checkpoints s3://BUCKET and -verify-export s3://BUCKET/KEY read the
// evidence bucket with the endpoint and keys of PAM_EVIDENCE_S3_*, and
// nothing else of the server: the checkpoints under the prefix's
// checkpoints/ verify with a trusted key, a version is read by its id, and
// a bucket with none says so.
func TestTheOfflineChecksReadTheBucket(t *testing.T) {
	clearPAMEnv(t)
	ctx := context.Background()
	s := wormtest.New(t)
	s.MakeBucket("evidence", true)
	t.Setenv("PAM_EVIDENCE_S3_ENDPOINT", s.URL)
	t.Setenv("PAM_EVIDENCE_S3_ACCESS_KEY", s.AccessKey)
	t.Setenv("PAM_EVIDENCE_S3_SECRET_KEY", s.SecretKey)
	t.Setenv("PAM_EVIDENCE_S3_PREFIX", "pam/prod")
	t.Setenv("PAM_EVIDENCE_S3_ALLOW_HTTP", "true")

	var out bytes.Buffer
	if ok, err := runVerifyCheckpoints("s3://evidence", []string{"00"}, &out); err != nil || ok || !strings.Contains(out.String(), "s3://evidence/pam/prod/checkpoints/ holds no checkpoint") {
		t.Fatalf("an empty bucket: %v %v\n%s", ok, err, out.String())
	}

	// A checkpoint of a real trail, written as the server writes it.
	st := memstore.New()
	trail, err := auditchain.New(make([]byte, auditchain.KeySize), ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), st)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.OpenTrail(ctx, st, trail); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "dana", Action: "credential.reveal"}); err != nil {
		t.Fatal(err)
	}
	head, err := trail.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pub := hex.EncodeToString(trail.PublicKey())
	raw, err := checkpoint.Encode(checkpoint.File{Head: head, PublicKey: pub,
		Lineage: []auditchain.LineageEntry{{Name: auditchain.RootSignSeed, KID: auditchain.KeyID(trail.PublicKey()), PublicKey: pub}}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := worm.Open(ctx, worm.Config{Endpoint: s.URL, Bucket: "evidence", Prefix: "pam/prod", AccessKey: s.AccessKey, SecretKey: s.SecretKey, RetainDays: 1, AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	name := checkpoint.Name(time.Now(), head.LastID)
	key := b.KeyOf(worm.Checkpoints, name)
	if err := b.Put(ctx, key, raw); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if ok, err := runVerifyCheckpoints("s3://evidence", []string{pub}, &out); err != nil || !ok || !strings.Contains(out.String(), "VERIFIED: 1 checkpoint(s)") {
		t.Fatalf("the bucket's checkpoints: %v %v\n%s", ok, err, out.String())
	}
	out.Reset()
	if ok, err := runVerifyCheckpoints("s3://evidence/"+key, []string{pub}, &out); err != nil || !ok {
		t.Fatalf("one checkpoint by its key: %v %v\n%s", ok, err, out.String())
	}
	out.Reset()
	if ok, _ := runVerifyCheckpoints("s3://evidence", []string{"someone-else"}, &out); ok {
		t.Fatalf("a key nobody trusted anchored it:\n%s", out.String())
	}

	// -verify-export's reader: an object by its address, and a version by id.
	read := evidenceReader()
	got, err := read("s3://evidence/" + key + "?versionId=" + s.Versions("evidence", key)[0].ID)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("a version by its id: %v", err)
	}
	if h, err := read("s3://evidence/" + key); err != nil || !bytes.Equal(h, raw) {
		t.Fatalf("the newest version: %v", err)
	}
	if _, _, _, _, err := s3Address("s3:///no-bucket"); err == nil {
		t.Fatal("an address with no bucket was taken")
	}
}

// TestTheStartRefusesABucketThatDoesNotLock (PAMv2's Phase 32): a bucket
// without Object Lock, or one that does not answer, stops the start; a
// bucket that locks opens, with a keeper when it keeps recordings.
func TestTheStartRefusesABucketThatDoesNotLock(t *testing.T) {
	ctx := context.Background()
	s := wormtest.New(t)
	s.MakeBucket("plain", false)
	s.MakeBucket("locked", true)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := &config.Config{EvidenceS3Endpoint: s.URL, EvidenceS3AccessKey: s.AccessKey, EvidenceS3SecretKey: s.SecretKey, EvidenceS3RetainDays: 30, EvidenceS3AllowHTTP: true}
	if b, k, err := openEvidence(ctx, cfg, log); err != nil || b != nil || k != nil {
		t.Fatalf("no bucket named: %v %v %v", b, k, err)
	}
	cfg.EvidenceS3Bucket = "plain"
	if _, _, err := openEvidence(ctx, cfg, log); err == nil || !strings.Contains(err.Error(), "no Object Lock") {
		t.Fatalf("a bucket without Object Lock: %v", err)
	}
	cfg.EvidenceS3Bucket = "not-there"
	if _, _, err := openEvidence(ctx, cfg, log); err == nil {
		t.Fatal("a bucket that is not there opened")
	}
	cfg.EvidenceS3Bucket, cfg.EvidenceS3Store = "locked", "checkpoints,archive"
	b, k, err := openEvidence(ctx, cfg, log)
	if err != nil || b == nil || k != nil || !b.Keeps(worm.Archive) || b.Keeps(worm.Recordings) {
		t.Fatalf("a locked bucket keeping no recordings: %v %v %v", b, k, err)
	}
	cfg.EvidenceS3Store = ""
	if _, k, err := openEvidence(ctx, cfg, log); err != nil || k == nil {
		t.Fatalf("a locked bucket keeping recordings has no keeper: %v", err)
	}
}
