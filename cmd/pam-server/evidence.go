package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/checkpoint"
	"github.com/morandeirachema/pamv2/internal/config"
	"github.com/morandeirachema/pamv2/internal/logging"
	"github.com/morandeirachema/pamv2/internal/worm"
)

// Evidence on write-once storage (PAMv2's Phase 32): the bucket with Object
// Lock the server keeps its evidence in, opened at start, and the offline
// checks' reading of it (-verify-checkpoints and -verify-export with an
// s3:// address).

// openEvidence opens the evidence bucket when one is named, and asks it
// whether Object Lock is on: the server does not start against a bucket
// that says it is not, or that does not answer, because what it wrote there
// could be removed. The keeper is the recordings', when the bucket keeps
// them; Run is the caller's.
func openEvidence(ctx context.Context, cfg *config.Config, log *slog.Logger) (*worm.Bucket, *worm.Keeper, error) {
	if cfg.EvidenceS3Bucket == "" {
		return nil, nil, nil
	}
	b, err := worm.Open(ctx, cfg.EvidenceConfig())
	if err != nil {
		return nil, nil, fmt.Errorf("PAM_EVIDENCE_S3_*: %w", err)
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := b.Check(cctx); err != nil {
		return nil, nil, fmt.Errorf("PAM_EVIDENCE_S3_BUCKET: %w (the server does not start against a bucket it cannot see lock)", err)
	}
	var kinds []string
	for _, k := range worm.AllKinds {
		if b.Keeps(k) {
			kinds = append(kinds, string(k))
		}
	}
	log.Info("evidence bucket: each object written once and locked in compliance mode",
		"bucket", b.String(), "endpoint", b.Endpoint(), "retain_days", b.RetainDays(), "keeps", strings.Join(kinds, ","))
	if strings.HasPrefix(b.Endpoint(), "http://") {
		log.Warn("PAM_EVIDENCE_S3_ALLOW_HTTP: the evidence bucket is reached over plain http, and local evidence is removed on its answer: for a store on loopback or a test's only")
	}
	var keeper *worm.Keeper
	if b.Keeps(worm.Recordings) {
		if !cfg.EncryptRecordings {
			log.Warn("recordings are kept in the evidence bucket as they are on disk, in the clear: set PAM_RECORDING_ENCRYPT to keep them sealed")
		}
		keeper = worm.NewKeeper(b, logging.Component("evidence"))
	}
	return b, keeper, nil
}

// s3Address splits s3://BUCKET[/KEY][?versionId=V]; ok is false for a path
// that is not one.
func s3Address(raw string) (bucket, key, version string, ok bool, err error) {
	if !strings.HasPrefix(raw, "s3://") {
		return "", "", "", false, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return "", "", "", true, fmt.Errorf("%s is not s3://BUCKET/KEY", raw)
	}
	return u.Host, strings.TrimPrefix(u.Path, "/"), u.Query().Get("versionId"), true, nil
}

// evidenceBucketFromEnv opens bucket to read, with the endpoint, region,
// prefix and keys of PAM_EVIDENCE_S3_* in the environment: read-only keys
// are enough, and no retention is needed.
func evidenceBucketFromEnv(ctx context.Context, bucket string) (*worm.Bucket, error) {
	return worm.Open(ctx, worm.Config{Endpoint: os.Getenv("PAM_EVIDENCE_S3_ENDPOINT"), Bucket: bucket,
		Region: os.Getenv("PAM_EVIDENCE_S3_REGION"), Prefix: os.Getenv("PAM_EVIDENCE_S3_PREFIX"),
		AccessKey: os.Getenv("PAM_EVIDENCE_S3_ACCESS_KEY"), SecretKey: os.Getenv("PAM_EVIDENCE_S3_SECRET_KEY"),
		AllowHTTP: strings.EqualFold(strings.TrimSpace(os.Getenv("PAM_EVIDENCE_S3_ALLOW_HTTP")), "true")})
}

// runVerifyCheckpoints is -verify-checkpoints: a file, a directory, or the
// checkpoints a bucket keeps, s3://BUCKET (its PAM_EVIDENCE_S3_PREFIX's
// checkpoints/), s3://BUCKET/FOLDER/ or s3://BUCKET/KEY, every version of
// each, read with a trusted key and no server.
func runVerifyCheckpoints(path string, trust []string, out io.Writer) (bool, error) {
	bucket, key, _, isS3, err := s3Address(path)
	if err != nil {
		return false, err
	}
	if !isS3 {
		return checkpoint.Check(path, trust, out)
	}
	ctx := context.Background()
	b, err := evidenceBucketFromEnv(ctx, bucket)
	if err != nil {
		return false, err
	}
	if key == "" {
		key = b.KeyOf(worm.Checkpoints, "")
	}
	return checkpoint.CheckStore(ctx, worm.CheckpointsAt(b, key), trust, out)
}

// maxEvidenceObject is the largest pack or head -verify-export reads from a
// bucket.
const maxEvidenceObject = 1 << 30

// evidenceReader reads what -verify-export names: a file, or an object of a
// bucket by its s3:// address (the newest version, or ?versionId=).
func evidenceReader() func(path string) ([]byte, error) {
	buckets := map[string]*worm.Bucket{}
	return func(path string) ([]byte, error) {
		bucket, key, version, isS3, err := s3Address(path)
		if err != nil {
			return nil, err
		}
		if !isS3 {
			return os.ReadFile(path) // #nosec G304 -- the operator names the file to check
		}
		ctx := context.Background()
		b := buckets[bucket]
		if b == nil {
			if b, err = evidenceBucketFromEnv(ctx, bucket); err != nil {
				return nil, err
			}
			buckets[bucket] = b
		}
		return b.Read(ctx, key, version, maxEvidenceObject)
	}
}
