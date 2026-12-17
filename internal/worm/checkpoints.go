package worm

import (
	"context"
	"strings"

	"github.com/morandeirachema/pamv2/internal/checkpoint"
)

// Checkpoints is the bucket's checkpoints as a checkpoint.Store: what the
// trail is checked against at start and at GET /api/audit/verify.
func (b *Bucket) Checkpoints() checkpoint.Store { return CheckpointsAt(b, b.KeyOf(Checkpoints, "")) }

// CheckpointsAt is the checkpoints under keyPrefix, a folder ("…/checkpoints/")
// or one object's key: what pam-server -verify-checkpoints s3://BUCKET/KEY
// reads.
func CheckpointsAt(b *Bucket, keyPrefix string) checkpoint.Store {
	folder := ""
	if i := strings.LastIndexByte(keyPrefix, '/'); i >= 0 {
		folder = keyPrefix[:i+1]
	}
	return checkpointStore{b: b, folder: folder, prefix: keyPrefix}
}

type checkpointStore struct {
	b              *Bucket
	folder, prefix string
}

// Checkpoints lists every version of every object directly in the folder.
func (s checkpointStore) Checkpoints(ctx context.Context) ([]checkpoint.Ref, error) {
	objs, err := s.b.List(ctx, s.prefix)
	if err != nil {
		return nil, err
	}
	var refs []checkpoint.Ref
	for _, o := range objs {
		name := strings.TrimPrefix(o.Key, s.folder)
		if name == "" || strings.Contains(name, "/") {
			continue
		}
		refs = append(refs, checkpoint.Ref{Name: name, Version: o.VersionID})
	}
	return refs, nil
}

// ReadCheckpoint reads one version of one, MaxSize+1 bytes at most: an
// object larger than a checkpoint is refused by checkpoint.Parse, and passed
// over, not read whole.
func (s checkpointStore) ReadCheckpoint(ctx context.Context, r checkpoint.Ref) ([]byte, error) {
	return s.b.ReadAtMost(ctx, s.folder+r.Name, r.Version, checkpoint.MaxSize+1)
}

func (s checkpointStore) String() string { return "s3://" + s.b.bucket + "/" + s.prefix }
