package worm

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/morandeirachema/pamv2/internal/checkpoint"
)

// Checkpoints is the bucket's checkpoints as a checkpoint.Store: what the
// trail is checked against at start and at GET /api/audit/verify. It lists
// incrementally: the first call, and one an hour, lists every version; the
// calls between list only the keys after the last one seen (a checkpoint's
// name begins with the time it was written, so a new one sorts after). The
// hourly full listing catches a name a skewed clock sorted earlier. So a
// bucket that holds years of checkpoints, or many objects somebody else put
// there, costs a verification one short listing, and no bound on pages is
// needed that anyone could reach to refuse the check.
func (b *Bucket) Checkpoints() checkpoint.Store {
	st := CheckpointsAt(b, b.KeyOf(Checkpoints, "")).(checkpointStore)
	st.cache = &b.cache
	return st
}

// checkpointCache is what Checkpoints listed so far.
type checkpointCache struct {
	mu   sync.Mutex
	refs []checkpoint.Ref
	last string
	at   time.Time
}

// relistEvery is how often Checkpoints lists the bucket whole again.
const relistEvery = time.Hour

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
	cache          *checkpointCache
}

// Checkpoints lists every version of every object directly in the folder.
func (s checkpointStore) Checkpoints(ctx context.Context) ([]checkpoint.Ref, error) {
	if s.cache == nil {
		objs, err := s.b.List(ctx, s.prefix)
		if err != nil {
			return nil, err
		}
		refs, _ := s.refs(objs)
		return refs, nil
	}
	c := s.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	after, kept := c.last, c.refs
	if c.at.IsZero() || s.b.now().Sub(c.at) > relistEvery {
		after, kept = "", nil
	}
	objs, err := s.b.ListAfter(ctx, s.prefix, after)
	if err != nil {
		return nil, err
	}
	refs, last := s.refs(objs)
	if after == "" {
		c.at = s.b.now()
	}
	c.refs = append(kept, refs...)
	if last != "" {
		c.last = last
	}
	return append([]checkpoint.Ref(nil), c.refs...), nil
}

// refs is the objects directly in the folder as refs, and the last key.
func (s checkpointStore) refs(objs []Object) ([]checkpoint.Ref, string) {
	var refs []checkpoint.Ref
	last := ""
	for _, o := range objs {
		if o.Key > last {
			last = o.Key
		}
		name := strings.TrimPrefix(o.Key, s.folder)
		if name == "" || strings.Contains(name, "/") {
			continue
		}
		refs = append(refs, checkpoint.Ref{Name: name, Version: o.VersionID})
	}
	return refs, last
}

// ReadCheckpoint reads one version of one, MaxSize+1 bytes at most: an
// object larger than a checkpoint is refused by checkpoint.Parse, and passed
// over, not read whole.
func (s checkpointStore) ReadCheckpoint(ctx context.Context, r checkpoint.Ref) ([]byte, error) {
	return s.b.ReadAtMost(ctx, s.folder+r.Name, r.Version, checkpoint.MaxSize+1)
}

func (s checkpointStore) String() string { return "s3://" + s.b.bucket + "/" + s.prefix }
