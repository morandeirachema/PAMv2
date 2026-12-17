package worm

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// Keeper sends finished session recordings to the bucket, off the path of
// the session that made them (recording.Keeper). A recording is sent as it is
// on disk, under recordings/<its name>, only while its bytes are those its row
// in the trail names; a send that fails is tried again, with a longer wait
// each time, and one that still fails, or that cannot be tried again, is said
// through OnFail (the trail's recording.bucket_failed, and an alert). The
// local file stays where it is either way: retention removes it only once the
// bucket holds it, and the server's sweep (api.RunRecordingSweep) sends at
// start and on a schedule what the keeper did not, so the queue living in
// memory loses nothing a restart or a long outage would.
type Keeper struct {
	b     *Bucket
	log   *slog.Logger
	queue chan keepJob
	// attempts and wait are the tries a recording gets and the wait before
	// the second, doubled each time up to maxWait.
	attempts int
	wait     time.Duration
	maxWait  time.Duration

	mu     sync.Mutex
	onFail func(ctx context.Context, name, sum string, err error)
	// waiting counts the tries scheduled for later and not yet queued.
	waiting atomic.Int64
}

type keepJob struct {
	path, sum string
	tries     int
}

// errQueueFull is a recording the keeper had no room for.
var errQueueFull = errors.New("worm: too many recordings waiting to be sent")

// NewKeeper is a keeper for b. Run sends what Keep is given.
func NewKeeper(b *Bucket, log *slog.Logger) *Keeper {
	if log == nil {
		log = slog.Default()
	}
	return &Keeper{b: b, log: log, queue: make(chan keepJob, 1024), attempts: 8, wait: 2 * time.Second, maxWait: 5 * time.Minute}
}

// OnFail sets what is told of a recording that did not reach the bucket.
func (k *Keeper) OnFail(f func(ctx context.Context, name, sum string, err error)) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.onFail = f
}

// Keep queues a finished recording to be sent; it never blocks. A nil
// Keeper keeps nothing.
func (k *Keeper) Keep(path, sum string) {
	if k == nil || path == "" {
		return
	}
	k.enqueue(keepJob{path: path, sum: sum})
}

func (k *Keeper) enqueue(j keepJob) {
	select {
	case k.queue <- j:
	default:
		k.fail(context.Background(), j, errQueueFull)
	}
}

// Run sends what is queued until ctx ends.
func (k *Keeper) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			left := int64(len(k.queue)) + k.waiting.Load()
			if left > 0 {
				k.log.Warn("recordings not yet sent to the evidence bucket at shutdown; the sweep sends them at the next start", "count", left)
			}
			return
		case j := <-k.queue:
			k.send(ctx, j)
		}
	}
}

// send makes one try.
func (k *Keeper) send(ctx context.Context, j keepJob) {
	name := filepath.Base(j.path)
	tctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	err := k.b.PutFile(tctx, k.b.KeyOf(Recordings, name), j.path, j.sum)
	cancel()
	if err == nil {
		k.log.Debug("recording kept in the evidence bucket", "file", name, "bucket", k.b.String())
		return
	}
	j.tries++
	// A file that is gone, that is not the one on record, whose name the
	// bucket holds with other bytes, or that the bucket refused for what the
	// request is will not be sent by trying again.
	if j.tries >= k.attempts || ctx.Err() != nil || errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrNotOnRecord) || errors.Is(err, ErrTaken) || refused(err) {
		k.fail(ctx, j, err)
		return
	}
	wait := k.wait << (j.tries - 1)
	if wait > k.maxWait || wait <= 0 {
		wait = k.maxWait
	}
	k.log.Warn("a recording did not reach the evidence bucket; trying again", "file", name, "try", j.tries, "in", wait.String(), "err", err)
	k.waiting.Add(1)
	time.AfterFunc(wait, func() {
		k.waiting.Add(-1)
		k.enqueue(j)
	})
}

// refused reports a bucket's answer that trying again will not change: a 4xx
// other than a timeout or a request to slow down.
func refused(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status >= 400 && e.Status < 500 && e.Status != 408 && e.Status != 429
}

func (k *Keeper) fail(ctx context.Context, j keepJob, err error) {
	name := filepath.Base(j.path)
	k.log.Error("A RECORDING DID NOT REACH THE EVIDENCE BUCKET; the local file is kept", "file", name, "sha256", j.sum, "tries", j.tries, "err", err)
	k.mu.Lock()
	f := k.onFail
	k.mu.Unlock()
	if f != nil {
		f(context.WithoutCancel(ctx), name, j.sum, err)
	}
}
