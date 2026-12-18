package glamour

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// streamReplayKey identifies an opening in the replay cache: the first
// 16 bytes of SHA-256 over the client's opening bytes.
type streamReplayKey [16]byte

const (
	streamBootFile     = "boot"
	streamBucketPrefix = "replay-"
	streamBootMagic    = "glamour-stream-boot v1"
	streamBucketMagic  = "glamour-stream-replay v1 "
)

// streamReplay is the server's replay cache (§18.6): a bucket per epoch,
// keyed by the epoch the tag checked out under, each dropped whole once no
// tag for its epoch can check out. A tag for epoch k checks out while the
// server is in k-1, k or k+1, so the live buckets are the current epoch's
// and the one either side.
//
// With a directory, each bucket is a file, its first line the host's boot
// ID, and every opening is appended to it before the server answers. A
// boot file holds the boot ID of the run that wrote the buckets, and the
// epoch serving resumes at after a reboot. When the boot ID has changed,
// or can't be read, or any bucket can't, the buckets may have lost their
// last writes with the page cache, so the server serves nothing until no
// tag it might have accepted before can still check out: after starting in
// epoch E, a tag for E+1 is valid through E+2, so serving resumes at E+3.
// Without a directory nothing persists, and every start holds so.
type streamReplay struct {
	dir  string
	boot string
	max  int

	mu      sync.Mutex
	buckets map[int64]*streamBucket
	hold    int64 // the epoch serving resumes at
}

type streamBucket struct {
	seen map[streamReplayKey]struct{}
	f    *os.File // opened on the first append
}

// openStreamReplay loads dir's buckets at epoch now. bootErr is the error
// reading the host's boot ID, if any: without it, a reboot can't be ruled
// out.
func openStreamReplay(dir, boot string, bootErr error, perEpoch int, now int64) (*streamReplay, error) {
	r := &streamReplay{dir: dir, boot: boot, max: perEpoch, buckets: map[int64]*streamBucket{}}
	if dir == "" {
		r.hold = now + 3
		return r, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("glamour: stream replay dir: %w", err)
	}
	trusted, hold, err := r.load(bootErr, now)
	if err != nil {
		return nil, err
	}
	if !trusted {
		// Drop every bucket: none is complete, and none matters once the
		// hold ends, since each holds tags that expire by then.
		r.closeBuckets()
		r.buckets = map[int64]*streamBucket{}
		if err := r.removeBuckets(func(int64) bool { return true }); err != nil {
			return nil, err
		}
		hold = max(hold, now+3)
	}
	// A hold is never more than three epochs past a start, so one further
	// out comes from a clock that has since gone back.
	r.hold = min(hold, now+3)
	if err := r.writeBoot(); err != nil {
		return nil, err
	}
	return r, nil
}

// load reads the boot file and the live buckets. trusted is false when a
// bucket may be missing writes.
func (r *streamReplay) load(bootErr error, now int64) (trusted bool, hold int64, err error) {
	b, err := os.ReadFile(filepath.Join(r.dir, streamBootFile))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// A first start, unless buckets exist without a boot file.
		names, err := r.bucketEpochs()
		return err == nil && len(names) == 0 && bootErr == nil, 0, nil
	case err != nil:
		return false, 0, nil
	}
	lines := strings.Split(string(b), "\n")
	if len(lines) != 4 || lines[0] != streamBootMagic || lines[3] != "" {
		return false, 0, nil
	}
	if hold, err = strconv.ParseInt(lines[2], 10, 64); err != nil {
		return false, 0, nil
	}
	if bootErr != nil || lines[1] != r.boot {
		return false, hold, nil
	}
	if err := r.removeBuckets(func(e int64) bool { return e < now-1 }); err != nil {
		return false, hold, err
	}
	epochs, err := r.bucketEpochs()
	if err != nil {
		return false, hold, nil
	}
	for _, e := range epochs {
		if e < now-1 {
			continue
		}
		if !r.loadBucket(e) {
			return false, hold, nil
		}
	}
	return true, hold, nil
}

func (r *streamReplay) bucketPath(e int64) string {
	return filepath.Join(r.dir, streamBucketPrefix+strconv.FormatInt(e, 10))
}

// bucketEpochs lists the epochs of the bucket files in the directory.
func (r *streamReplay) bucketEpochs() ([]int64, error) {
	ents, err := os.ReadDir(r.dir)
	if err != nil {
		return nil, err
	}
	var out []int64
	for _, ent := range ents {
		name, ok := strings.CutPrefix(ent.Name(), streamBucketPrefix)
		if !ok {
			continue
		}
		if e, err := strconv.ParseInt(name, 10, 64); err == nil {
			out = append(out, e)
		}
	}
	return out, nil
}

// loadBucket reads bucket e. It reports false if the file isn't one this
// boot wrote whole.
func (r *streamReplay) loadBucket(e int64) bool {
	b, err := os.ReadFile(r.bucketPath(e))
	if err != nil {
		return false
	}
	head := streamBucketMagic + r.boot + "\n"
	body, ok := bytes.CutPrefix(b, []byte(head))
	if !ok || len(body)%len(streamReplayKey{}) != 0 || len(body)/len(streamReplayKey{}) > r.max {
		return false
	}
	bk := &streamBucket{seen: make(map[streamReplayKey]struct{}, len(body)/16)}
	for i := 0; i < len(body); i += 16 {
		bk.seen[streamReplayKey(body[i:i+16])] = struct{}{}
	}
	r.buckets[e] = bk
	return true
}

func (r *streamReplay) removeBuckets(drop func(int64) bool) error {
	epochs, err := r.bucketEpochs()
	if err != nil {
		return err
	}
	for _, e := range epochs {
		if drop(e) {
			if err := os.Remove(r.bucketPath(e)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("glamour: stream replay: %w", err)
			}
		}
	}
	return nil
}

// writeBoot records this boot's ID and the hold, durably, so a later start
// can tell a process restart from a reboot.
func (r *streamReplay) writeBoot() error {
	body := fmt.Sprintf("%s\n%s\n%d\n", streamBootMagic, r.boot, r.hold)
	tmp := filepath.Join(r.dir, streamBootFile+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("glamour: stream replay: %w", err)
	}
	_, err = f.WriteString(body)
	err = errors.Join(err, f.Sync(), f.Close())
	if err == nil {
		err = os.Rename(tmp, filepath.Join(r.dir, streamBootFile))
	}
	if err == nil {
		if d, derr := os.Open(r.dir); derr == nil {
			d.Sync() // best effort: not every filesystem syncs directories
			d.Close()
		}
	}
	if err != nil {
		return fmt.Errorf("glamour: stream replay: %w", err)
	}
	return nil
}

// admit records the opening k, whose tag checked out under epoch tagEpoch,
// at epoch now. It reports whether the server may serve it: not held, not
// seen, room in its bucket, and recorded.
func (r *streamReplay) admit(k streamReplayKey, tagEpoch, now int64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for e, b := range r.buckets {
		if e < now-1 {
			if b.f != nil {
				b.f.Close()
			}
			delete(r.buckets, e)
			if r.dir != "" {
				os.Remove(r.bucketPath(e))
			}
		}
	}
	if now < r.hold || tagEpoch < now-1 || tagEpoch > now+1 {
		return false
	}
	b := r.buckets[tagEpoch]
	if b == nil {
		b = &streamBucket{seen: map[streamReplayKey]struct{}{}}
		r.buckets[tagEpoch] = b
	}
	if _, seen := b.seen[k]; seen || len(b.seen) >= r.max {
		return false
	}
	b.seen[k] = struct{}{}
	if r.dir == "" {
		return true
	}
	return r.appendLocked(b, tagEpoch, k) == nil
}

// appendLocked appends k to bucket e's file, creating it with this boot's
// header.
func (r *streamReplay) appendLocked(b *streamBucket, e int64, k streamReplayKey) error {
	if b.f == nil {
		f, err := os.OpenFile(r.bucketPath(e), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		if err != nil {
			return err
		}
		st, err := f.Stat()
		if err == nil && st.Size() == 0 {
			_, err = f.WriteString(streamBucketMagic + r.boot + "\n")
		}
		if err != nil {
			f.Close()
			return err
		}
		b.f = f
	}
	_, err := b.f.Write(k[:])
	return err
}

func (r *streamReplay) closeBuckets() {
	for _, b := range r.buckets {
		if b.f != nil {
			b.f.Close()
			b.f = nil
		}
	}
}

func (r *streamReplay) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closeBuckets()
}
