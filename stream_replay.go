package glamour

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// streamReplayKey identifies an opening in the replay cache: the first
// 16 bytes of SHA-256 over the bytes its tag covers (streamFingerprint).
type streamReplayKey [16]byte

const (
	streamBootFile      = "boot"
	streamLockFile      = "lock"
	streamBucketPrefix  = "replay-"
	streamBootReserve   = "reserve-boot"
	streamAppendReserve = "reserve-append"
	streamBootMagic     = "glamour-stream-boot v5"
	streamRunning       = "running"
	streamClean         = "clean"
	streamBucketMagic   = "glamour-stream-replay v5 "
	// streamRecord is a bucket record: the key, then its CRC-32C, so a
	// torn or misaligned record is caught rather than read as a key.
	streamRecord = 16 + 4
)

var streamCRC = crc32.MakeTable(crc32.Castagnoli)

// streamReserveSize is each reserve file's size: room for a few boot
// writes, or a few bucket creations and appends, at a block or more each,
// once the volume is full. Tests shrink it.
var streamReserveSize int64 = 64 << 10

// streamSpace, in tests, fails a write of n bytes to dir as a full volume
// would.
var streamSpace = func(dir string, n int64) error { return nil }

// streamReserve is room on the volume held by a file for one kind of
// write, so a full volume can't stop it.
type streamReserve struct {
	name string
	held bool      // the file is in place
	try  time.Time // the last failed attempt to put it back
}

// streamUnitsID names what the cache's epochs and entries mean: the
// epoch's length, which numbers the epochs, and the tag's key, by an ID
// derived from it, never the key itself. State written under another
// units ID means nothing now. The bucket size, replay_per_epoch, is kept
// beside it: it decides only what a bucket holds, not what its epoch
// means.
func streamUnitsID(epochS int64, tagKey []byte) string {
	m := hmac.New(sha256.New, tagKey)
	m.Write([]byte("glamour/stream/units-id"))
	h := sha256.New()
	fmt.Fprintf(h, "epoch_s=%d\n", epochS)
	h.Write(m.Sum(nil))
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func streamRecordOf(k streamReplayKey) [streamRecord]byte {
	var rec [streamRecord]byte
	copy(rec[:], k[:])
	binary.BigEndian.PutUint32(rec[16:], crc32.Checksum(k[:], streamCRC))
	return rec
}

// streamBootRetry is how long a server whose boot file failed to update
// waits before trying again: until then it splices at once, rather than
// have every Accept wait on a failing disk.
const streamBootRetry = 5 * time.Second

// errStreamNoBootReserve: the boot reserve is spent and can't come back,
// so an append would take the boot file's room.
var errStreamNoBootReserve = errors.New("glamour: stream replay: no room for the boot reserve")

// errStreamStateInUse: another StreamServer holds the state directory.
var errStreamStateInUse = errors.New("glamour: the stream state directory is in use by another server")

// streamReplay is the server's replay cache (§18.6): a bucket per epoch,
// keyed by the epoch the tag checked out under. A tag for epoch k checks
// out while the server is in k-1, k or k+1.
//
// The cache also keeps a high-water epoch, the latest the clock has shown.
// A tag for an epoch below high-water - 1 is never served, so buckets
// below it are dropped, and while the clock reads below high-water - 1,
// after stepping back, nothing is served: a bucket dropped when the clock
// was ahead would otherwise let its openings be served again.
//
// With a directory, each bucket is a file, its first line the host's boot
// ID, and every opening with a valid tag is appended to it, whether or not
// it is served, and before the server answers. A boot file, written and
// synced before any bucket is removed, holds the boot ID of the run that
// wrote the buckets, the epoch serving resumes at, and the high-water
// epoch. When the boot file is missing or unreadable, or names another
// boot, or the host's boot ID can't be read, or any bucket can't, the
// buckets may have lost writes, so the server serves nothing until no tag
// it might have accepted before can still check out: after starting in
// epoch E, a tag for E+1 is valid through E+2, so serving resumes at E+3.
// Without a directory nothing persists, and every start holds so.
type streamReplay struct {
	dir  string
	boot string
	id   string // streamUnitsID
	max  int    // replay_per_epoch
	lock io.Closer
	logf func(format string, args ...any)

	mu      sync.Mutex
	buckets map[int64]*streamBucket
	hold    int64 // the epoch serving resumes at
	high    int64 // the latest epoch seen
	dirty   bool  // high moved and the boot file doesn't have it yet
	closed  bool
	state   string // the run state the boot file records: running, or clean at Close

	// poisoned are epochs whose bucket a failed append may have left
	// missing an opening or holding a torn record: no opening with a tag
	// for one is served until it retires. They are kept in the boot file.
	poisoned map[int64]bool
	// unsynced are epochs whose bucket was renamed into place but whose
	// directory sync failed: the bucket isn't used until a sync succeeds.
	unsynced map[int64]bool

	lastTry time.Time // the last write of the boot file that failed
	retry   time.Duration
	// Two reserves, so neither kind of write can take the other's room:
	// bootRes is spent only by a failed boot write, appendRes only by a
	// failed append.
	bootRes, appendRes streamReserve
	clock              func() time.Time
	bootFault          func() error                        // tests: fails writeBoot
	appendFault        func(f *os.File, rec []byte) error  // tests: writes rec, or fails partway
	headFault          func(f *os.File, head []byte) error // tests: writes a new bucket's header, or fails partway
}

type streamBucket struct {
	seen map[streamReplayKey]struct{}
	f    *os.File // opened on the first append
	size int64    // f's length: a failed append is cut back to it
}

// openStreamReplay loads dir's buckets at epoch now, holding dir
// exclusively until close. bootErr is the error reading the host's boot
// ID, if any: without it, a reboot can't be ruled out.
// id is the streamUnitsID the state must match, and logf, if not nil,
// says why a start holds.
func openStreamReplay(dir, boot string, bootErr error, perEpoch int, now int64, id string, logf func(string, ...any)) (*streamReplay, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if bootErr == nil && boot == "" {
		// An empty ID would match any boot that also gave none: it is no ID.
		bootErr = errors.New("glamour: the host's boot ID is empty")
	}
	r := &streamReplay{dir: dir, boot: boot, id: id, max: perEpoch, logf: logf, buckets: map[int64]*streamBucket{}, poisoned: map[int64]bool{}, unsynced: map[int64]bool{}, high: now, retry: streamBootRetry, clock: time.Now, state: streamRunning}
	if dir == "" {
		r.hold = now + 3
		return r, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("glamour: stream replay dir: %w", err)
	}
	lock, err := lockStreamState(filepath.Join(dir, streamLockFile))
	if err != nil {
		return nil, err
	}
	r.lock = lock
	r.bootRes.name, r.appendRes.name = streamBootReserve, streamAppendReserve
	for _, res := range []*streamReserve{&r.bootRes, &r.appendRes} {
		if err := r.makeReserve(res); err != nil {
			r.logf("glamour: stream state directory %s has no room for its reserve %s: %v", r.dir, res.name, err)
		}
	}
	if err := r.open(bootErr, now); err != nil {
		r.dirty = true // not a clean run: close mustn't say it was
		r.close()
		return nil, err
	}
	return r, nil
}

func (r *streamReplay) open(bootErr error, now int64) error {
	trusted, hold, high, poisoned := r.load(bootErr, now)
	// A directory that can't be listed hides the epochs its buckets
	// record, so the start fails rather than guess.
	files, err := r.scanBuckets()
	if err != nil {
		return err
	}
	// A directory that can't be written can't record what this run
	// serves, nor, on a failure, that it couldn't.
	if trusted && streamProbeDir(r.dir) != nil {
		r.logf("glamour: stream state directory %s fails a write; holding until epoch %d", r.dir, max(high, now)+3)
		trusted = false
	}
	if !trusted {
		// The last run may have moved past the high-water epoch the boot
		// file has, if writing it failed, or the boot file may be gone: a
		// bucket or poison names an epoch it reached. Hold from the latest,
		// before any bucket goes, or the openings in those buckets check out
		// again once the clock does. Only epochs in this server's units
		// count, by each bucket's own name: a matching boot file vouches
		// only for its own epochs, and a bucket an interrupted start under
		// other units left could hold the server for centuries. A bucket
		// whose creation didn't finish counts: its name records the epoch.
		for _, f := range files {
			if f.mine {
				high = max(high, f.epoch)
			}
		}
		for _, e := range poisoned {
			high = max(high, e)
		}
	}
	r.high = max(high, now)
	if trusted {
		r.hold = min(hold, r.high+3)
		for _, e := range poisoned {
			r.poisoned[e] = true
		}
	} else {
		r.hold = max(hold, r.high+3)
		r.closeBuckets()
		r.buckets = map[int64]*streamBucket{}
	}
	// The hold is durable before any bucket goes, so a start that dies
	// here still holds the next time.
	if err := r.writeBootIdle(); err != nil {
		return err
	}
	// Untrusted, none is complete, and none matters once the hold ends,
	// since each holds tags that expire by then. Trusted, a bucket under
	// other units, or one whose creation didn't finish, holds nothing.
	for _, f := range files {
		if !trusted || !f.mine || f.tmp || f.epoch < r.high-1 {
			if err := os.Remove(filepath.Join(r.dir, f.name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("glamour: stream replay: %w", err)
			}
		}
	}
	return nil
}

// load reads the boot file and the live buckets. trusted is false when a
// bucket may be missing writes. hold, high and poisoned are the boot
// file's when it was written in this server's units, whether or not the
// rest can be trusted. A poisoned epoch's bucket isn't read: no opening
// for it is served anyway.
func (r *streamReplay) load(bootErr error, now int64) (trusted bool, hold, high int64, poisoned []int64) {
	b, err := os.ReadFile(filepath.Join(r.dir, streamBootFile))
	if err != nil {
		return false, 0, now, nil // a first start, a wiped directory, or a lost file
	}
	lines := strings.Split(string(b), "\n")
	if len(lines) != 9 || lines[0] != streamBootMagic || lines[8] != "" {
		r.logf("glamour: stream state in %s unreadable; holding until epoch %d", r.dir, now+3)
		return false, 0, now, nil
	}
	if lines[5] != r.id {
		// The epochs were numbered, or the tags keyed, otherwise: the
		// stored epochs mean nothing now.
		r.logf("glamour: stream state in %s was written for another epoch_s or key; holding until epoch %d", r.dir, now+3)
		return false, 0, now, nil
	}
	hold, err1 := strconv.ParseInt(lines[2], 10, 64)
	high, err2 := strconv.ParseInt(lines[3], 10, 64)
	if err1 != nil || err2 != nil {
		return false, 0, now, nil
	}
	if lines[4] != "" {
		for _, f := range strings.Split(lines[4], ",") {
			e, err := strconv.ParseInt(f, 10, 64)
			if err != nil {
				return false, 0, now, nil
			}
			poisoned = append(poisoned, e)
		}
	}
	if lines[6] != strconv.Itoa(r.max) {
		// The epochs still mean what they did, so the high-water epoch
		// stands, but a bucket's contents don't: one that was full may
		// have spliced an opening the new size would serve.
		r.logf("glamour: stream state in %s was written for another replay_per_epoch; holding until epoch %d", r.dir, max(high, now)+3)
		return false, hold, high, poisoned
	}
	if bootErr != nil || lines[1] != r.boot {
		r.logf("glamour: stream state in %s from another boot; holding until epoch %d", r.dir, max(high, now)+3)
		return false, hold, high, poisoned
	}
	if lines[7] != streamClean {
		r.logf("glamour: stream server in %s didn't shut down cleanly; holding until epoch %d", r.dir, max(high, now)+3)
		return false, hold, high, poisoned
	}
	live := max(high, now) - 1
	files, err := r.scanBuckets()
	if err != nil {
		return false, hold, high, poisoned
	}
	for _, f := range files {
		if f.mine && f.epoch >= live && !slices.Contains(poisoned, f.epoch) && (f.tmp || !r.loadBucket(f.epoch)) {
			return false, hold, high, poisoned
		}
	}
	return true, hold, high, poisoned
}

// bucketPath is bucket e's file: its name carries the units ID as well as
// the epoch, so the epoch reads right with no header and no boot file.
func (r *streamReplay) bucketPath(e int64) string {
	return filepath.Join(r.dir, streamBucketPrefix+r.id+"-"+strconv.FormatInt(e, 10))
}

// streamBucketFile is a bucket file found in the state directory.
type streamBucketFile struct {
	name  string
	epoch int64
	mine  bool // named in this server's units
	tmp   bool // a bucket whose creation didn't finish
}

// streamReadDir lists the state directory; tests fail it.
var streamReadDir = os.ReadDir

// scanBuckets lists the bucket files in the directory. A file under the
// bucket prefix whose name doesn't parse fails the scan: the epoch it may
// record can be neither trusted nor ignored.
func (r *streamReplay) scanBuckets() ([]streamBucketFile, error) {
	ents, err := streamReadDir(r.dir)
	if err != nil {
		return nil, fmt.Errorf("glamour: stream replay: listing %s: %w", r.dir, err)
	}
	var out []streamBucketFile
	for _, ent := range ents {
		rest, ok := strings.CutPrefix(ent.Name(), streamBucketPrefix)
		if !ok {
			continue
		}
		f := streamBucketFile{name: ent.Name()}
		rest, f.tmp = strings.CutSuffix(rest, ".tmp")
		units, num, ok := strings.Cut(rest, "-")
		e, err := strconv.ParseInt(num, 10, 64)
		if !ok || units == "" || err != nil {
			return nil, fmt.Errorf("glamour: stream replay: %s in %s isn't a bucket file; remove it once no tag it may record can check out", ent.Name(), r.dir)
		}
		f.epoch, f.mine = e, units == r.id
		out = append(out, f)
	}
	return out, nil
}

// bucketHead is a bucket file's first line: the units ID, the bucket size
// it was filled under, and the boot ID.
func (r *streamReplay) bucketHead() string {
	return streamBucketMagic + r.id + " " + strconv.Itoa(r.max) + " " + r.boot + "\n"
}

// loadBucket reads bucket e. It reports false if the file isn't one this
// boot wrote whole, every record intact.
func (r *streamReplay) loadBucket(e int64) bool {
	b, err := os.ReadFile(r.bucketPath(e))
	if err != nil {
		return false
	}
	head := r.bucketHead()
	body, ok := bytes.CutPrefix(b, []byte(head))
	if !ok || len(body)%streamRecord != 0 || len(body)/streamRecord > r.max {
		return false
	}
	bk := &streamBucket{seen: make(map[streamReplayKey]struct{}, len(body)/streamRecord)}
	for i := 0; i < len(body); i += streamRecord {
		k := streamReplayKey(body[i : i+16])
		if streamRecordOf(k) != [streamRecord]byte(body[i:i+streamRecord]) {
			return false
		}
		bk.seen[k] = struct{}{}
	}
	r.buckets[e] = bk
	return true
}

// writeBoot records this boot's ID, the hold and the high-water epoch,
// durably, so a later start can tell a process restart from a reboot, and
// a clock that stepped back from one that didn't. When the write fails, as
// on a full volume, it frees the boot reserve and tries once more: until
// the boot file lands no bucket retires, so nothing else would free room.
func (r *streamReplay) writeBoot() error {
	err := r.writeBootFile()
	if err == nil || !r.freeReserve(&r.bootRes) {
		return err
	}
	return r.writeBootFile()
}

// writeBootIdle is writeBoot where no append can run, at the start and in
// Close: when the boot reserve is gone or not enough, the append reserve
// may give its room too, or a full volume would fail every restart. While
// serving, only writeBoot runs, so an append's room stays its own.
func (r *streamReplay) writeBootIdle() error {
	err := r.writeBoot()
	if err == nil || !r.freeReserve(&r.appendRes) {
		return err
	}
	return r.writeBootFile()
}

// freeReserve deletes res's file, reporting whether it freed it.
func (r *streamReplay) freeReserve(res *streamReserve) bool {
	if !res.held {
		return false
	}
	res.held, res.try = false, time.Time{} // the next restore tries at once
	if err := os.Remove(filepath.Join(r.dir, res.name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	streamSyncDir(r.dir) // commits the removal, so its room can be had; a failure shows in the write after
	return true
}

// restoreReserve puts a spent reserve back, at most once per retry
// interval while that fails, leaving it absent meanwhile.
func (r *streamReplay) restoreReserve(res *streamReserve) {
	if res.held || (!res.try.IsZero() && r.clock().Sub(res.try) < r.retry) {
		return
	}
	if r.makeReserve(res) == nil {
		res.try = time.Time{}
	} else {
		res.try = r.clock()
	}
}

// makeReserve puts res's file in place. One a past run left whole is kept.
func (r *streamReplay) makeReserve(res *streamReserve) error {
	path := filepath.Join(r.dir, res.name)
	if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() && st.Size() == streamReserveSize {
		res.held = true
		return nil
	}
	if err := streamSpace(r.dir, streamReserveSize); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(make([]byte, streamReserveSize))
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		os.Remove(path)
		return err
	}
	res.held = true
	return nil
}

func (r *streamReplay) writeBootFile() error {
	if r.bootFault != nil {
		if err := r.bootFault(); err != nil {
			return err
		}
	}
	var poisoned []string
	for e := range r.poisoned {
		poisoned = append(poisoned, strconv.FormatInt(e, 10))
	}
	slices.Sort(poisoned)
	body := fmt.Sprintf("%s\n%s\n%d\n%d\n%s\n%s\n%d\n%s\n", streamBootMagic, r.boot, r.hold, r.high, strings.Join(poisoned, ","), r.id, r.max, r.state)
	if err := streamSpace(r.dir, int64(len(body))); err != nil {
		return fmt.Errorf("glamour: stream replay: %w", err)
	}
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
		err = streamSyncDir(r.dir)
	}
	if err != nil {
		return fmt.Errorf("glamour: stream replay: %w", err)
	}
	return nil
}

// probeDir checks dir takes a write: it creates, writes, syncs and
// removes a file.
var streamProbeDir = probeDir

func probeDir(dir string) error {
	path := filepath.Join(dir, "probe.tmp")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString("glamour")
	err = errors.Join(err, f.Sync(), f.Close())
	return errors.Join(err, os.Remove(path))
}

// syncDir makes a rename in dir durable, so the old boot file, with an
// older high-water epoch, can't come back after a reboot. Windows can't
// fsync a directory, and NTFS journals the rename, so there it is skipped.
var streamSyncDir = syncDir

func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// admit records the opening k, whose tag checked out under epoch tagEpoch,
// at epoch now, when its bucket has room and it is new, held or not. It
// reports whether the server may serve it: recorded, and neither held nor
// behind the high-water epoch.
func (r *streamReplay) admit(k streamReplayKey, tagEpoch, now int64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	if now > r.high {
		r.high, r.dirty = now, r.dir != ""
	}
	r.flushBoot()
	retired, appended := false, false
	// Reserves go back only after this opening's append, so restoring one
	// never takes the room that append needs.
	defer func() { r.restoreReserves(retired, appended) }()
	// Buckets go only once the boot file holds the high-water epoch that
	// retires them: a restart would otherwise trust the older one, and the
	// missing buckets with it.
	for e, b := range r.buckets {
		if e < r.high-1 && !r.dirty {
			if b.f != nil {
				b.f.Close()
			}
			delete(r.buckets, e)
			delete(r.unsynced, e)
			retired = true
			r.bootRes.try = time.Time{} // the room it frees may let the reserve back
			if r.dir != "" {
				os.Remove(r.bucketPath(e))
			}
		}
	}
	for e := range r.poisoned {
		if e < r.high-1 && !r.dirty {
			delete(r.poisoned, e)
			retired = true
			r.bootRes.try = time.Time{}
			os.Remove(r.bucketPath(e))
			os.Remove(r.bucketPath(e) + ".tmp")
		}
	}
	if tagEpoch < now-1 || tagEpoch > now+1 || tagEpoch < r.high-1 || r.poisoned[tagEpoch] {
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
		return !r.dirty && now >= r.hold && now >= r.high-1
	}
	// No append may take the boot reserve's room. A boot write that spent
	// it replaced the boot file by rename, freeing the old copy, so the
	// room is nearly all there: take it back now, before the append. While
	// it can't come back, the volume is full, and the opening is spliced
	// and its epoch poisoned as for a failed append.
	r.restoreReserve(&r.bootRes)
	clean, err := false, errStreamNoBootReserve
	if r.bootRes.held {
		clean, err = r.appendLocked(b, tagEpoch, k)
	}
	if err != nil && clean && r.freeReserve(&r.appendRes) {
		// The volume may be full: try once more in the append reserve's
		// room, never the boot reserve's, rather than poison an epoch,
		// maybe every epoch.
		_, err = r.appendLocked(b, tagEpoch, k)
	}
	if err != nil {
		// The file may now lack this opening, or hold a torn record: stop
		// using it, and record durably that its epoch is never served.
		if b.f != nil {
			b.f.Close()
			b.f = nil
		}
		r.poisoned[tagEpoch] = true
		r.dirty, r.lastTry = true, time.Time{}
		// If the poison can't be written, the boot file still says running,
		// and Close won't say clean while it is unwritten, so the next start
		// holds, from the high-water epoch the file keeps.
		r.flushBoot()
		return false
	}
	appended = true
	return !r.dirty && now >= r.hold && now >= r.high-1
}

// restoreReserves puts spent reserves back after an admit: the boot
// reserve once the boot file is current and the expired buckets have
// gone, the append reserve after an append lands or buckets retire.
func (r *streamReplay) restoreReserves(retired, appended bool) {
	if r.dir == "" {
		return
	}
	if !r.dirty {
		r.restoreReserve(&r.bootRes)
	}
	if appended || retired {
		r.restoreReserve(&r.appendRes)
	}
}

// flushBoot writes the boot file when it is behind, at most once per
// retry interval while writes fail.
func (r *streamReplay) flushBoot() {
	if r.dirty && (r.lastTry.IsZero() || r.clock().Sub(r.lastTry) >= r.retry) {
		if r.writeBoot() == nil {
			r.dirty, r.lastTry = false, time.Time{}
		} else {
			r.lastTry = r.clock()
		}
	}
}

// appendLocked appends k to bucket e's file, creating it with this boot's
// header. clean reports that a failure left the file as it was, so the
// append can be tried again.
func (r *streamReplay) appendLocked(b *streamBucket, e int64, k streamReplayKey) (clean bool, err error) {
	if b.f == nil {
		f, err := r.openBucket(e)
		if err != nil {
			return true, err
		}
		st, err := f.Stat()
		if err != nil {
			f.Close()
			return true, err
		}
		b.f, b.size = f, st.Size()
	}
	rec := streamRecordOf(k)
	if err := streamSpace(r.dir, streamRecord); err != nil {
		return true, err
	}
	if r.appendFault != nil {
		err = r.appendFault(b.f, rec[:])
	} else {
		_, err = b.f.Write(rec[:])
	}
	if err != nil {
		return b.f.Truncate(b.size) == nil, err
	}
	b.size += streamRecord
	return true, nil
}

// openBucket opens bucket e's file to append to. A new one appears whole,
// header and all, or not at all: the header goes into a temporary file,
// synced, then renamed into place and the directory synced. A temporary
// file left by a failure stays until its epoch retires: its name records
// the epoch the run reached.
func (r *streamReplay) openBucket(e int64) (*os.File, error) {
	path := r.bucketPath(e)
	if r.unsynced[e] {
		// The rename may not be durable: sync again before using it.
		if err := streamSyncDir(r.dir); err != nil {
			return nil, err
		}
		delete(r.unsynced, e)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if !errors.Is(err, fs.ErrNotExist) {
		return f, err
	}
	head := []byte(r.bucketHead())
	if err := streamSpace(r.dir, int64(len(head))); err != nil {
		return nil, err
	}
	tmp := path + ".tmp"
	t, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	if r.headFault != nil {
		err = r.headFault(t, head)
	} else {
		_, err = t.Write(head)
	}
	err = errors.Join(err, t.Sync(), t.Close())
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		return nil, err
	}
	if err := streamSyncDir(r.dir); err != nil {
		r.unsynced[e] = true
		return nil, err
	}
	return os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
}

func (r *streamReplay) closeBuckets() {
	for _, b := range r.buckets {
		if b.f != nil {
			b.f.Close()
			b.f = nil
		}
	}
}

// close releases the buckets' files and the directory. When every state
// write of the run landed, it records a clean shutdown, so the next start
// needn't hold; otherwise the boot file still says running, or is gone.
func (r *streamReplay) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dir != "" && !r.closed && !r.dirty && r.lock != nil {
		r.state = streamClean
		r.writeBootIdle() // a failure leaves running: the next start holds
	}
	r.closeBuckets()
	r.closed = true
	if r.lock != nil {
		r.lock.Close()
		r.lock = nil
	}
}
