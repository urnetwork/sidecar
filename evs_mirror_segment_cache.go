//go:build !ios_extension

// The segment retention boundary for a device caching another holder's EVS
// store (DESIGN §11.11, D-EVS-76). It uses the existing sealed mirror. Only
// immutable segments whose caller confirmed holder custody and cleared all
// local write dependencies may be evicted. A new client takes no deletion
// authority from files it happens to find on disk.

package sidecar

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"sync"
)

// Keep the client's pointer typed to the public segment cache wherever the client can open it.
type evsClientSegmentCache = EvsMirrorSegmentCache

// One client's segment cache. Safe for concurrent use. Access order and
// candidates live in memory. Offline pins and outstanding admissions survive
// a restart in the mirror, so a fresh verification cannot release an old hold.
type EvsMirrorSegmentCache struct {
	client *EvsClient
	store  SidecarStore

	trimLock         sync.Mutex
	evictionLock     sync.Mutex
	stateLock        sync.Mutex
	accessSequence   uint64
	segmentKeyUsages map[evsMirrorCacheSegmentKey]evsMirrorCacheUsage
}

// One successful put's claim on a segment. A pending write can persist this
// value and clear the same claim with custody evidence after restart.
type EvsMirrorSegmentAdmission struct {
	NetworkId   Id
	RepoId      Id
	SegmentId   [sha256.Size]byte
	AdmissionId Id
}

// Physical sealed segment bytes still held and those durably taken by a trim.
// Retained bytes can exceed the cap when the remaining data is protected.
type EvsMirrorSegmentCacheUsage struct {
	ByteCount           int64
	EvictedByteCount    int64
	EvictedSegmentCount int
}

// A typed address in the existing mirror. A segment belongs to its own repo.
type evsMirrorCacheSegmentKey struct {
	repoId    Id
	segmentId [sha256.Size]byte
}

// A segment admitted by the cache owner and its most recent successful use.
type evsMirrorCacheUsage struct {
	accessSequence uint64
	cleanRevision  uint64
	clean          bool
	readCount      int
	writeCount     int
}

// One eligible segment and its last use, for a deterministic oldest-first trim.
type evsMirrorCacheCandidate struct {
	key            evsMirrorCacheSegmentKey
	name           string
	accessSequence uint64
	byteCount      int64
}

// The optional segment retention policy for this client's canonical mirror.
// Merely opening it never changes a mirror or grants eviction authority.
func (self *EvsClient) MirrorSegmentCache() (*EvsMirrorSegmentCache, error) {
	store, err := self.args.Store.Directory(evsMirrorDirectory, "")
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.mirrorSegmentCache == nil {
		self.mirrorSegmentCache = &EvsMirrorSegmentCache{
			client: self, store: store, segmentKeyUsages: map[evsMirrorCacheSegmentKey]evsMirrorCacheUsage{},
		}
	}
	return self.mirrorSegmentCache, nil
}

// The offline pin's sealed marker, beside the mirror's object families.
const evsMirrorCachePinName = "cache-pin"

// Durably keeps or releases a repo's offline pin. A full mirror, mount or
// outstanding admission still protects the objects it owns after release.
func (self *EvsMirrorSegmentCache) SetRepoPinned(repoId Id, pinned bool) error {
	mirror, err := self.client.Mirror(repoId)
	if err != nil {
		return err
	}
	mirror.writeLock.Lock()
	defer mirror.writeLock.Unlock()
	if !pinned {
		_, err := removeEvsMirrorCacheFile(mirror.store, evsMirrorCachePinName)
		return err
	}
	return writeEvsMirrorCacheMarker(mirror.store, evsMirrorCachePinName, "")
}

// Writes a content-addressed segment through the sealed mirror. Every successful
// put holds its own admission until its caller confirms custody. A failed put
// leaves any previous admissions intact and withdraws eligibility.
func (self *EvsMirrorSegmentCache) PutSegment(repoId Id, segmentId [sha256.Size]byte, body io.Reader) (EvsMirrorSegmentAdmission, error) {
	if body == nil {
		return EvsMirrorSegmentAdmission{}, fmt.Errorf("%w: a cached segment needs a body", errInvalidSettings)
	}
	mirror, err := self.client.Mirror(repoId)
	if err != nil {
		return EvsMirrorSegmentAdmission{}, err
	}
	key := evsMirrorCacheSegmentKey{repoId: repoId, segmentId: segmentId}
	self.startSegmentUse(key, func(usage *evsMirrorCacheUsage) {
		usage.writeCount++
		usage.clean = false
	})
	admission := EvsMirrorSegmentAdmission{
		NetworkId: self.client.NetworkId(), RepoId: repoId, SegmentId: segmentId, AdmissionId: NewId(),
	}
	err = mirror.putCachedSegment(admission, body)
	self.updateSegmentUse(key, func(usage *evsMirrorCacheUsage) {
		usage.writeCount--
		if err == nil {
			self.accessSequence++
			usage.accessSequence = self.accessSequence
		}
	})
	if err != nil {
		return EvsMirrorSegmentAdmission{}, err
	}
	return admission, nil
}

// Records the durable hold first and serializes the pair with explicit mirror
// removals. A stopped writer leaves any surviving segment protected.
func (self *EvsMirrorStore) putCachedSegment(admission EvsMirrorSegmentAdmission, body io.Reader) error {
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	holdName := admission.holdName()
	err := writeEvsMirrorCacheMarker(self.store, holdName, "")
	if err == nil {
		err = self.putWithLock(EvsMirrorSegmentKey(admission.SegmentId[:]), body, holdName)
	}
	if err != nil {
		_, releaseErr := removeEvsMirrorCacheFile(self.store, holdName)
		return errors.Join(err, releaseErr)
	}
	return nil
}

// Records the caller's proof that the holder committed the segment and the
// admission's local write no longer needs it. True means this exact admission
// was cleared, even if another pending write still protects the segment.
// A clearance for absent bytes or a retired hold grants no eviction authority.
func (self *EvsMirrorSegmentCache) MarkClean(admission EvsMirrorSegmentAdmission) (bool, error) {
	if admission.NetworkId != self.client.NetworkId() || admission.AdmissionId == (Id{}) {
		return false, nil
	}
	mirror, err := self.client.Mirror(admission.RepoId)
	if err != nil {
		return false, err
	}
	mirror.writeLock.Lock()
	defer mirror.writeLock.Unlock()
	cleared, retired, err := takeEvsMirrorCacheHold(mirror.store, admission.holdName())
	if err != nil || !cleared || retired {
		return cleared, err
	}
	exists, err := mirror.Has(EvsMirrorSegmentKey(admission.SegmentId[:]))
	if err != nil || !exists {
		return true, err
	}
	key := evsMirrorCacheSegmentKey{repoId: admission.RepoId, segmentId: admission.SegmentId}
	self.updateSegmentUse(key, func(usage *evsMirrorCacheUsage) {
		if usage.accessSequence == 0 {
			self.accessSequence++
			usage.accessSequence = self.accessSequence
		}
		usage.cleanRevision = mirror.cacheRevision
		usage.clean = true
	})
	return true, nil
}

// Uses one sealed marker per admission, scoped to the digest in its repo.
func (self EvsMirrorSegmentAdmission) holdName() string {
	return evsMirrorCacheHoldPrefix(self.SegmentId) + evsUrlId(self.AdmissionId)
}

// Authenticates the hold's state before clearing it. A retired hold can be
// settled without allowing its proof to apply to bytes reintroduced later.
func takeEvsMirrorCacheHold(store SidecarStore, name string) (bool, bool, error) {
	reader, err := store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	value, readErr := io.ReadAll(io.LimitReader(reader, int64(len(evsMirrorCacheRetiredHold)+1)))
	if err := errors.Join(readErr, reader.Close()); err != nil {
		return false, false, err
	}
	if len(value) != 0 && string(value) != evsMirrorCacheRetiredHold {
		return false, false, ErrSidecarStoreFailed
	}
	if err := store.Remove(name); err != nil {
		return false, false, err
	}
	return true, len(value) != 0, nil
}

// Uses an exact open for a single file, without listing its parent directory.
func evsMirrorCacheFileExists(store SidecarStore, name string) (bool, error) {
	reader, err := store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, reader.Close()
}

// Removes an exact file if it exists. An absent marker is already released.
func removeEvsMirrorCacheFile(store SidecarStore, name string) (bool, error) {
	exists, err := evsMirrorCacheFileExists(store, name)
	if err != nil || !exists {
		return false, err
	}
	if err := store.Remove(name); err != nil {
		return false, err
	}
	return true, nil
}

// Streams an authenticated local segment. Only a successful complete read
// refreshes recency, and reading an existing segment does not mark it clean.
func (self *EvsMirrorSegmentCache) ReadSegment(repoId Id, segmentId [sha256.Size]byte, out io.Writer) error {
	if out == nil {
		return fmt.Errorf("%w: a cached segment read needs a destination", errInvalidSettings)
	}
	mirror, err := self.client.Mirror(repoId)
	if err != nil {
		return err
	}
	key := evsMirrorCacheSegmentKey{repoId: repoId, segmentId: segmentId}
	self.startSegmentUse(key, func(usage *evsMirrorCacheUsage) { usage.readCount++ })
	read := false
	defer func() {
		self.updateSegmentUse(key, func(usage *evsMirrorCacheUsage) {
			usage.readCount--
			if read && usage.accessSequence != 0 {
				self.accessSequence++
				usage.accessSequence = self.accessSequence
			}
		})
	}()
	reader, err := mirror.Open(EvsMirrorSegmentKey(segmentId[:]))
	if err != nil {
		return err
	}
	_, readErr := io.Copy(out, reader)
	closeErr := reader.Close()
	if readErr != nil {
		return readErr
	}
	if closeErr != nil {
		return closeErr
	}
	read = true
	return nil
}

// Starts a read or put after any already-committed eviction decision finishes.
// Callers stream with neither this lock nor the cache state lock held.
func (self *EvsMirrorSegmentCache) startSegmentUse(key evsMirrorCacheSegmentKey, update func(*evsMirrorCacheUsage)) {
	self.evictionLock.Lock()
	defer self.evictionLock.Unlock()
	self.updateSegmentUse(key, update)
}

// Updates one segment's metadata without calling storage or a caller's stream.
func (self *EvsMirrorSegmentCache) updateSegmentUse(key evsMirrorCacheSegmentKey, update func(*evsMirrorCacheUsage)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	usage := self.segmentKeyUsages[key]
	update(&usage)
	if !usage.clean && usage.readCount == 0 && usage.writeCount == 0 && usage.accessSequence == 0 {
		delete(self.segmentKeyUsages, key)
	} else {
		self.segmentKeyUsages[key] = usage
	}
}

// The access order and proof revision of an idle candidate whose custody was
// verified on this client. Eviction still checks the durable holds.
func (self *EvsMirrorSegmentCache) evictionState(key evsMirrorCacheSegmentKey) (uint64, uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	usage := self.segmentKeyUsages[key]
	if !usage.clean || usage.readCount != 0 || usage.writeCount != 0 {
		return 0, 0
	}
	return usage.accessSequence, usage.cleanRevision
}

// Applies an explicit segment byte cap across this client's mirrors. A zero
// cap measures usage without evicting. ByteCount is the final sealed file
// listing's total. Concurrent writes and protected data can leave it above
// the cap. A retry scans the files again under the same eligibility rules.
func (self *EvsMirrorSegmentCache) Trim(maxByteCount int64) (EvsMirrorSegmentCacheUsage, error) {
	var usage EvsMirrorSegmentCacheUsage
	if maxByteCount < 0 {
		return usage, fmt.Errorf("%w: a mirror cache cap cannot be negative", errInvalidSettings)
	}
	self.trimLock.Lock()
	defer self.trimLock.Unlock()
	byteCount, candidates, err := self.measureSegments(maxByteCount > 0)
	if err != nil {
		return usage, err
	}
	usage.ByteCount = byteCount
	if maxByteCount == 0 || usage.ByteCount <= maxByteCount {
		return usage, nil
	}
	slices.SortFunc(candidates, func(first, second evsMirrorCacheCandidate) int {
		if order := cmp.Compare(first.accessSequence, second.accessSequence); order != 0 {
			return order
		}
		return cmp.Compare(first.name, second.name)
	})
	for _, candidate := range candidates {
		if usage.ByteCount <= maxByteCount {
			break
		}
		removed, err := self.evictSegment(candidate)
		if err != nil {
			return usage, err
		}
		if removed {
			usage.ByteCount -= candidate.byteCount
			usage.EvictedByteCount += candidate.byteCount
			usage.EvictedSegmentCount++
		}
	}
	usage.ByteCount, _, err = self.measureSegments(false)
	return usage, err
}

// Measures the sealed file lengths in the canonical mirror segment family.
func (self *EvsMirrorSegmentCache) measureSegments(collectCandidates bool) (int64, []evsMirrorCacheCandidate, error) {
	entries, err := self.store.List("")
	if err != nil {
		return 0, nil, err
	}
	var byteCount int64
	var candidates []evsMirrorCacheCandidate
	for _, entry := range entries {
		key, ok := parseEvsMirrorCacheSegmentKey(entry.Name)
		if !ok {
			continue
		}
		if entry.ByteCount <= 0 || math.MaxInt64-byteCount < entry.ByteCount {
			return 0, nil, ErrSidecarStoreFailed
		}
		byteCount += entry.ByteCount
		if collectCandidates {
			if accessSequence, _ := self.evictionState(key); accessSequence != 0 {
				candidates = append(candidates, evsMirrorCacheCandidate{
					key: key, name: entry.Name, accessSequence: accessSequence, byteCount: entry.ByteCount,
				})
			}
		}
	}
	return byteCount, candidates, nil
}

// Checks the selected entry again under the removal lock, since new reads or
// admissions can supersede the scan. A busy repo remains eligible for a later
// trim while its current writer completes.
func (self *EvsMirrorSegmentCache) evictSegment(candidate evsMirrorCacheCandidate) (bool, error) {
	mirror, err := self.client.Mirror(candidate.key.repoId)
	if err != nil {
		return false, err
	}
	if !mirror.writeLock.TryLock() {
		return false, nil
	}
	defer mirror.writeLock.Unlock()
	self.evictionLock.Lock()
	defer self.evictionLock.Unlock()
	accessSequence, cleanRevision := self.evictionState(candidate.key)
	if accessSequence != candidate.accessSequence || cleanRevision != mirror.cacheRevision {
		return false, nil
	}
	removed, err := mirror.evictCachedSegmentWithLock(candidate.key.segmentId)
	if err == nil && removed {
		self.updateSegmentUse(candidate.key, func(usage *evsMirrorCacheUsage) { *usage = evsMirrorCacheUsage{} })
	}
	return removed, err
}

// The canonical segment's repo and digest. Other mirror families are outside
// segment pressure, including signed statements, ref records and slot copies.
func parseEvsMirrorCacheSegmentKey(name string) (evsMirrorCacheSegmentKey, bool) {
	repoName, objectName, found := strings.Cut(name, "/")
	if !found || !strings.HasPrefix(objectName, string(EvsMirrorSegments)+"/") {
		return evsMirrorCacheSegmentKey{}, false
	}
	key, err := ParseEvsMirrorName(objectName)
	if err != nil || key.Family != EvsMirrorSegments {
		return evsMirrorCacheSegmentKey{}, false
	}
	repoBytes, err := hex.DecodeString(repoName)
	if err != nil || len(repoBytes) != len(Id{}) || hex.EncodeToString(repoBytes) != repoName {
		return evsMirrorCacheSegmentKey{}, false
	}
	return evsMirrorCacheSegmentKey{repoId: Id(repoBytes), segmentId: [sha256.Size]byte(key.ObjectId)}, true
}

// Protects the repo as soon as a full mirror or mount can begin its first read.
func (self *EvsMirrorStore) protectContents() {
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	self.keepContents = true
}

// Makes this a full mirror's store for good (EvsMirror).
func (self *EvsMirrorStore) keepFull() {
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	self.full = true
}

// Whether this is a full mirror's store: one an EvsMirror opened, or one that holds a ref, which is all a re-seed walks
// (evs_reseed.go). Every other store is a partial mirror, whose versions no re-seed sends.
func (self *EvsMirrorStore) isFullWithLock() (bool, error) {
	if self.full {
		return true, nil
	}
	refs, err := self.store.List(evsMirrorRefDirectory + "/")
	return len(refs) != 0, err
}

// A queued write holds a segment that a drop takes from a full mirror, so the drop waits for the write.
var ErrEvsMirrorSegmentQueued = errors.New("evs: a queued write holds a segment the drop takes")

// Takes away an object an executed drop's listed versions alone name, false where a queued write holds the segment. In
// a full mirror, which evicts nothing, that is ErrEvsMirrorSegmentQueued, and the drop is applied again at a later
// sync. The caller proved the drop over every version the store holds.
func (self *EvsMirrorStore) RemoveDropped(key EvsMirrorKey) (bool, error) {
	name, err := key.Name()
	if err != nil {
		return false, err
	}
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	if key.Family == EvsMirrorSegments {
		holds, err := self.store.List(evsMirrorCacheHoldPrefix([sha256.Size]byte(key.ObjectId)))
		if err != nil {
			return false, err
		}
		if len(holds) != 0 {
			full, err := self.isFullWithLock()
			if err == nil && full {
				err = ErrEvsMirrorSegmentQueued
			}
			return false, err
		}
		self.cacheRevision++
	}
	return true, self.store.Remove(name)
}

// Rechecks disk ownership before evicting an idle candidate. A full mirror,
// offline pin or an outstanding write's hold protects it across restarts.
func (self *EvsMirrorStore) evictCachedSegmentWithLock(segmentId [sha256.Size]byte) (bool, error) {
	if self.keepContents {
		return false, nil
	}
	full, err := self.isFullWithLock()
	if err != nil || full {
		return false, err
	}
	pinned, err := evsMirrorCacheFileExists(self.store, evsMirrorCachePinName)
	if err != nil || pinned {
		return false, err
	}
	holds, err := self.store.List(evsMirrorCacheHoldPrefix(segmentId))
	if err != nil || len(holds) != 0 {
		return false, err
	}
	name, err := EvsMirrorSegmentKey(segmentId[:]).Name()
	if err != nil {
		return false, err
	}
	return removeEvsMirrorCacheFile(self.store, name)
}
