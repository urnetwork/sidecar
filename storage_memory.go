//go:build !sidecar_http && !sidecar_page && !ios_extension

// A Community holder's soft state in process (§11.13.1's memory row, D-EVS-72; owner decision 816): the
// ServiceHost.Redis of a held store, wherever hosted evs and gkm use Redis: leases, the push sequence, hints'
// versions, the verified head cache, drop hints, the {acl_}e window, gkm's acks and the counts behind §11.10's caps,
// §11.12's read receipts and §7.9's {acl_}q. It keeps host_redis.go's contract as production's cluster does, so the
// engines run one code path over both (owner decision 816's answer 2) and sidecartest's redissuite passes on it
// unchanged:
//
//   - strings, hashes with a ttl per field, and streams with consumer groups, every ttl on the injected Clock;
//   - a call whose keys share no hash tag gets CROSSSLOT, as a cluster of three masters answers, so what passes here
//     passes there (§22.4's rule at run time);
//   - a script runs its Go twin (host_redis.go's RedisTwin) under the memory's lock, atomic as a script is on its
//     slot, reaching only the keys it declares; evs's twins are registered at construction, and a script with none
//     fails (storage_memory_script.go);
//   - keyspace events fire on one subscriber goroutine for production's classes only, K, g, $, s and x, so SET,
//     INCR, DEL, EXPIRE and an expiry notify and HSET and XADD do not (D-PROTO-12), a hash losing its last field
//     firing the DEL it became (storage_memory_events.go).
//
// What hosted Redis does not do:
//
//   - it holds MemoryByteCount at most (Storage.MemoryByteCount, §5.4), counting each key's and element's bytes with
//     their bookkeeping, and past it evicts, least recently used first, the verified caches the store rebuilds from
//     its objects, the head cache {evsh_} and the log's read cache {acl_}e (FirstEvictedKeyPatterns), then any other
//     key but the push sequence (KeptKeyPatterns); an eviction fires no event, as Redis's evicted class is off in
//     production; with only kept keys left over the bound, a write that could grow the memory is refused with
//     ErrStorageMemoryFull, as Redis refuses one past maxmemory, which its caller reads as Redis not answering;
//   - it keeps the push sequence above every value it handed out before, across a restart and a clock set back, by a
//     ceiling kept durable in the store (StorageSequenceCeiling; §11.10's closing paragraph).
//
// Everything else is lost at a restart, as Redis's soft state may be, and rebuilt as after a loss. Its expiries sit in
// one heap behind one timer on the clock, so a held store's many ttls cost no timer each. Safe for concurrent use.

package sidecar

import (
	"container/heap"
	"container/list"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"sync"
	"time"
)

var (
	// A call that could grow the memory while it is past MemoryByteCount with nothing left to evict, as Redis refuses
	// a write past maxmemory. Its caller reads it as Redis not answering.
	ErrStorageMemoryFull = errors.New("OOM command not allowed when used memory > 'maxmemory'")
	// A call after Close.
	ErrStorageMemoryClosed = errors.New("storage memory closed")
)

// The push sequence's durable ceiling (§11.10's closing paragraph): the store's sequence control file beside its
// format file (storage-plan-store-layout-files, QD-1574), which the local backend keeps and the storage service hands
// NewStorageMemory. Every value the push sequence hands out is below the ceiling last written, so a memory that reads
// it back at its start, after a crash or with its clock set back, resumes above every value sent before.
type StorageSequenceCeiling interface {
	// The ceiling last written, 0 for a store that has none yet. An error leaves the memory unopened, since without
	// it no value is known to be new.
	ReadSequenceCeiling() (uint64, error)
	// Replaces the ceiling with a higher one, answering only once a restart would read it back: synced to the disk.
	// An error hands out no value.
	WriteSequenceCeiling(ceiling uint64) error
}

// What tunes a StorageMemory: the storage service sets MemoryByteCount from Storage.MemoryByteCount for its host's
// class (§5.4).
type StorageMemorySettings struct {
	// What the memory holds at most, its keys' names and values with KeyOverheadByteCount and ElementOverheadByteCount
	// for each: Storage.MemoryByteCount (§5.4), 64 MiB on daemon hosts and 4 MiB on app hosts and every js leg, which
	// the storage service sets from the host's storage settings. Past it the memory evicts, and with nothing left to
	// evict it refuses what could grow it. Non-positive bounds nothing.
	MemoryByteCount int64
	// What one key costs beyond its name and value: its map slot, its entry, its place in the recency list and a
	// hash's own map, 320 B on a 64-bit host, which a child-process measure of the real heap holds the count to
	// (storage_memory_heap_test.go).
	KeyOverheadByteCount int64
	// What one hash field, stream entry, stream group, pending delivery or ttl costs beyond its own bytes: about 96 B.
	ElementOverheadByteCount int64
	// The families evicted first, least recently used first, in Redis's glob: the verified caches a store rebuilds
	// from its objects, the head cache {evsh_} and the log's read cache {acl_}e (§11.13.1's memory row).
	FirstEvictedKeyPatterns []string
	// The families never evicted, in Redis's glob: the push sequence {evsq_}, whose loss a client would read as a gap.
	KeptKeyPatterns []string
	// How far past the value that reached it the push sequence's ceiling moves: 2^20 (§11.10's closing paragraph), so a
	// repo's raises write the ceiling once in 2^20. Must be positive.
	SequenceCeilingStep uint64
	// Entries one radix node of a stream holds, which MAXLEN ~ trims by: Redis's stream-node-max-entries, 100. Must be
	// positive.
	StreamNodeEntryCount int
	// The key events the subscriber holds for its callbacks: 4,096. Past it they are dropped and every callback hears
	// Resync, as a subscription that falls behind loses its connection. Must be positive.
	KeyEventQueueCount int
}

// A daemon host's values: 64 MiB of soft state, §11.10's 2^20 ceiling step and Redis's stream node.
func DefaultStorageMemorySettings() *StorageMemorySettings {
	return &StorageMemorySettings{
		MemoryByteCount:          64 * 1024 * 1024,
		KeyOverheadByteCount:     320,
		ElementOverheadByteCount: 96,
		FirstEvictedKeyPatterns:  []string{"{evsh_*}", "{acl_*}e"},
		KeptKeyPatterns:          []string{"{evsq_*}"},
		SequenceCeilingStep:      1024 * 1024,
		StreamNodeEntryCount:     100,
		KeyEventQueueCount:       4096,
	}
}

// What a StorageMemory holds and has done, for the storage service's status and metrics.
type StorageMemoryStats struct {
	KeyCount int
	// Counted as MemoryByteCount bounds them.
	ByteCount int64
	// Keys evicted to keep within MemoryByteCount.
	EvictedKeyCount int64
	// Calls refused with ErrStorageMemoryFull.
	RefusedCallCount int64
	// Keys a script reached that its KEYS did not name: each a bug in its twin or its caller.
	UndeclaredKeyCount int64
	// The push sequence's ceiling as last written.
	SequenceCeiling uint64
}

// What a key holds.
type storageMemoryKind int

const (
	storageMemoryKindString storageMemoryKind = iota + 1
	storageMemoryKindHash
	storageMemoryKindStream
)

// When a key may be evicted.
type storageMemoryClass int

const (
	// first, least recently used first
	storageMemoryClassFirst storageMemoryClass = iota
	// once no first key is left
	storageMemoryClassLater
	// never
	storageMemoryClassKept
)

// One key of one kind, with what it costs and where it sits for eviction.
type storageMemoryEntry struct {
	key    string
	kind   storageMemoryKind
	value  []byte
	fields map[string]*storageMemoryField
	stream *storageMemoryStream
	// the key's own ttl, nil for none
	expiry *storageMemoryExpiry
	class  storageMemoryClass
	// its place in its class's recency list, nil for a kept key
	recency *list.Element
	// what it costs, as MemoryByteCount counts it
	byteCount int64
}

// One field of a hash.
type storageMemoryField struct {
	value []byte
	// the field's own ttl, nil for none
	expiry *storageMemoryExpiry
}

// One ttl in the memory's heap: a key's, or one of a hash's fields'.
type storageMemoryExpiry struct {
	at      time.Time
	key     string
	isField bool
	field   string
	// its place in the heap
	index int
}

// The ttls by time, soonest first (container/heap).
type storageMemoryExpiryHeap []*storageMemoryExpiry

// How many ttls the heap holds.
func (self storageMemoryExpiryHeap) Len() int {
	return len(self)
}

// The sooner ttl first.
func (self storageMemoryExpiryHeap) Less(i int, j int) bool {
	return self[i].at.Before(self[j].at)
}

// Two ttls change places, each keeping its index.
func (self storageMemoryExpiryHeap) Swap(i int, j int) {
	self[i], self[j] = self[j], self[i]
	self[i].index = i
	self[j].index = j
}

// Appends a ttl: heap.Push's half.
func (self *storageMemoryExpiryHeap) Push(value any) {
	expiry := value.(*storageMemoryExpiry)
	expiry.index = len(*self)
	*self = append(*self, expiry)
}

// Takes the last ttl off: heap.Pop's half.
func (self *storageMemoryExpiryHeap) Pop() any {
	old := *self
	expiry := old[len(old)-1]
	old[len(old)-1] = nil
	*self = old[:len(old)-1]
	expiry.index = -1
	return expiry
}

// See the file header.
type StorageMemory struct {
	ctx      context.Context
	cancel   context.CancelFunc
	clock    Clock
	ceiling  StorageSequenceCeiling
	settings *StorageMemorySettings

	// serializes the ceiling's writes; never taken with stateLock held, so a write holds no call
	ceilingLock sync.Mutex

	stateLock sync.Mutex
	closed    bool
	entries   map[string]*storageMemoryEntry
	twins     map[string]RedisTwin
	byteCount int64
	// each evictable class's keys, least recently used first
	firstRecency *list.List
	laterRecency *list.List
	expiries     storageMemoryExpiryHeap
	// the one expiry timer: the time it is set for and its stop, zero and nil while none is; a timer from an older
	// sequence finds its own replaced
	expiryTimerAt   time.Time
	expiryTimerStop func() bool
	expiryTimerSeq  uint64
	// every value the push sequence hands out is below this: the ceiling last written
	sequenceCeiling uint64
	// the highest ceiling a write was tried for, which may have landed though its answer was lost, so no later write
	// goes below it; ceilingLock guards it
	sequenceCeilingTried uint64
	// at or above every value the push sequence handed out before: the ceiling read at the start, then the highest
	// value handed out since, which a key with no value seeds from at least
	sequenceHigh uint64
	// closed and replaced at every stream add, for a blocked group read
	streamAdded        chan struct{}
	evictedKeyCount    int64
	refusedCallCount   int64
	undeclaredKeyCount int64

	subscriber *storageMemorySubscriber
}

// A memory on clock, nil for real time, whose push sequence resumes above ceiling's value, with settings, nil for
// the defaults. It runs one goroutine, the key-event subscriber's, until ctx ends or Close.
func NewStorageMemory(ctx context.Context, clock Clock, ceiling StorageSequenceCeiling, settings *StorageMemorySettings) (*StorageMemory, error) {
	if ceiling == nil {
		return nil, errors.New("storage memory: no sequence ceiling")
	}
	if settings == nil {
		settings = DefaultStorageMemorySettings()
	}
	if settings.SequenceCeilingStep == 0 || settings.StreamNodeEntryCount <= 0 || settings.KeyEventQueueCount <= 0 {
		return nil, fmt.Errorf("storage memory: a ceiling step of %d, %d entries a stream node, %d queued key events", settings.SequenceCeilingStep, settings.StreamNodeEntryCount, settings.KeyEventQueueCount)
	}
	for _, pattern := range slices.Concat(settings.FirstEvictedKeyPatterns, settings.KeptKeyPatterns) {
		if pattern == "" {
			return nil, errors.New("storage memory: an empty key pattern")
		}
	}
	sequenceCeiling, err := ceiling.ReadSequenceCeiling()
	if err != nil {
		return nil, fmt.Errorf("storage memory: the sequence ceiling: %w", err)
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	self := &StorageMemory{
		ctx:             cancelCtx,
		cancel:          cancel,
		clock:           clockOrReal(clock),
		ceiling:         ceiling,
		settings:        settings,
		entries:         map[string]*storageMemoryEntry{},
		twins:           map[string]RedisTwin{},
		firstRecency:    list.New(),
		laterRecency:    list.New(),
		sequenceCeiling: sequenceCeiling,
		sequenceHigh:    sequenceCeiling,
		streamAdded:     make(chan struct{}),
	}
	self.subscriber = newStorageMemorySubscriber(cancelCtx, settings.KeyEventQueueCount)
	self.twins[GkmAckExistsScriptName] = GkmAckExistsTwin
	RegisterEvsRedisTwins(func(name string, twin RedisTwin) {
		self.twins[name] = twin
	})
	return self, nil
}

// Ends the subscriber and the expiry timer; every later call answers ErrStorageMemoryClosed and a blocked group read
// returns.
func (self *StorageMemory) Close() {
	self.cancel()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closed = true
	if self.expiryTimerStop != nil {
		self.expiryTimerStop()
		self.expiryTimerStop = nil
	}
}

// What the memory holds and has done, read at once.
func (self *StorageMemory) Stats() *StorageMemoryStats {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return &StorageMemoryStats{
		KeyCount:           len(self.entries),
		ByteCount:          self.byteCount,
		EvictedKeyCount:    self.evictedKeyCount,
		RefusedCallCount:   self.refusedCallCount,
		UndeclaredKeyCount: self.undeclaredKeyCount,
		SequenceCeiling:    self.sequenceCeiling,
	}
}

// One call: the slot rule, then serve under the lock once what is due has expired. A call that could grow the memory
// is refused while the memory is past its bound with nothing left to evict, and after every call the memory evicts
// back under its bound.
func (self *StorageMemory) call(ctx context.Context, keys []string, grows bool, serve func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !RedisKeysShareTag(keys) {
		return fmt.Errorf("%w: %q", ErrRedisCrossSlot, keys)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return ErrStorageMemoryClosed
	}
	self.expireDueWithLock()
	if grows {
		self.evictWithLock()
		if 0 < self.settings.MemoryByteCount && self.settings.MemoryByteCount < self.byteCount {
			self.refusedCallCount += 1
			return ErrStorageMemoryFull
		}
	}
	err := serve()
	self.evictWithLock()
	return err
}

// Whether key matches a Redis glob of patterns.
func storageMemoryKeyMatches(patterns []string, key string) bool {
	for _, pattern := range patterns {
		if redisGlobMatch(pattern, key) {
			return true
		}
	}
	return false
}

// A new key of kind, counted and placed most recently used in its class.
func (self *StorageMemory) addEntryWithLock(key string, kind storageMemoryKind) *storageMemoryEntry {
	entry := &storageMemoryEntry{key: key, kind: kind}
	switch {
	case storageMemoryKeyMatches(self.settings.KeptKeyPatterns, key):
		entry.class = storageMemoryClassKept
	case storageMemoryKeyMatches(self.settings.FirstEvictedKeyPatterns, key):
		entry.class = storageMemoryClassFirst
		entry.recency = self.firstRecency.PushBack(entry)
	default:
		entry.class = storageMemoryClassLater
		entry.recency = self.laterRecency.PushBack(entry)
	}
	switch kind {
	case storageMemoryKindHash:
		entry.fields = map[string]*storageMemoryField{}
	case storageMemoryKindStream:
		entry.stream = &storageMemoryStream{groups: map[string]*storageMemoryGroup{}}
	}
	self.entries[key] = entry
	self.resizeWithLock(entry, self.settings.KeyOverheadByteCount+int64(len(key)))
	return entry
}

// Takes key out whole, its ttls with it, firing nothing: the caller fires what the command fires.
func (self *StorageMemory) removeEntryWithLock(entry *storageMemoryEntry) {
	if self.entries[entry.key] != entry {
		return
	}
	delete(self.entries, entry.key)
	switch entry.class {
	case storageMemoryClassFirst:
		self.firstRecency.Remove(entry.recency)
	case storageMemoryClassLater:
		self.laterRecency.Remove(entry.recency)
	}
	if entry.expiry != nil {
		heap.Remove(&self.expiries, entry.expiry.index)
		entry.expiry = nil
	}
	for _, field := range entry.fields {
		if field.expiry != nil {
			heap.Remove(&self.expiries, field.expiry.index)
			field.expiry = nil
		}
	}
	self.byteCount -= entry.byteCount
	entry.byteCount = 0
}

// Counts byteCount more, or fewer when negative, on the key and on the memory.
func (self *StorageMemory) resizeWithLock(entry *storageMemoryEntry, byteCount int64) {
	entry.byteCount += byteCount
	self.byteCount += byteCount
}

// The key read or written: most recently used in its class.
func (self *StorageMemory) touchWithLock(entry *storageMemoryEntry) {
	switch entry.class {
	case storageMemoryClassFirst:
		self.firstRecency.MoveToBack(entry.recency)
	case storageMemoryClassLater:
		self.laterRecency.MoveToBack(entry.recency)
	}
}

// Evicts least recently used keys, first-evicted ones before the rest and kept ones never, until the memory is within
// its bound or only kept keys are left.
func (self *StorageMemory) evictWithLock() {
	if self.settings.MemoryByteCount <= 0 {
		return
	}
	for self.settings.MemoryByteCount < self.byteCount {
		oldest := self.firstRecency.Front()
		if oldest == nil {
			oldest = self.laterRecency.Front()
		}
		if oldest == nil {
			return
		}
		self.removeEntryWithLock(oldest.Value.(*storageMemoryEntry))
		self.evictedKeyCount += 1
	}
}

// Gives the key a ttl ending at, or none at the zero time, and sets the expiry timer for it.
func (self *StorageMemory) setKeyExpiryWithLock(entry *storageMemoryEntry, at time.Time) {
	entry.expiry = self.setExpiryWithLock(entry, entry.expiry, at, false, "")
}

// Gives a hash's field a ttl ending at, or none at the zero time.
func (self *StorageMemory) setFieldExpiryWithLock(entry *storageMemoryEntry, fieldName string, field *storageMemoryField, at time.Time) {
	field.expiry = self.setExpiryWithLock(entry, field.expiry, at, true, fieldName)
}

// The heap's item for a ttl ending at, replacing expiry, nil for the zero time; what it costs counts on entry.
func (self *StorageMemory) setExpiryWithLock(entry *storageMemoryEntry, expiry *storageMemoryExpiry, at time.Time, isField bool, field string) *storageMemoryExpiry {
	switch {
	case at.IsZero():
		if expiry != nil {
			heap.Remove(&self.expiries, expiry.index)
			self.resizeWithLock(entry, -self.settings.ElementOverheadByteCount)
		}
		return nil
	case expiry != nil:
		expiry.at = at
		heap.Fix(&self.expiries, expiry.index)
	default:
		expiry = &storageMemoryExpiry{at: at, key: entry.key, isField: isField, field: field}
		heap.Push(&self.expiries, expiry)
		self.resizeWithLock(entry, self.settings.ElementOverheadByteCount)
	}
	self.armExpiryTimerWithLock()
	return expiry
}

// Removes every key and field whose ttl has ended by the clock, firing what an expiry fires, and sets the timer for the
// next.
func (self *StorageMemory) expireDueWithLock() {
	now := self.clock.Now()
	for 0 < len(self.expiries) && !now.Before(self.expiries[0].at) {
		expiry := self.expiries[0]
		entry := self.entries[expiry.key]
		if entry == nil {
			// a ttl outliving its key is a bug here; dropping it keeps the loop moving
			heap.Pop(&self.expiries)
			continue
		}
		if !expiry.isField {
			self.removeEntryWithLock(entry)
			self.subscriber.publish(expiry.key)
			continue
		}
		self.deleteFieldWithLock(entry, expiry.field)
		if len(entry.fields) == 0 {
			self.removeEntryWithLock(entry)
			self.subscriber.publish(expiry.key)
		}
	}
	self.armExpiryTimerWithLock()
}

// Sets the one expiry timer for the soonest ttl, unless one is set as soon. One set sooner fires, finds nothing due
// and sets the next.
func (self *StorageMemory) armExpiryTimerWithLock() {
	if self.closed || len(self.expiries) == 0 {
		return
	}
	soonest := self.expiries[0].at
	if self.expiryTimerStop != nil && !soonest.Before(self.expiryTimerAt) {
		return
	}
	if self.expiryTimerStop != nil {
		self.expiryTimerStop()
	}
	self.expiryTimerSeq += 1
	expiryTimerSeq := self.expiryTimerSeq
	self.expiryTimerAt = soonest
	// never on this goroutine, which holds the lock the timer takes
	self.expiryTimerStop = ClockAfterFuncAtAsync(self.clock, soonest, func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return
		}
		if self.expiryTimerSeq == expiryTimerSeq {
			self.expiryTimerAt = time.Time{}
			self.expiryTimerStop = nil
		}
		self.expireDueWithLock()
	})
}

// The string at key, nil when absent and ErrRedisWrongType for a key of another kind; a key found is the most
// recently used.
func (self *StorageMemory) stringEntryWithLock(key string) (*storageMemoryEntry, error) {
	entry, ok := self.entries[key]
	if !ok {
		return nil, nil
	}
	if entry.kind != storageMemoryKindString {
		return nil, ErrRedisWrongType
	}
	self.touchWithLock(entry)
	return entry, nil
}

// The hash at key, found as stringEntryWithLock finds a string.
func (self *StorageMemory) hashEntryWithLock(key string) (*storageMemoryEntry, error) {
	entry, ok := self.entries[key]
	if !ok {
		return nil, nil
	}
	if entry.kind != storageMemoryKindHash {
		return nil, ErrRedisWrongType
	}
	self.touchWithLock(entry)
	return entry, nil
}

// Refuses a negative ttl, wait or idle time, which host_redis.go calls the caller's bug.
func checkStorageMemoryTtl(ttl time.Duration) error {
	if ttl < 0 {
		return fmt.Errorf("a ttl of %v", ttl)
	}
	return nil
}

// SET: replaces a key of any kind, with a ttl, or none at zero. Fires the set's event, and the expiry's for a ttl.
func (self *StorageMemory) setWithLock(key string, value []byte, ttl time.Duration) *storageMemoryEntry {
	if entry, ok := self.entries[key]; ok {
		self.removeEntryWithLock(entry)
	}
	entry := self.addEntryWithLock(key, storageMemoryKindString)
	entry.value = slices.Clone(value)
	self.resizeWithLock(entry, int64(len(entry.value)))
	self.subscriber.publish(key)
	if 0 < ttl {
		self.setKeyExpiryWithLock(entry, self.clock.Now().Add(ttl))
		self.subscriber.publish(key)
	}
	return entry
}

// A string's value replaced in place, its ttl kept.
func (self *StorageMemory) replaceValueWithLock(entry *storageMemoryEntry, value []byte) {
	self.resizeWithLock(entry, int64(len(value)-len(entry.value)))
	entry.value = value
}

// INCRBY of delta, then EXPIRE NX of a positive ttl: an absent key counts from 0, and a key's ttl stays. Fires the
// increment's event, and the expiry's when it sets one.
func (self *StorageMemory) incrementWithLock(key string, delta int64, ttl time.Duration) (int64, error) {
	entry, err := self.stringEntryWithLock(key)
	if err != nil {
		return 0, err
	}
	value := int64(0)
	if entry != nil {
		if value, err = strconv.ParseInt(string(entry.value), 10, 64); err != nil {
			return 0, errors.New("ERR value is not an integer or out of range")
		}
	}
	if (0 < delta && math.MaxInt64-delta < value) || (delta < 0 && value < math.MinInt64-delta) {
		return 0, errors.New("ERR increment or decrement would overflow")
	}
	value += delta
	if entry == nil {
		entry = self.addEntryWithLock(key, storageMemoryKindString)
	}
	self.replaceValueWithLock(entry, strconv.AppendInt(nil, value, 10))
	self.subscriber.publish(key)
	if 0 < ttl && entry.expiry == nil {
		self.setKeyExpiryWithLock(entry, self.clock.Now().Add(ttl))
		self.subscriber.publish(key)
	}
	return value, nil
}

// DEL of one key: whether it was there, firing its event when it was.
func (self *StorageMemory) deleteWithLock(key string) bool {
	entry, ok := self.entries[key]
	if !ok {
		return false
	}
	self.removeEntryWithLock(entry)
	self.subscriber.publish(key)
	return true
}

// PEXPIRE of a positive ttl: false when the key is absent. Fires the expire's event.
func (self *StorageMemory) expireWithLock(key string, ttl time.Duration) bool {
	entry, ok := self.entries[key]
	if !ok {
		return false
	}
	self.touchWithLock(entry)
	self.setKeyExpiryWithLock(entry, self.clock.Now().Add(ttl))
	self.subscriber.publish(key)
	return true
}

// GET: an absent key is no error.
func (self *StorageMemory) Get(ctx context.Context, key string) ([]byte, bool, error) {
	var value []byte
	var found bool
	err := self.call(ctx, []string{key}, false, func() error {
		entry, err := self.stringEntryWithLock(key)
		if err != nil || entry == nil {
			return err
		}
		value, found = slices.Clone(entry.value), true
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return value, found, nil
}

// MGET, in keys' order, a nil element for an absent key or one of another kind.
func (self *StorageMemory) GetMany(ctx context.Context, keys []string) ([][]byte, error) {
	values := make([][]byte, len(keys))
	err := self.call(ctx, keys, false, func() error {
		for index, key := range keys {
			// MGET reads a key of another kind as absent
			if entry, ok := self.entries[key]; ok && entry.kind == storageMemoryKindString {
				self.touchWithLock(entry)
				values[index] = slices.Clone(entry.value)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return values, nil
}

// SET, with a ttl, or none at zero, which clears one the key had.
func (self *StorageMemory) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if err := checkStorageMemoryTtl(ttl); err != nil {
		return err
	}
	return self.call(ctx, []string{key}, true, func() error {
		self.setWithLock(key, value, ttl)
		return nil
	})
}

// SET NX: a key of any kind counts as present.
func (self *StorageMemory) SetIfAbsent(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error) {
	if err := checkStorageMemoryTtl(ttl); err != nil {
		return false, err
	}
	set := false
	err := self.call(ctx, []string{key}, true, func() error {
		if _, exists := self.entries[key]; exists {
			return nil
		}
		self.setWithLock(key, value, ttl)
		set = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return set, nil
}

// Replaces the value while the key holds expected; absent never matches.
func (self *StorageMemory) CompareAndSet(ctx context.Context, key string, expected []byte, value []byte, ttl time.Duration) (bool, error) {
	if err := checkStorageMemoryTtl(ttl); err != nil {
		return false, err
	}
	set := false
	err := self.call(ctx, []string{key}, true, func() error {
		entry, err := self.stringEntryWithLock(key)
		if err != nil || entry == nil || string(entry.value) != string(expected) {
			return err
		}
		self.setWithLock(key, value, ttl)
		set = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return set, nil
}

// Deletes the key while it holds expected.
func (self *StorageMemory) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	deleted := false
	err := self.call(ctx, []string{key}, false, func() error {
		entry, err := self.stringEntryWithLock(key)
		if err != nil || entry == nil || string(entry.value) != string(expected) {
			return err
		}
		deleted = self.deleteWithLock(key)
		return nil
	})
	if err != nil {
		return false, err
	}
	return deleted, nil
}

// INCR with EXPIRE NX of ttl, zero for none, so the first increment sets the key's life.
func (self *StorageMemory) Increment(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	if err := checkStorageMemoryTtl(ttl); err != nil {
		return 0, err
	}
	var value int64
	err := self.call(ctx, []string{key}, true, func() error {
		var err error
		value, err = self.incrementWithLock(key, 1, ttl)
		return err
	})
	if err != nil {
		return 0, err
	}
	return value, nil
}

// DEL of keys; absent ones are no error.
func (self *StorageMemory) Delete(ctx context.Context, keys []string) error {
	return self.call(ctx, keys, false, func() error {
		for _, key := range keys {
			self.deleteWithLock(key)
		}
		return nil
	})
}

// PEXPIRE of a positive ttl, zero being an error since it would delete the key. false when the key is absent.
func (self *StorageMemory) Expire(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		return false, fmt.Errorf("an expire of %v would delete the key", ttl)
	}
	found := false
	err := self.call(ctx, []string{key}, true, func() error {
		found = self.expireWithLock(key, ttl)
		return nil
	})
	if err != nil {
		return false, err
	}
	return found, nil
}

// The bytes one field costs.
func (self *StorageMemory) fieldByteCount(fieldName string, value []byte) int64 {
	return self.settings.ElementOverheadByteCount + int64(len(fieldName)+len(value))
}

// A hash's field set to value, its own ttl cleared, as HSET does.
func (self *StorageMemory) setFieldWithLock(entry *storageMemoryEntry, fieldName string, value []byte) {
	if field, ok := entry.fields[fieldName]; ok {
		self.setFieldExpiryWithLock(entry, fieldName, field, time.Time{})
		self.resizeWithLock(entry, int64(len(value)-len(field.value)))
		field.value = slices.Clone(value)
		return
	}
	entry.fields[fieldName] = &storageMemoryField{value: slices.Clone(value)}
	self.resizeWithLock(entry, self.fieldByteCount(fieldName, value))
}

// A hash's field gone, with its ttl, firing nothing.
func (self *StorageMemory) deleteFieldWithLock(entry *storageMemoryEntry, fieldName string) {
	field, ok := entry.fields[fieldName]
	if !ok {
		return
	}
	self.setFieldExpiryWithLock(entry, fieldName, field, time.Time{})
	delete(entry.fields, fieldName)
	self.resizeWithLock(entry, -self.fieldByteCount(fieldName, field.value))
}

// HSET of at least one field, each field's own ttl cleared.
func (self *StorageMemory) hashSetWithLock(key string, fieldValues map[string][]byte) error {
	if len(fieldValues) == 0 {
		return errors.New("ERR wrong number of arguments for 'hset' command")
	}
	entry, err := self.hashEntryWithLock(key)
	if err != nil {
		return err
	}
	if entry == nil {
		entry = self.addEntryWithLock(key, storageMemoryKindHash)
	}
	for fieldName, value := range fieldValues {
		self.setFieldWithLock(entry, fieldName, value)
	}
	return nil
}

// HDEL: a hash losing its last field is deleted, firing the DEL it became.
func (self *StorageMemory) hashDeleteWithLock(key string, fieldNames []string) error {
	entry, err := self.hashEntryWithLock(key)
	if err != nil || entry == nil {
		return err
	}
	for _, fieldName := range fieldNames {
		self.deleteFieldWithLock(entry, fieldName)
	}
	if len(entry.fields) == 0 {
		self.removeEntryWithLock(entry)
		self.subscriber.publish(key)
	}
	return nil
}

// HPEXPIRE of a positive ttl on each field present, which fires nothing until a hash's last field goes.
func (self *StorageMemory) hashExpireWithLock(key string, fieldNames []string, ttl time.Duration) error {
	entry, err := self.hashEntryWithLock(key)
	if err != nil || entry == nil {
		return err
	}
	at := self.clock.Now().Add(ttl)
	for _, fieldName := range fieldNames {
		if field, ok := entry.fields[fieldName]; ok {
			self.setFieldExpiryWithLock(entry, fieldName, field, at)
		}
	}
	return nil
}

// HINCRBY of delta, keeping the field's own ttl: an absent field counts from 0.
func (self *StorageMemory) hashIncrementWithLock(key string, fieldName string, delta int64) (int64, error) {
	entry, err := self.hashEntryWithLock(key)
	if err != nil {
		return 0, err
	}
	value := int64(0)
	if entry != nil {
		if field, ok := entry.fields[fieldName]; ok {
			if value, err = strconv.ParseInt(string(field.value), 10, 64); err != nil {
				return 0, errors.New("ERR hash value is not an integer")
			}
		}
	}
	if (0 < delta && math.MaxInt64-delta < value) || (delta < 0 && value < math.MinInt64-delta) {
		return 0, errors.New("ERR increment or decrement would overflow")
	}
	value += delta
	if entry == nil {
		entry = self.addEntryWithLock(key, storageMemoryKindHash)
	}
	encoded := strconv.AppendInt(nil, value, 10)
	if field, ok := entry.fields[fieldName]; ok {
		self.resizeWithLock(entry, int64(len(encoded)-len(field.value)))
		field.value = encoded
	} else {
		entry.fields[fieldName] = &storageMemoryField{value: encoded}
		self.resizeWithLock(entry, self.fieldByteCount(fieldName, encoded))
	}
	return value, nil
}

// HGET of one field.
func (self *StorageMemory) HashGet(ctx context.Context, key string, field string) ([]byte, bool, error) {
	var value []byte
	var found bool
	err := self.call(ctx, []string{key}, false, func() error {
		entry, err := self.hashEntryWithLock(key)
		if err != nil || entry == nil {
			return err
		}
		if fieldValue, ok := entry.fields[field]; ok {
			value, found = slices.Clone(fieldValue.value), true
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return value, found, nil
}

// HGETALL: an absent key is an empty map.
func (self *StorageMemory) HashGetAll(ctx context.Context, key string) (map[string][]byte, error) {
	fieldValues := map[string][]byte{}
	err := self.call(ctx, []string{key}, false, func() error {
		entry, err := self.hashEntryWithLock(key)
		if err != nil || entry == nil {
			return err
		}
		for fieldName, field := range entry.fields {
			fieldValues[fieldName] = slices.Clone(field.value)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return fieldValues, nil
}

// HSET, leaving the hash's other fields and their ttls.
func (self *StorageMemory) HashSet(ctx context.Context, key string, fieldValues map[string][]byte) error {
	return self.call(ctx, []string{key}, true, func() error {
		return self.hashSetWithLock(key, fieldValues)
	})
}

// HDEL: absent fields are no error, and a hash losing its last field is deleted, firing the DEL.
func (self *StorageMemory) HashDelete(ctx context.Context, key string, fields []string) error {
	return self.call(ctx, []string{key}, false, func() error {
		return self.hashDeleteWithLock(key, fields)
	})
}

// HPEXPIRE of a positive ttl on each field present; an absent field or key is no error.
func (self *StorageMemory) HashExpire(ctx context.Context, key string, fields []string, ttl time.Duration) error {
	if ttl <= 0 {
		return fmt.Errorf("a field ttl of %v", ttl)
	}
	return self.call(ctx, []string{key}, true, func() error {
		return self.hashExpireWithLock(key, fields, ttl)
	})
}
