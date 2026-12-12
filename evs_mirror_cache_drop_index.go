//go:build !ios_extension

package sidecar

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
)

// Serializes publications and records whether an in-flight scan must read this history's evidence again.
type evsCacheDropScope struct {
	lock     sync.Mutex
	revision uint64
	users    int
}

// Recognizes a digest used by a flat path or mirror proof.
func evsCacheDropDigest(name string) bool {
	if len(name) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(name)
	return err == nil
}

// A flat named path proof can add the withheld version's statement digest to the DROP's digest.
func evsCacheFlatPathDropName(name string) bool {
	drop, version, withheld := strings.Cut(name, "-")
	return evsCacheDropDigest(drop) && (!withheld || evsCacheDropDigest(version))
}

// Imports a legacy directory before any read can use its index. A retry keeps each proof by its original key.
func (self *evsMirrorCache) migrateLegacyDrops(
	ctx context.Context, store SidecarStore, repoId Id, cached *evsCachedVersion, legacyPrefix string,
	indexPrefix string, accepts func(string) bool, importProof func(string) error,
) error {
	if !self.legacyDrops {
		return nil
	}
	marker := indexPrefix + "legacy-indexed"
	complete := func() (bool, error) {
		done, err := evsCacheReadJson[bool](store, marker)
		return done != nil && *done, err
	}
	if done, err := complete(); err != nil || done {
		return err
	}
	// A verified mirror prefix cannot replace path evidence. An unplaced signed DROP or an
	// early withholding can be known only to a path reader. Require the bounded import even
	// after a mirror replay. Other handles can use its sealed completion marker afterward.
	walker, ok := store.(SidecarStoreDirectFileWalker)
	if !ok {
		return errEvsCacheDropUnresolved
	}
	scope, finish := self.holdDropScope(repoId, cached.refId, cached.store, cached.reseedId)
	defer finish()
	scope.lock.Lock()
	defer scope.lock.Unlock()
	if done, err := complete(); err != nil || done {
		return err
	}
	// Capture names before mutating the index inside the directory the backend is walking.
	names := NewBlobWriter(self.component, NewBlobBudget(self.settings.DeltaBaseMemoryByteCount))
	defer names.Abort()
	err := walker.WalkDirectFiles(strings.TrimSuffix(legacyPrefix, "/"), func(name string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !accepts(name) {
			return nil
		}
		_, err := names.Write([]byte(name + "\n"))
		return err
	})
	if errors.Is(err, errors.ErrUnsupported) {
		return errEvsCacheDropUnresolved
	}
	if err != nil {
		return err
	}
	// A failed import can still leave a newly committed slot. A read-only probe must
	// not invalidate every concurrent scan when the backend has no bounded walk.
	defer func() { scope.revision++ }()
	file, err := names.Blob()
	if err != nil {
		return err
	}
	defer file.Close()
	reader := file.Reader()
	defer reader.Close()
	lines := bufio.NewScanner(reader)
	for lines.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := importProof(lines.Text()); err != nil {
			return err
		}
	}
	if err := lines.Err(); err != nil {
		return err
	}
	return evsCacheWriteJson(store, marker, true)
}

var evsCacheDropScopes = struct {
	sync.Mutex
	byKey map[string]*evsCacheDropScope
}{byKey: map[string]*evsCacheDropScope{}}

// Shares a verdict's scope even between two clients that opened the same persisted cache key.
func (self *evsMirrorCache) holdDropScope(
	repoId Id, refId Id, store evsCacheStoreRef, reseedId []byte,
) (*evsCacheDropScope, func()) {
	key := self.dropPrefix("release", refId, store, reseedId, repoId[:])
	evsCacheDropScopes.Lock()
	scope := evsCacheDropScopes.byKey[key]
	if scope == nil {
		scope = &evsCacheDropScope{}
		evsCacheDropScopes.byKey[key] = scope
	}
	scope.users++
	evsCacheDropScopes.Unlock()
	return scope, func() {
		evsCacheDropScopes.Lock()
		defer evsCacheDropScopes.Unlock()
		scope.users--
		if scope.users == 0 {
			delete(evsCacheDropScopes.byKey, key)
		}
	}
}

// Captures the published revision before reading either proof index.
func (self *evsCacheDropScope) observe() uint64 {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.revision
}

// A failed write can still leave a newly committed proof slot. Both outcomes invalidate an in-flight scan.
func (self *evsCacheDropScope) publish(write func() error) error {
	self.lock.Lock()
	defer self.lock.Unlock()
	defer func() { self.revision++ }()
	return write()
}

// A sealed index of DROP evidence for one source and path or ref. Readers keep one proof at a time.
type evsCacheDropIndex[T any] struct {
	store  SidecarStore
	prefix string
}

// One numbered proof. Its digest or target key lets repeated observations update the same slot.
type evsCacheDropIndexEntry[T any] struct {
	Key   string `json:"key"`
	Proof T      `json:"proof"`
}

// The number of sealed slots published by this index's last completed update.
func (self *evsCacheDropIndex[T]) count() (uint64, error) {
	count, err := evsCacheReadJson[uint64](self.store, self.prefix+"count")
	if err != nil || count == nil {
		return 0, err
	}
	return *count, nil
}

// A slot's name, which is authenticated by the sealed store.
func (self *evsCacheDropIndex[T]) name(number uint64) string {
	return self.prefix + "proof/" + strconv.FormatUint(number, 10)
}

// Each proof in order, including every contiguous slot past a lost or stale count.
func (self *evsCacheDropIndex[T]) entries(yield func(*evsCacheDropIndexEntry[T], error) bool) {
	count, err := self.count()
	if err != nil {
		yield(nil, err)
		return
	}
	for number := uint64(1); number != 0; number++ {
		entry, err := evsCacheReadJson[evsCacheDropIndexEntry[T]](self.store, self.name(number))
		switch {
		case err != nil:
			yield(nil, err)
			return
		case entry == nil:
			if number <= count {
				yield(nil, fmt.Errorf("%w: a cache DROP evidence slot is missing", ErrSidecarStoreFailed))
			}
			return
		case !yield(entry, nil):
			return
		}
	}
}

// Replaces the proof at key, or appends a slot before publishing its count and lookup key. The scope lock is held.
func (self *evsCacheDropIndex[T]) keep(key string, makeProof func(previous *T) T) error {
	keyName := self.prefix + "key/" + key
	position, err := evsCacheReadJson[uint64](self.store, keyName)
	if err != nil {
		return err
	}
	if position != nil {
		entry, err := evsCacheReadJson[evsCacheDropIndexEntry[T]](self.store, self.name(*position))
		switch {
		case err != nil:
			return err
		case entry == nil || entry.Key != key:
			return fmt.Errorf("%w: a cache DROP evidence key points to another proof", ErrSidecarStoreFailed)
		}
		entry.Proof = makeProof(&entry.Proof)
		return evsCacheWriteJson(self.store, self.name(*position), entry)
	}

	number, last := uint64(0), uint64(0)
	var previous *T
	for entry, err := range self.entries {
		if err != nil {
			return err
		}
		if entry.Key == key {
			number = last + 1
			previous = &entry.Proof
		}
		last++
	}
	if number == 0 {
		last++
		if last == 0 {
			return fmt.Errorf("%w: a cache DROP evidence index is full", ErrSidecarStoreFailed)
		}
		number = last
	}
	entry := &evsCacheDropIndexEntry[T]{Key: key, Proof: makeProof(previous)}
	if err := evsCacheWriteJson(self.store, self.name(number), entry); err != nil {
		return err
	}
	if err := evsCacheWriteJson(self.store, self.prefix+"count", last); err != nil {
		return err
	}
	return evsCacheWriteJson(self.store, keyName, number)
}
