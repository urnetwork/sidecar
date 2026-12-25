//go:build !ios_extension

// What goes from a device's index cache, and from its cache of another device's store (evs_mirror_cache_destroyed.go's
// lost row), when it may read a repo no longer (§5.9's delete row; D-CORE-16; I-19): every file of the repo with its
// derived data, at once and not at the next search, which on a device whose person was taken off a team may never come.
// The network's config log says what this sidecar reads, so each entry of it is looked at, and once a start what changed
// while the device was off.
//
//	lost    a repo the cache holds and this sidecar has no read right in: its grant or its Team ended, its member or it
//	        was removed, its consent is not there, or the repo is deleted
//	erased  what the index cache keeps under a slot key that an ERASE destroyed (owner decision 289), as this device commits
//	        the ERASE or a read of the repo's erasure ref verifies it: the record goes with the key's block and what was
//	        derived from it, and the repo's retained buckets with it. A device whose index syncs only when somebody asks
//	        would keep the key until then. The index's newer version is left to its next sync
//	left    a grant that ends by its time alone writes no entry: it is found at the next one, or at the next start
//	failure a cache that cannot open, as while the keychain is locked, or a file that stays is tried again at the next
//	        entry, ERASE or start; no repo is named in a log line (I-13)

package sidecar

import (
	"context"
	"errors"
	"sync"
)

// One network's watch over what its index cache may no longer hold.
type searchLostReads struct {
	state func() *ConfigState
	cache func() (*SearchCache, error)
	// EvsClient.cacheDropUnread, given the log's Genesis and the repos this sidecar reads; nil for none
	unread func(genesis []byte, readable map[Id]bool) error
	clock  Clock
	log    Logger
	self   Id
	wake   chan struct{}
	done   chan struct{}
	looked bool
	// the repos this sidecar could read at the last look that ended
	readable map[Id]bool

	stateLock sync.Mutex
	// the slot keys ERASEs destroyed that the index cache was not cleared of yet, by repo
	repoIdErased map[Id]map[EvsErasedKey]bool
}

// Deletes what a lost read leaves in this network's index cache and in evs's cache, from the follower's standing until the function
// answered is called.
func (self *SidecarConfigFollower) bindLostReads(config *ConfigClient, evs *EvsClient, sidecarId Id) func() {
	active := self.recordClientActive(config)
	lost := &searchLostReads{
		state: func() *ConfigState {
			if !active() {
				return nil
			}
			return config.State()
		},
		cache: self.sidecar.SearchCache, unread: evs.cacheDropUnread,
		clock: self.clock, log: loggerOrDefault(self.log), self: sidecarId,
		wake: make(chan struct{}, 1), done: make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(self.ctx)
	removeEntries := config.AddEntryCallback(func(*SidecarAuthorityEntry) { lost.signal() })
	evs.setSearchErased(lost.takeErased)
	go func() {
		defer close(lost.done)
		if _, err := self.WaitStanding(ctx); err != nil {
			return
		}
		lost.signal()
		lost.run(ctx)
	}()
	return func() {
		evs.setSearchErased(nil)
		removeEntries()
		cancel()
		<-lost.done
	}
}

// Asks for a look, on whatever goroutine applied an entry.
func (self *searchLostReads) signal() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// Looks at each wake until ctx ends.
func (self *searchLostReads) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-self.wake:
		}
		if err := errors.Join(self.look(ctx), self.dropErased()); err != nil && ctx.Err() == nil {
			self.log.Infof("[search]what this device may read no longer stays in its caches for now: %v", err)
		}
	}
}

// Deletes each repo the cache holds and this sidecar may read no longer. The cache is opened only at the first look and
// where a repo it could read at the last one is gone from what it can read now.
func (self *searchLostReads) look(ctx context.Context) error {
	state := self.state()
	if state == nil {
		return nil
	}
	acl, err := state.Acl()
	if err != nil {
		return err
	}
	subject, now := AclSidecarSubject(self.self), self.clock.Now()
	readable := map[Id]bool{}
	for _, repoId := range acl.RepoIds() {
		if acl.EvsAccess(subject, repoId, AclTokenAudienceEvs, now).Rights.Has(AclEvsRead) {
			readable[repoId] = true
		}
	}
	lost := !self.looked
	for repoId := range self.readable {
		lost = lost || !readable[repoId]
	}
	if !lost {
		self.readable = readable
		return nil
	}
	errs := []error{}
	if self.unread != nil {
		// first, since an index cache that cannot open holds up only its own
		errs = append(errs, self.unread(state.GenesisSha256(), readable))
	}
	cache, err := self.cache()
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	repoIds, err := cache.RepoIds()
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, repoId := range repoIds {
		if readable[repoId] {
			continue
		}
		if self.state() != state {
			// a grant may have come back meanwhile: judged again on what the log says now
			self.signal()
			return errors.Join(errs...)
		}
		errs = append(errs, cache.ApplyLostRead(ctx, repoId, nil))
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	self.looked, self.readable = true, readable
	return nil
}

// Takes the slot keys an ERASE of the repo destroyed, on whatever goroutine committed or read it.
func (self *searchLostReads) takeErased(repoId Id, keys []*EvsErasedKey) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.repoIdErased == nil {
			self.repoIdErased = map[Id]map[EvsErasedKey]bool{}
		}
		if self.repoIdErased[repoId] == nil {
			self.repoIdErased[repoId] = map[EvsErasedKey]bool{}
		}
		for _, key := range keys {
			self.repoIdErased[repoId][*key] = true
		}
	}()
	self.signal()
}

// Deletes what the index cache keeps under the keys taken. A repo whose deletion fails keeps its keys for the next wake.
func (self *searchLostReads) dropErased() error {
	repoIdErased := func() map[Id][]*EvsErasedKey {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		erased := map[Id][]*EvsErasedKey{}
		for repoId, keys := range self.repoIdErased {
			for key := range keys {
				erased[repoId] = append(erased[repoId], &key)
			}
		}
		return erased
	}()
	if len(repoIdErased) == 0 {
		return nil
	}
	cache, err := self.cache()
	if err != nil {
		return err
	}
	errs := []error{}
	for repoId, keys := range repoIdErased {
		if err := cache.ApplyErasedKeys(repoId, keys); err != nil {
			errs = append(errs, err)
			continue
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			for _, key := range keys {
				delete(self.repoIdErased[repoId], *key)
			}
			if len(self.repoIdErased[repoId]) == 0 {
				delete(self.repoIdErased, repoId)
			}
		}()
	}
	return errors.Join(errs...)
}
