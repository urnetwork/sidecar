// Several files of one network's stores written or removed together (DESIGN-COMPUTE §53.2): one append to the network's
// log, and one wait that is shared with every other writer waiting then (state_network_log.go).
//
//	batch := NewSidecarStoreBatch(store)   before reading the state the batch builds on
//	batch.Put(store, name, content)        a file whole; batch.Remove takes one away
//	commit, err := batch.Append()          in order from here; let your own lock go after it
//	err = commit.Wait()                    durable
//
// A writer that lets its lock go between Append and Wait keeps state in memory that is not durable yet. When a sync
// fails, every batch it was for is taken back and SidecarStoreEpoch moves. So such a writer keeps, with its state, the
// epoch it read its files at, reads them again once it has moved, and begins each batch before that check: Append
// refuses a batch begun before a move, with ErrSidecarStoreBatchStale, and the writer goes round again.
//
// A store with no log, a memory backend's or sidecartest's FakeStore among them, writes the batch's files inside Append,
// one at a time and in the order they were put, each durable before the next. So a writer puts them in the order a kill
// between two of them must leave them, whatever store it is on.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
)

var (
	// A sync failed since the batch began, so what the batch builds on may be gone: read the state again.
	ErrSidecarStoreBatchStale = errors.New("store batch began before a failed sync")
	// A write failed in a way that may still leave it there after a restart. It is not in force in this process.
	ErrSidecarStoreUncertain = errors.New("store write may survive a restart")
	// A batch over the stores of two networks, or over a scratch store.
	errSidecarStoreBatchStores = errors.New("a store batch is one network's durable files")
)

// Whether a batch on store is kept or lost whole, whatever ends the process. A store that answers false keeps some first
// part of a batch a kill cut short, so what must be whole there needs its own write ahead.
func SidecarStoreIsAtomic(store SidecarStore) bool {
	sealed, ok := store.(*sealedStore)
	if !ok {
		return false
	}
	_, ok = sealed.instance.backend.(SidecarStoreLogBackend)
	return ok
}

// Whether one batch takes files of both stores and is kept or lost whole.
func sidecarStoresShareLog(a SidecarStore, b SidecarStore) bool {
	sealedA, _ := a.(*sealedStore)
	sealedB, _ := b.(*sealedStore)
	return sealedA != nil && sealedB != nil && sealedA.instance == sealedB.instance && sealedA.networkId != nil && sealedB.networkId != nil &&
		*sealedA.networkId == *sealedB.networkId && SidecarStoreIsAtomic(a)
}

// Files to write or remove together. Not safe for concurrent use, and good for one Append.
type SidecarStoreBatch struct {
	// the store the batch began on, nil for one that is no sealed store
	sealed *sealedStore
	epoch  uint64
	// the same changes twice: as the log takes them, and as a store without one does
	ops     []networkLogOp
	changes []sidecarStoreChange
	err     error
}

// One change as a store takes it.
type sidecarStoreChange struct {
	store    SidecarStore
	name     string
	content  []byte
	isRemove bool
}

// A batch over the files of store's network, whichever of its stores they are in.
func NewSidecarStoreBatch(store SidecarStore) *SidecarStoreBatch {
	sealed, _ := store.(*sealedStore)
	return &SidecarStoreBatch{sealed: sealed, epoch: SidecarStoreEpoch(store)}
}

// Moves when a failed sync takes appended batches back: what was read from store's files or built on a batch before
// then is read again. It never moves for a store without a log, whose Append is already durable.
func SidecarStoreEpoch(store SidecarStore) uint64 {
	if sealed, ok := store.(*sealedStore); ok {
		return sealed.instance.storeEpoch.Load()
	}
	return 0
}

// Puts content at name in store, in place of what is there. The batch takes a copy, cleared once its file is written, so
// a caller may clear its own at once: a secret in it then stays in memory no longer than it must.
func (self *SidecarStoreBatch) Put(store SidecarStore, name string, content []byte) {
	self.add(sidecarStoreChange{store: store, name: name, content: bytes.Clone(content)})
}

// Takes name in store away. Nothing there is not an error.
func (self *SidecarStoreBatch) Remove(store SidecarStore, name string) {
	self.add(sidecarStoreChange{store: store, name: name, isRemove: true})
}

// Holds a change, and the first that no store of the network takes, which Append answers.
func (self *SidecarStoreBatch) add(change sidecarStoreChange) {
	if self.err != nil {
		return
	}
	sealed, ok := change.store.(*sealedStore)
	if ok != (self.sealed != nil) {
		self.err = errSidecarStoreBatchStores
		return
	}
	if ok {
		op, err := self.opOf(sealed, change)
		if err != nil {
			self.err = err
			return
		}
		self.ops = append(self.ops, op)
	}
	self.changes = append(self.changes, change)
}

// The change as the log takes it.
func (self *SidecarStoreBatch) opOf(sealed *sealedStore, change sidecarStoreChange) (networkLogOp, error) {
	switch {
	case sealed.class == "":
		return networkLogOp{}, ErrSidecarStoreNoClass
	case sealed.scratch || sealed.instance != self.sealed.instance:
		return networkLogOp{}, errSidecarStoreBatchStores
	case sealed.networkId == nil || self.sealed.networkId == nil:
		return networkLogOp{}, ErrSidecarStoreLocked
	case *sealed.networkId != *self.sealed.networkId:
		return networkLogOp{}, errSidecarStoreBatchStores
	}
	path, err := sealed.networkPath(change.name)
	if err != nil {
		return networkLogOp{}, err
	}
	if change.isRemove {
		return networkLogOp{path: path, isRemove: true}, nil
	}
	return networkLogOp{class: sealed.class, path: path, content: change.content}, nil
}

// A batch on its way to being durable.
type SidecarStoreCommit struct {
	log   *networkLog
	batch *networkLogBatch
}

// Appends the batch after every batch appended before it. After an error nothing of it is in force, though a store
// with no log may hold the files it wrote before the one that failed, as after a kill.
func (self *SidecarStoreBatch) Append() (*SidecarStoreCommit, error) {
	isLogged := false
	defer func() {
		// the log clears what it took
		for _, change := range self.changes {
			if !isLogged {
				clear(change.content)
			}
		}
		self.changes, self.ops = nil, nil
	}()
	if self.err != nil {
		return nil, self.err
	}
	if len(self.changes) == 0 {
		return &SidecarStoreCommit{}, nil
	}
	if self.sealed != nil {
		self.sealed.instance.touch()
		opened, err := self.sealed.openKeychain()
		if err != nil {
			return nil, err
		}
		if opened.log.backend() != nil {
			if err := self.sealed.instance.noteLogged(opened.networkId); err != nil {
				return nil, err
			}
			batch, err := opened.log.append(self.ops, self.epoch)
			if err != nil {
				return nil, err
			}
			isLogged = true
			return &SidecarStoreCommit{log: opened.log, batch: batch}, nil
		}
	}
	for _, change := range self.changes {
		if err := change.apply(); err != nil {
			return nil, err
		}
	}
	return &SidecarStoreCommit{}, nil
}

// Append and Wait, for a writer that keeps its lock across both.
func (self *SidecarStoreBatch) Commit() error {
	commit, err := self.Append()
	if err != nil {
		return err
	}
	return commit.Wait()
}

// Writes the files fill puts and removes, durably, as one batch, going round again after another batch's sync failed.
// Only for files that hold nothing built on a batch still waiting: fill is called again with the same state.
func CommitSidecarStoreBatch(store SidecarStore, fill func(batch *SidecarStoreBatch)) error {
	return retryStaleSidecarStore(context.Background(), store, func() error {
		batch := NewSidecarStoreBatch(store)
		fill(batch)
		return batch.Commit()
	})
}

// Runs round, which reads the state it builds on and appends, until it answers anything but ErrSidecarStoreBatchStale.
// A writer goes round again only after another's sync failed, so a store that turns LogAppendRounds of one writer's away
// is failing: the answer is then ErrSidecarStoreFailed, which sends no caller round once more. ctx's error where it
// ended before a round.
func retryStaleSidecarStore(ctx context.Context, store SidecarStore, round func() error) error {
	// a store with no log turns none away
	count := 1
	if sealed, ok := store.(*sealedStore); ok {
		count = max(count, sealed.instance.settings.LogAppendRounds)
	}
	for range count {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := round(); !errors.Is(err, ErrSidecarStoreBatchStale) {
			return err
		}
	}
	return fmt.Errorf("%w: a sync failed under each of %d appends", ErrSidecarStoreFailed, count)
}

// The change on its own, durable once this returns nil.
func (self *sidecarStoreChange) apply() error {
	if self.isRemove {
		return self.store.Remove(self.name)
	}
	writer, err := self.store.Create(self.name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(self.content); err != nil {
		return err
	}
	return writer.Commit()
}

// Returns nil once the batch is durable: a step it guards may run. An error means it is not in force, and one that is
// ErrSidecarStoreUncertain that a restart may still find it. Safe to call again, and from several goroutines.
func (self *SidecarStoreCommit) Wait() error {
	if self.log == nil {
		return nil
	}
	return self.log.wait(self.batch)
}

// Syncs every file of store's network the log holds and cuts the log, so nothing written or removed before this is in
// it: what an erase does first. Nothing to do for a store without a log.
func CheckpointSidecarStore(store SidecarStore) error {
	sealed, ok := store.(*sealedStore)
	if !ok {
		return nil
	}
	opened, err := sealed.openKeychain()
	if err != nil {
		return err
	}
	if err := opened.log.checkpoint(); err != nil {
		return fmt.Errorf("network log: %w", err)
	}
	return nil
}
