//go:build !js && !ios_extension && !sidecar_http

// Admission covers local file operations and brief reader publications.
// Teardown never waits for a stream call, alarm, selector or sync hook.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// All native reader generations for this enrollment, including unpublished ones.
type recordPinHost struct {
	host       *Sidecar
	networkId  Id
	scratch    *recordPinScratch
	stateLock  sync.Mutex
	stopped    bool
	active     sync.WaitGroup
	release    sync.Once
	cleanupErr error
	// Includes candidates held across alarm callbacks.
	owned map[*Blob]bool
	// Only on an exclusively reserved reader.
	enrollment *Id
	payload    *recordPayloadGeneration
}

// A private directory bounds final cleanup after a failed chunk removal,
// including one during BlobWriter.Abort. Stop new spills on such a failure.
type recordPinScratch struct {
	SidecarStore
	parent    *sealedStore
	name      string
	stateLock sync.Mutex
	failure   error
}

// A unique scratch namespace in the built-in sealed store.
func newRecordPinSession(host *Sidecar, networkId Id, store SidecarStore) recordPinSession {
	if !recordPinsOnDisk(store) || host.done == nil {
		return nil
	}
	parent := scratchStoreOf(store).(*sealedStore)
	name := "pins-" + recordChainIdText(NewEvsSlotId())
	dir, err := parent.Directory(name, "")
	return &recordPinHost{
		host: host, networkId: networkId, owned: map[*Blob]bool{},
		scratch: &recordPinScratch{SidecarStore: dir, parent: parent, name: name, failure: err},
	}
}

// The first removal failure, preserved even when the writer ignored it.
func (self *recordPinScratch) problem() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.failure
}

// Reject new scratch until the session can be retired.
func (self *recordPinScratch) Create(name string) (SidecarStoreWriter, error) {
	if err := self.problem(); err != nil {
		return nil, fmt.Errorf("record pin scratch unavailable: %w", err)
	}
	return self.SidecarStore.Create(name)
}

// Record cleanup debt even when an aborted writer drops its chunks.
func (self *recordPinScratch) Remove(name string) error {
	err := self.SidecarStore.Remove(name)
	if err != nil {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.failure == nil {
			self.failure = err
		}
	}
	return err
}

// Parent cancellation or network detachment stops new work before the run
// loop reaches its final wait. Same-network token replacement remains live.
func (self *recordPinHost) check() error {
	if id := self.host.recordEnrollment(); id == nil || *id != self.networkId || self.enrollment != nil && id != self.enrollment {
		return ErrSidecarClosed
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stopped {
		return ErrSidecarClosed
	}
	return nil
}

// Serialize permission to join with the transition to stopped.
func (self *recordPinHost) enter() error {
	if err := self.check(); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stopped {
		return ErrSidecarClosed
	}
	self.active.Add(1)
	return nil
}

// All local accesses and page readers in this operation have ended.
func (self *recordPinHost) leave() {
	self.active.Done()
}

// Call inside an admitted operation.
func (self *recordPinHost) keep(data *Blob) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.owned[data] = true
}

// Remain admitted until all files have been removed.
func (self *recordPinHost) drop(data *Blob) error {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.owned, data)
	}()
	return data.Close()
}

// Waiters join the same release, including concurrent host shutdown and logout.
func (self *recordPinHost) close() error {
	self.release.Do(func() {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.stopped = true
		}()
		// A stream, alarm, visitor or archive observer may itself be
		// closing us. Retire its owner without joining the caller.
		var payloadErr error
		if self.payload != nil {
			payloadErr = self.payload.close()
		}
		self.active.Wait()
		for data := range self.owned {
			data.Close()
		}
		self.owned = nil
		// Also retire the empty spill directory and files left by an
		// aborted writer. The startup sweep remains the crash backstop.
		_, self.cleanupErr = self.scratch.parent.removeDirectory(self.scratch.name)
		if payloadErr != nil {
			self.cleanupErr = errors.Join(self.cleanupErr, payloadErr)
		}
	})
	return self.cleanupErr
}

// Inspect InUse without refreshing Current or notifying any listeners.
// During a move the desired service can already be hosted while clients
// continue to use their previous local store. A provisional hosted route
// conveys no evidence of a completed switch.
func (self *recordPinHost) inUse() StorageMode {
	tracker := self.host.storeTracker()
	tracker.stateLock.Lock()
	mode, initialized, provisional := tracker.inUse.Mode, tracker.initialized, tracker.provisional
	tracker.stateLock.Unlock()
	if initialized && !provisional {
		return mode
	}
	record, err := self.host.storageStateRecord()
	if err == nil && record.StoreInUse != nil {
		return record.StoreInUse.Mode
	}
	return ""
}

// A mode can first arrive after Record was built, or change in place.
// Convert the installed generation. The durable file may already differ.
func (self *recordPinHost) load(ctx context.Context, reader *RecordReader, auth RecordAuthView, log *recordReadLog) error {
	useIndex := log.pinIndex != nil
	switch self.inUse() {
	case StorageModeHosted:
		useIndex = false
	case StorageModeIsland, StorageModeNetwork:
		member, ok := auth.Member(reader.sidecarId)
		if !ok {
			member, ok = auth.Sponsor(reader.sidecarId)
		}
		if ok {
			vault, known := auth.Vault(member)
			useIndex = useIndex || known && vault == log.logId
		}
	}
	if err := self.enter(); err != nil {
		return err
	}
	var cleanup error
	defer func() {
		self.leave()
		if cleanup != nil {
			reader.log.Warningf("[record]obsolete pin scratch was not removed: %s", cleanup)
		}
	}()
	if useIndex == (log.pinIndex != nil) {
		if !useIndex && log.pins == nil {
			pins, err := readRecordPinsOrdinary(reader.chain, log.logId)
			if err != nil {
				return err
			}
			log.pins = pins
		}
		return nil
	}
	if !useIndex {
		index := log.pinIndex
		pins, err := index.maps(ctx)
		if err != nil {
			return err
		}
		log.pinIndex, log.pins = nil, pins
		cleanup = self.drop(index.rows)
		return nil
	}
	var candidate *recordPinCandidate
	var err error
	if log.pins == nil {
		candidate, err = self.cold(ctx, reader, log.logId)
	} else {
		candidate, err = self.build(ctx, reader.sidecarId, recordMapPinSource(log.pins))
	}
	if err != nil {
		return err
	}
	// Preserve the old complete view even if Streams fails on this call.
	if log.pins != nil {
		for id, head := range log.pins.writerHeads {
			if chain := log.writerChains[id]; chain == nil || chain.head < head.Seq {
				candidate.index.retainedGap = true
				break
			}
		}
	}
	self.keep(candidate.index.rows)
	log.pinIndex, log.pins = candidate.index, candidate.summary
	return nil
}
