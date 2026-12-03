// T2's push sequence ceiling (the root's StorageSequenceCeiling): a held store's sequence control file as a value that
// outlives the StorageMemory it is handed to, so a test restarts a memory on it as a holder restarts on its disk. A
// write that returns nil is durable, as the backend's synced control file is. Faults are counted ahead: the next
// writes fail before they land, or land and lose their answer, as a sync that fails after its rename does. Safe for
// concurrent use.

package sidecartest

import (
	"errors"
	"slices"
	"sync"
)

// What a failing write of the fake answers.
var ErrFakeSequenceCeilingWrite = errors.New("fake sequence ceiling: the write failed")

type FakeSequenceCeiling struct {
	stateLock sync.Mutex
	ceiling   uint64
	// every ceiling that landed, in order
	writes []uint64
	// the next writes that fail before landing, and those that land and fail
	failBeforeCount int
	failAfterCount  int
	readErr         error
}

// A ceiling holding ceiling, 0 for a store that has none yet.
func NewFakeSequenceCeiling(ceiling uint64) *FakeSequenceCeiling {
	return &FakeSequenceCeiling{ceiling: ceiling}
}

func (self *FakeSequenceCeiling) ReadSequenceCeiling() (uint64, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.readErr != nil {
		return 0, self.readErr
	}
	return self.ceiling, nil
}

// A ceiling lower than the one held is a bug in its caller, which the fake refuses as it refuses a fault.
func (self *FakeSequenceCeiling) WriteSequenceCeiling(ceiling uint64) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if 0 < self.failBeforeCount {
		self.failBeforeCount -= 1
		return ErrFakeSequenceCeilingWrite
	}
	if ceiling < self.ceiling {
		return errors.New("fake sequence ceiling: a lower ceiling than the one written")
	}
	self.ceiling = ceiling
	self.writes = append(self.writes, ceiling)
	if 0 < self.failAfterCount {
		self.failAfterCount -= 1
		return ErrFakeSequenceCeilingWrite
	}
	return nil
}

// The ceiling as a restart would read it.
func (self *FakeSequenceCeiling) Ceiling() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.ceiling
}

// Every ceiling that landed, in order.
func (self *FakeSequenceCeiling) Writes() []uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.writes)
}

// The next count writes fail and change nothing.
func (self *FakeSequenceCeiling) FailWritesBeforeLanding(count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.failBeforeCount = count
}

// The next count writes land, so a restart reads them, and answer an error.
func (self *FakeSequenceCeiling) FailWritesAfterLanding(count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.failAfterCount = count
}

// Every read answers err until it is set back to nil.
func (self *FakeSequenceCeiling) FailReads(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.readErr = err
}
