// The enclaves in the person's own cloud that only this process can still finish (QD-1669): from the pass their evidence
// got, which spends its nonce, until they are admitted and hold their settings. Ending the process before then loses
// them, though their machines stand in the person's cloud account. The wizard keeps the marks (cloud_enclave_create.go);
// an app asks before Quit, and a daemon neither idles out nor restarts for an update over one.

package sidecar

import (
	"sync"
	"time"
)

// A Sidecar's marks, by stack, each with its evidence's time. The zero value holds none.
type sidecarUnfinishedEnclaves struct {
	stateLock sync.Mutex
	stackIds  map[Id]time.Time
}

// Marks stackId from since on. A mark that stands keeps its time.
func (self *sidecarUnfinishedEnclaves) add(stackId Id, since time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stackIds == nil {
		self.stackIds = map[Id]time.Time{}
	}
	if _, ok := self.stackIds[stackId]; !ok {
		self.stackIds[stackId] = since
	}
}

// Takes stackId's mark away.
func (self *sidecarUnfinishedEnclaves) remove(stackId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.stackIds, stackId)
}

// Whether a mark stands that was set after after.
func (self *sidecarUnfinishedEnclaves) since(after time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, since := range self.stackIds {
		if after.Before(since) {
			return true
		}
	}
	return false
}

// Whether ending this process now loses an enclave that is being made in the person's own cloud: its evidence has
// passed and it is not yet admitted with its settings, also while it only waits for an Owner's or Admin's yes. Before
// its evidence a create goes on later, so it does not count. What is left of a lost one is CloudStackStatus.Unfinished.
func (self *Sidecar) EndingLosesEnclave() bool {
	return self.unfinishedEnclaves.since(time.Time{})
}
