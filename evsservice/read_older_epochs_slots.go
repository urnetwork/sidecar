// How many searches through a cut-over's map and tail one network's reads make at once in a process
// (EvsSettings.ReadPathMapConcurrency; §11.9's epochs row). A request of a few hundred bytes may ask for up to
// ReadPathMapMaxByteCount of them, each part in a spool while it is scanned, so without a bound the reads of one network
// would fill a hosted process's disk and take its line to the store from every other network's. A search past the bound
// waits under its request's ctx and holds nothing meanwhile. One that has its slot needs no other to go on, so no two wait
// for each other.

package evsservice

import (
	"context"
	"fmt"
	"sync"

	"github.com/urnetwork/sidecar"
)

// The slots of each network whose reads search now. The zero value is ready. Safe for concurrent use.
type pathMapSlots struct {
	stateLock sync.Mutex
	networks  map[sidecar.Id]*networkPathMapSlots
}

// One network's slots.
type networkPathMapSlots struct {
	// one value for each search that goes on
	taken chan struct{}
	// the searches that go on or wait, the last of which takes the network out of the map
	userCount int
}

// Takes one of the network's concurrency slots, waiting under ctx while all are taken. The caller calls give once.
func (self *pathMapSlots) take(ctx context.Context, networkId sidecar.Id, concurrency int) (give func(), err error) {
	slots := func() *networkPathMapSlots {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		slots := self.networks[networkId]
		if slots == nil {
			slots = &networkPathMapSlots{taken: make(chan struct{}, concurrency)}
			if self.networks == nil {
				self.networks = map[sidecar.Id]*networkPathMapSlots{}
			}
			self.networks[networkId] = slots
		}
		slots.userCount += 1
		return slots
	}()
	leave := func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		slots.userCount -= 1
		if slots.userCount == 0 {
			delete(self.networks, networkId)
		}
	}
	select {
	case slots.taken <- struct{}{}:
		return func() {
			<-slots.taken
			leave()
		}, nil
	case <-ctx.Done():
		leave()
		return nil, fmt.Errorf("a read waiting for one of its network's %d searches of a path map: %w", concurrency, ctx.Err())
	}
}
