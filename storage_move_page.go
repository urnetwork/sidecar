//go:build !ios_extension && !sidecar_http

// What a host asks whose program can't move a storage, and which has another program that can: ur.io's page, whose smaller
// program opens no store itself (sidecar_page_whole_leg.go). Neither answer changes anything.

package sidecar

import (
	"slices"
	"strings"
)

// Whether this device has a storage of its own that may go to a plan's hosted storage now, or a move of it that isn't done:
// what is left to clean here is part of it.
func (self *StorageMoves) NeedsMover() bool {
	if self.open() != nil {
		return true
	}
	component := self.sidecar.storageComponent()
	if component == nil || component.held() == nil {
		return false
	}
	limits, known := self.sidecar.StorageLimits()
	return known && limits.StorageMoveOpen
}

// The move that this device began and that isn't done, nil for none. Its record says so, whether or not a mover runs here.
func (self *StorageMoves) Unfinished() *SidecarMigration {
	return self.open()
}

// The bytes of the store that this device holds, 0 for none and while they can't be read.
func (self *StorageMoves) HeldByteCount() int64 {
	component := self.sidecar.storageComponent()
	if component == nil {
		return 0
	}
	service := component.held()
	if service == nil {
		return 0
	}
	status, err := service.Status()
	if err != nil {
		return 0
	}
	return status.StoreBytes
}

// Whether nothing is left for a mover: the network's storage is with the hosted store, no move of this device's is under
// way, and no store is open here. False as long as any of that isn't known, as before the records can be read.
func (self *StorageMoves) MoverDone() bool {
	engine := self.sidecar.StorageMigrations()
	if engine == nil {
		return false
	}
	if _, err := engine.List(); err != nil || self.open() != nil {
		return false
	}
	component := self.sidecar.storageComponent()
	if component == nil || component.held() != nil {
		return false
	}
	state := self.sidecar.StorageStatus()
	return !state.ModeUnknown && state.Mode == string(StorageModeHosted)
}

// The first session that answers on this device now, and how many there are: a program's end would cut them off.
func (self *StorageMoves) SessionInWay() (name string, count int) {
	running := self.sidecar.runningSessions()
	if len(running) == 0 {
		return "", 0
	}
	return running[0].Name(), len(running)
}

// The sessions that answer on this device now, in an order that stays.
func (self *Sidecar) runningSessions() []HarnessAgent {
	component, err := sidecarComputeComponent[sidecarHarness](self, harnessComponentName)
	if err != nil {
		return nil
	}
	running := []HarnessAgent{}
	for _, agent := range component.harness.Agents() {
		if agent.Running() {
			running = append(running, agent)
		}
	}
	slices.SortFunc(running, func(a HarnessAgent, b HarnessAgent) int { return strings.Compare(a.Id().String(), b.Id().String()) })
	return running
}
