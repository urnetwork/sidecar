// When a member's browsers last ran, as this device reads and shows it (§7.10's stale row): the view the clients install,
// and what its last answer said, for the device list, which waits for no read.

package sidecar

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"
)

// The view and its newest answers, under their own lock.
type sidecarWorkerUses struct {
	stateLock sync.Mutex
	view      SidecarWorkerUseView
	// the newest answer of each Worker that was read, and when the last read for the list began
	uses   map[Id]SidecarWorkerUse
	readAt time.Time
	reads  bool
	// when each Worker was last read, whatever the answer said of it, and when a read for a person's yes last failed
	// (identity_signs_out.go)
	readAts  map[Id]time.Time
	failedAt time.Time
}

// Installs view as what says when page Workers last ran, replacing any before; the answer removes it, if it is still the
// installed one. The clients install their gkm client; a test installs a fake.
func (self *Sidecar) InstallWorkerUseView(view SidecarWorkerUseView) func() {
	func() {
		self.workerUses.stateLock.Lock()
		defer self.workerUses.stateLock.Unlock()
		self.workerUses.view, self.workerUses.readAt = view, time.Time{}
		self.workerUses.readAts, self.workerUses.failedAt = nil, time.Time{}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			self.workerUses.stateLock.Lock()
			defer self.workerUses.stateLock.Unlock()
			if self.workerUses.view == view {
				self.workerUses.view = nil
			}
		})
	}
}

// The installed view, nil for none.
func (self *Sidecar) workerUseView() SidecarWorkerUseView {
	self.workerUses.stateLock.Lock()
	defer self.workerUses.stateLock.Unlock()
	return self.workerUses.view
}

// Reads when each of workerIds last ran, and keeps it for the device list. Empty with no view. An answer naming a Worker
// it was not asked about is the view's fault.
func (self *Sidecar) readWorkerUses(ctx context.Context, workerIds []Id) (map[Id]SidecarWorkerUse, error) {
	view := self.workerUseView()
	if view == nil || len(workerIds) == 0 {
		return map[Id]SidecarWorkerUse{}, nil
	}
	answer, err := view.WorkerUses(ctx, workerIds)
	if err != nil {
		return nil, err
	}
	uses := map[Id]SidecarWorkerUse{}
	for _, use := range answer {
		if use == nil || !slices.Contains(workerIds, use.WorkerId) {
			return nil, errors.New("the answer names a device it was not asked about")
		}
		uses[use.WorkerId] = *use
	}
	self.workerUses.stateLock.Lock()
	defer self.workerUses.stateLock.Unlock()
	if self.workerUses.uses == nil {
		self.workerUses.uses = map[Id]SidecarWorkerUse{}
	}
	if self.workerUses.readAts == nil {
		self.workerUses.readAts = map[Id]time.Time{}
	}
	now := self.clock.Now()
	self.workerUses.failedAt = time.Time{}
	for _, workerId := range workerIds {
		self.workerUses.readAts[workerId] = now
		if use, ok := uses[workerId]; ok {
			self.workerUses.uses[workerId] = use
		} else {
			delete(self.workerUses.uses, workerId)
		}
	}
	return uses, nil
}

// Fills in when the browsers among devices last ran, as the newest read said, and has it read again where that is
// WorkerUseReadInterval old. One by which a browser became stale, or is it no longer, raises SidecarEventState with the state
// as it is, on which lists of devices are read again.
func (self *Sidecar) setWorkerUses(devices []MemberDevice, pageIds []Id) {
	if len(pageIds) == 0 {
		return
	}
	now := self.clock.Now()
	due := func() bool {
		self.workerUses.stateLock.Lock()
		defer self.workerUses.stateLock.Unlock()
		for index := range devices {
			if use, ok := self.workerUses.uses[devices[index].SidecarId]; ok && slices.Contains(pageIds, use.WorkerId) {
				devices[index].LastChange = use.LastChange
				if use.Stale && devices[index].State == MemberDeviceLive {
					devices[index].State = MemberDeviceStale
				}
			}
		}
		if self.workerUses.view == nil || self.workerUses.reads ||
			!self.workerUses.readAt.IsZero() && now.Sub(self.workerUses.readAt) < self.settings.alarmSettings().WorkerUseReadInterval {
			return false
		}
		self.workerUses.reads, self.workerUses.readAt = true, now
		return true
	}()
	if due {
		go func() {
			// kept to this read without connect, which the browser's core has through operator-core alone (§18.10)
			defer func() {
				if r := recover(); r != nil {
					self.log.Errorf("[identity]reading when the browsers last ran panicked: %v", r)
				}
			}()
			self.readWorkerUsesForList(pageIds)
		}()
	}
}

// Reads anew when the browsers on the device list last ran, within a short time, and tells the list's watchers where a stale one
// changed.
func (self *Sidecar) readWorkerUsesForList(pageIds []Id) {
	stale := func() map[Id]bool {
		self.workerUses.stateLock.Lock()
		defer self.workerUses.stateLock.Unlock()
		staleIds := map[Id]bool{}
		for _, pageId := range pageIds {
			staleIds[pageId] = self.workerUses.uses[pageId].Stale
		}
		return staleIds
	}
	before := stale()
	ctx, cancel := context.WithTimeout(self.ctx, self.settings.alarmSettings().WorkerUseReadTimeout)
	defer cancel()
	_, err := func() (map[Id]SidecarWorkerUse, error) {
		// also where the view panics, or no later list would have it read again
		defer func() {
			self.workerUses.stateLock.Lock()
			defer self.workerUses.stateLock.Unlock()
			self.workerUses.reads = false
		}()
		return self.readWorkerUses(ctx, pageIds)
	}()
	if err != nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[identity]when the browsers last ran was not read: %v", err)
		}
		return
	}
	if maps.Equal(before, stale()) {
		return
	}
	event := func() SidecarEvent {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return SidecarEvent{Kind: SidecarEventState, Generation: self.lifecycle.generation, State: self.lifecycle.state, Reason: self.lifecycle.reason}
	}()
	self.emitEvent(event)
}
