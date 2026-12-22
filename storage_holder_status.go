//go:build !sidecar_http && !sidecar_page && !ios_extension

// What the holder of a store another device holds reports of it (§11.13.1's status row, GET /evs/v1/store/status; §5.4's
// StoreBytes, CapBytes, DiskBytes, FreeBytes and Full): how a device that refused nothing itself says "Storage full on
// nas", and how its mail receiver answers a sender while the store has no room.
//
//	read     when the holder answers again after it was away, at a foreground or the person's retry (RetryStoreHolder),
//	         and after each answer that may have refused for want of room; one read at a time, a call meanwhile owing one
//	again    every HolderStatusInterval while the report says full, or the holder still counts its store
//	kept     the last report stays while the holder is away, as §5.4 has it, and goes with the store
//	full     as the holder's own service decides it (StorageCap.CapRefusal): at the cap, or the disk's free space under
//	         the reserve

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// A remote store's reading of its holder's status, under the store's stateLock.
type storageHolderReport struct {
	ctx         context.Context
	cancel      context.CancelFunc
	evsSettings *EvsSettings
	interval    time.Duration

	// the last report, nil before one
	last *SessionStoreStatus
	// a read is owed, and the goroutine that makes them runs
	owed    bool
	reading bool
	// ends the wait for the next read, nil while none waits
	stopWaiting func() bool
}

// Readies the reading, before the store's first dial.
func (self *storageHolderReport) init(evsSettings *EvsSettings, settings *SidecarStorageSettings) {
	self.ctx, self.cancel = context.WithCancel(context.Background())
	self.evsSettings = evsSettings
	self.interval = DefaultSidecarStorageSettings().Device.HolderStatusInterval
	if settings.Device != nil && 0 < settings.Device.HolderStatusInterval {
		self.interval = settings.Device.HolderStatusInterval
	}
}

// Whether the store refuses what adds payload, by its holder's own figures.
func (self *SessionStoreStatus) full() bool {
	return 0 < self.CapBytes && self.CapBytes <= self.StoreBytes || self.FreeBytes < self.ReserveBytes
}

// Whether an answer may refuse for want of room, so the holder's status is worth asking: 403 QUOTA_LIMIT, as §11.13.1
// has it, or an upload's 429. The body is the caller's and is not read here.
func storageAnswerMayBeFull(request *http.Request, response *http.Response) bool {
	if response == nil || request.URL.Path == StorageStatusRoute {
		return false
	}
	return response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusTooManyRequests
}

// Reads the holder's status soon, on a goroutine of its own. It never blocks.
func (self *storageRemoteStore) askReport() {
	start := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false
		}
		self.report.owed = true
		if self.report.stopWaiting != nil {
			self.report.stopWaiting()
			self.report.stopWaiting = nil
		}
		if self.report.reading {
			return false
		}
		self.report.reading = true
		return true
	}()
	if start {
		go self.readReports()
	}
}

// Reads the status until none is owed.
func (self *storageRemoteStore) readReports() {
	for {
		owed := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			owed := self.report.owed && !self.closed
			self.report.owed = false
			self.report.reading = owed
			return owed
		}()
		if !owed {
			return
		}
		endpoint := StorageEndpoint{Url: StorageServiceUrl, Transport: self.transport, PeerAuthenticated: true}
		status, err := SessionStoreStatusOf(self.report.ctx, endpoint, self.report.evsSettings, self.clock)
		self.takeReport(status, err)
	}
}

// Keeps a report, raising the storage event where it moved, and waits to ask again while the store is full or still
// counted. A read that failed keeps the last one.
func (self *storageRemoteStore) takeReport(status *SessionStoreStatus, err error) {
	changed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false
		}
		changed := false
		if err == nil {
			last := self.report.last
			changed = last == nil || last.StoreBytes != status.StoreBytes || last.CapBytes != status.CapBytes ||
				last.DiskBytes != status.DiskBytes || last.FreeBytes != status.FreeBytes || last.full() != status.full()
			self.report.last = status
		}
		last := self.report.last
		if self.report.stopWaiting != nil {
			self.report.stopWaiting()
			self.report.stopWaiting = nil
		}
		if errors.Is(err, ErrSessionStoreCounting) || last != nil && last.full() {
			self.report.stopWaiting = self.clock.AfterFunc(self.report.interval, self.askReport)
		}
		return changed
	}()
	if changed {
		self.announce()
	}
}

// Fills the fields the holder reports into state, which is this store's.
func (self *storageRemoteStore) fillReport(state *SidecarStorageState) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if held := self.heldFormat2; held != nil && !self.closed {
		state.Format2, state.Format2Purge, state.Format2Drop = held.On, held.Purge, held.Drop
	}
	last := self.report.last
	if last == nil || self.closed {
		return
	}
	state.StoreBytes, state.CapBytes = last.StoreBytes, last.CapBytes
	state.DiskBytes, state.FreeBytes = last.DiskBytes, last.FreeBytes
	state.Full = last.full()
}

// Ends the reading with the store.
func (self *storageRemoteStore) endReport() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.report.stopWaiting != nil {
		self.report.stopWaiting()
		self.report.stopWaiting = nil
	}
	self.report.cancel()
}
