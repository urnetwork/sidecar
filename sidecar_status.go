// Status's HeadCheck half (CORE-M2-03, §5.4's SidecarStatus, §6.4): witnessed_at, the newest consistent witness, and
// the open UNVERIFIED auth pins, as AuthPin bytes, which `ur status` and §18.5's GetState show. They come from the
// network's §6.4 state, HeadStopState, which the transport builds (PROTO-M2-03) and installs here; with none
// installed, Status shows no witness and no pin.
//
// The same installed state also says when to stop sealing: the member replica's key client asks it before it seals, and
// its config follower hands it a fork (member_replica.go). A host that installs none is stopped by neither.
//
// On every leg: root Id, no connect type.

package sidecar

import (
	"bytes"
	"fmt"
	"sync"
	"time"
)

// What Status reads of §6.4's state. HeadStopState implements it. Safe for concurrent use.
type SidecarHeadCheckStatus interface {
	// The newest consistent witness. Zero: none yet.
	WitnessedAt() time.Time
	// The open UNVERIFIED auth pins, as AuthPin bytes. Empty: none.
	Unverified() [][]byte
}

// An installed state says here whether it checks the storage the network is on now, as a daemon's checks none that is
// hosted. One without this checks whatever it is installed for.
type sidecarHeadCheckRuns interface {
	runsHeadCheck() bool
}

// The installed §6.4 state, under its own lock.
type sidecarHeadCheckStatuses struct {
	stateLock sync.Mutex
	status    SidecarHeadCheckStatus
	// The join retires each key client's ability to seal before it removes the store's witness.
	sealGeneration uint64
	sealPaused     bool
	// A witness removed during the join must be replaced before sealing resumes.
	sealNeedsStatus bool
}

// Installs status as the network's §6.4 state that Status reads; the answer removes it, if it is still installed.
func (self *Sidecar) InstallHeadCheckStatus(status SidecarHeadCheckStatus) func() {
	self.headCheckStatuses.stateLock.Lock()
	self.headCheckStatuses.status = status
	if _, ok := status.(sidecarHeadCheckStops); ok {
		self.headCheckStatuses.sealNeedsStatus = false
	}
	self.headCheckStatuses.stateLock.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			self.headCheckStatuses.stateLock.Lock()
			defer self.headCheckStatuses.stateLock.Unlock()
			if self.headCheckStatuses.status == status {
				if _, ok := status.(sidecarHeadCheckStops); ok && self.headCheckStatuses.sealPaused {
					self.headCheckStatuses.sealNeedsStatus = true
				}
				self.headCheckStatuses.status = nil
			}
		})
	}
}

// Fills status's witnessed_at, UNVERIFIED pins and unwitnessed removals from the installed §6.4 state, copies sharing
// nothing.
func (self *Sidecar) fillHeadCheckStatus(status *SidecarStatus) {
	self.headCheckStatuses.stateLock.Lock()
	headCheck := self.headCheckStatuses.status
	self.headCheckStatuses.stateLock.Unlock()
	if headCheck == nil {
		return
	}
	if runs, ok := headCheck.(sidecarHeadCheckRuns); ok && !runs.runsHeadCheck() {
		return
	}
	status.Witnesses = true
	status.WitnessedAt = headCheck.WitnessedAt()
	for _, pin := range headCheck.Unverified() {
		status.Unverified = append(status.Unverified, bytes.Clone(pin))
	}
	if revoker, ok := headCheck.(interface{ UnwitnessedRevocations() []uint64 }); ok {
		status.UnwitnessedRevocations = revoker.UnwitnessedRevocations()
	}
}

// What the member replica asks of the installed §6.4 state, beside what Status reads. HeadStopState implements it. Safe
// for concurrent use.
type sidecarHeadCheckStops interface {
	SealAllowed(groupId Id) error
	ReportFork(fork HeadFork)
}

// What the installed §6.4 state has a person know beside what Status reads: asked apart, since a stop is judged against
// the network's config and not read from memory. HeadStopState implements it. Safe for concurrent use.
type sidecarHeadCheckHolds interface {
	SealStops() []*HeadStopError
	UnwitnessedRevocations() []uint64
}

// Why content this device had to seal waits (§6.4's stops row), one stop for each cause, and the log positions of the
// revocations this device signed that no other device has been seen to hold (its revoker row). Empty: none.
func (self *Sidecar) HeadCheckHolds() (stops []*HeadStopError, unwitnessedRevocations []uint64) {
	self.headCheckStatuses.stateLock.Lock()
	holds, ok := self.headCheckStatuses.status.(sidecarHeadCheckHolds)
	self.headCheckStatuses.stateLock.Unlock()
	if !ok {
		return nil, nil
	}
	return holds.SealStops(), holds.UnwitnessedRevocations()
}

// Hands the position of a revocation this device signed, once it landed, to the installed §6.4 state, which shows it
// unwitnessed, asks the network's other devices for it at once and until one holds it, and alarms where none does within
// the hour (its revoker row): a server that hides the revocation from every other device is seen. Nothing where no state
// is installed. A position tracked twice is tracked once.
func (self *Sidecar) trackRevocation(position uint64) {
	self.headCheckStatuses.stateLock.Lock()
	revoker, ok := self.headCheckStatuses.status.(interface{ TrackRevocation(position uint64) })
	self.headCheckStatuses.stateLock.Unlock()
	if ok && position != 0 {
		revoker.TrackRevocation(position)
	}
}

// The installed §6.4 state's stops, nil where none is installed.
func (self *Sidecar) headCheckStops() sidecarHeadCheckStops {
	self.headCheckStatuses.stateLock.Lock()
	defer self.headCheckStatuses.stateLock.Unlock()
	stops, _ := self.headCheckStatuses.status.(sidecarHeadCheckStops)
	return stops
}

// Sealing waits for the selected store's new clients. Returning to an earlier store also requires a fresh client.
func (self *Sidecar) pauseStoreJoinSealing() {
	statuses := &self.headCheckStatuses
	statuses.stateLock.Lock()
	defer statuses.stateLock.Unlock()
	statuses.sealGeneration++
	statuses.sealPaused = true
}

// The replacement follower has verified the active store, or enrollment changed and withdrew the replacement.
func (self *Sidecar) finishStoreJoinSealing(cancelled bool) {
	statuses := &self.headCheckStatuses
	statuses.stateLock.Lock()
	defer statuses.stateLock.Unlock()
	if cancelled {
		statuses.sealGeneration++
	}
	statuses.sealPaused = false
}

// Binds a group client to the generation permitted to seal, while reading that generation's live HeadCheck stops.
func (self *Sidecar) groupSealAllowed() func(Id) error {
	statuses := &self.headCheckStatuses
	statuses.stateLock.Lock()
	generation := statuses.sealGeneration
	statuses.stateLock.Unlock()
	return func(groupId Id) error {
		return self.headSealAllowedAt(groupId, &generation)
	}
}

var errHeadCheckStoreSeal = fmt.Errorf("%w: this key client needs the verified store's sealing state", ErrHeadStop)

// Whether new content may be sealed in the selected store, as the installed §6.4 state says.
func (self *Sidecar) headSealAllowed(groupId Id) error {
	return self.headSealAllowedAt(groupId, nil)
}

// Checks a hold, the store's sealing status, the optional generation and any stop for this group. A device held at a
// feature its release lacks seals nothing until it is updated, as at a fork (DESIGN-COMPUTE §16.6's hold), and no fork is
// reported for it, so the hold is read here.
func (self *Sidecar) headSealAllowedAt(groupId Id, generation *uint64) error {
	if hold := sidecarAuthorityHold(self.authority()); hold != nil {
		return fmt.Errorf("%w: %w", ErrHeadStop, hold)
	}
	statuses := &self.headCheckStatuses
	statuses.stateLock.Lock()
	blocked := statuses.sealPaused || statuses.sealNeedsStatus || (generation != nil && *generation != statuses.sealGeneration)
	stops, _ := statuses.status.(sidecarHeadCheckStops)
	statuses.stateLock.Unlock()
	if blocked {
		return errHeadCheckStoreSeal
	}
	if stops != nil {
		return stops.SealAllowed(groupId)
	}
	return nil
}

// Tells the installed §6.4 state that this device's log goes on past a recovery it refused. One installed later finds it
// at its first round.
func (self *Sidecar) endHeadRefusal() {
	if stops, ok := self.headCheckStops().(interface{ RefusalEnded() }); ok {
		stops.RefusalEnded()
	}
}

// Hands a fork found outside HeadCheck to the installed §6.4 state, which stops sealing in what it is in. Nothing takes
// it where none is installed, as on a host that runs no HeadCheck: the fork's own alarm was raised either way.
func (self *Sidecar) reportHeadFork(fork HeadFork) {
	if stops := self.headCheckStops(); stops != nil {
		stops.ReportFork(fork)
	}
}
