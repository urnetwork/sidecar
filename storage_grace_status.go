//go:build !ios_extension

// A downgrade's grace as an Owner's device sees it (§5.4's SidecarStorageState; §20.7; owner decision 816; FS-136's
// device notices): the grace source fills GraceKind, GraceEnd and GraceWarning from the limits api last gave
// (StorageLimits, storage-daemon-core's cache, with no I/O), and on an Owner's device raises a storage event once at
// each warning lead before the end:
//
//	lapse    30, 7 and 1 days before the end (a kind api does not know yet reads as a lapse, QD-1549)
//	chosen   7 and 1 days before the end
//	change   30, 7 and 1 days before Pro’s migration ends (QD-1933)
//
// Each warning raised is kept by its key (network, kind, end and lead) in grace.notices beside storage.state, so a
// restart raises none again, and a file that does not read counts as empty, a warning twice rather than never; so does
// one that does not write, on a full disk say, where this source raises the warning once and tries the file again at each
// check. A device that was away past several leads raises the newest one alone. An end that moves keys anew, since its
// warnings then fall on new days. Paying or upgrading clears the grace, which clears the fields; the kept keys stay,
// since a later grace has a later end.
//
// The storage component runs the source while the instance is open (storage_component.go): it starts it at each Open
// transition, checks it again at each limits answer and closes it at the lock. Whether this device is an Owner's is
// the caller's to answer; the component reads it from the verified config as §7.9's store designation reads "an Owner's
// device" (storageGraceOwnerDevice). With no answer, or no verified config yet, no warning is raised, failing closed,
// and the fields still show, since every device's storage screen states the grace. GraceReason alone does not: api gives
// it to an Owner's or a Billing admin's device only (§20.7), so on any other it stays "".

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// grace.notices, beside storage.state in the network's storage directory.
const (
	storageGraceNoticesFileName = "grace.notices"
	storageGraceNoticesVersion  = 1
	// a few keys a grace: one past this is not the file
	storageGraceNoticesMaxByteCount = 64 * 1024
	// the keys kept, oldest dropped first
	storageGraceNoticesMaxKeys = 64
)

// The leads before a grace's end at which an Owner's device is warned, longest first (§20.7; owner decision 816).
func StorageGraceWarningLeads(kind string) []time.Duration {
	day := 24 * time.Hour
	if kind == StorageGraceKindChosen {
		return []time.Duration{7 * day, 1 * day}
	}
	return []time.Duration{30 * day, 7 * day, 1 * day}
}

// The grace limits give: its kind, lapse where api names none yet, and end; false outside a grace or for an end with
// no kind, which SidecarApi.Limits refuses.
func storageGraceOf(limits *QuotaLimits) (string, time.Time, bool) {
	if limits == nil || limits.GraceEndTime == nil || limits.GraceEndTime.IsZero() {
		return "", time.Time{}, false
	}
	switch limits.GraceKind {
	case StorageGraceKindChosen, StorageGraceKindChange:
		return limits.GraceKind, *limits.GraceEndTime, true
	case StorageGraceKindLapse, "":
		return StorageGraceKindLapse, *limits.GraceEndTime, true
	}
	return "", time.Time{}, false
}

// The next warning after now, zero when none is left.
func storageGraceNextWarning(kind string, end time.Time, now time.Time) time.Time {
	for _, lead := range StorageGraceWarningLeads(kind) {
		if at := end.Add(-lead); now.Before(at) {
			return at
		}
	}
	return time.Time{}
}

// The newest lead passed by now, false while none has.
func storageGraceDueLead(kind string, end time.Time, now time.Time) (time.Duration, bool) {
	leads := StorageGraceWarningLeads(kind)
	for index := len(leads) - 1; 0 <= index; index -= 1 {
		if !now.Before(end.Add(-leads[index])) {
			return leads[index], true
		}
	}
	return 0, false
}

// A warning's key.
func storageGraceNoticeKey(networkId Id, kind string, end time.Time, lead time.Duration) string {
	return fmt.Sprintf("%s/%s/%d/%d", networkId, kind, end.UnixMilli(), int64(lead/time.Hour))
}

// What grace.notices holds.
type storageGraceNotices struct {
	Version int      `json:"version"`
	Keys    []string `json:"keys"`
}

// The grace source and its warnings. Safe for concurrent use.
type StorageGraceStatus struct {
	sidecar *Sidecar
	isOwner func() bool

	stateLock sync.Mutex
	closed    bool
	// the grace the last check saw, so a change schedules a check
	lastKind string
	lastEnd  time.Time
	// the timer to the next warning; nil while none waits
	stopTimer func() bool
	// serializes checks
	checkLock sync.Mutex
	// the last warning raised whose key grace.notices did not take, under checkLock
	unkeptKey    string
	removeSource func()
}

// Registers the grace source on sidecar and checks for a warning due now. isOwner answers whether this device is an
// Owner's (nil: never, so no warning is raised). The answer's Close removes it.
func NewStorageGraceStatus(sidecar *Sidecar, isOwner func() bool) *StorageGraceStatus {
	status := &StorageGraceStatus{sidecar: sidecar, isOwner: isOwner}
	status.removeSource = sidecar.RegisterStorageStatusSource("grace", status.fill)
	status.Check()
	return status
}

// Whether this device is an Owner's, the devices §20.7's warnings reach: in the newest verified config, a standing
// member device of a member whose role is Owner, read as §7.9's store designation reads "an Owner's device"
// (ConfigState.anyMemberDevice: not read_only, no agents' enclave and no paired device), in the state the designation
// reads (verifiedConfigState). False while no verified config stands, so a warning waits for one rather than reaching a
// device that is no Owner's.
func (self *Sidecar) storageGraceOwnerDevice() bool {
	identity := self.currentIdentity()
	if identity == nil {
		return false
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return false
	}
	signer := ConfigSigner{Kind: ConfigSignerSidecar, SidecarId: identity.SidecarId}
	_, owner := state.anyMemberDevice([]ConfigSigner{signer}, self.clock.Now().UnixMilli(), func(_ Id, _ Id, role bridge.MemberRole) bool {
		return role == bridge.MemberRole_MEMBER_ROLE_OWNER
	})
	return owner
}

// Whether this device is an Owner's, as storageGraceOwnerDevice reads it: the apps' migration bar shows an Owner's lines
// by it (DESIGN-UI.md ST1, ST12, ST17), a remote app through storage.status's owner_device and an app's own core
// directly (QD-1877). It grants nothing: every act checks its signer again.
func (self *Sidecar) StorageOwnerDevice() bool {
	return self.storageGraceOwnerDevice()
}

// The source: the grace's fields from the cached limits, with no I/O. A grace that moved starts a check on a goroutine
// of its own, since a source must not raise.
func (self *StorageGraceStatus) fill(state *SidecarStorageState) {
	limits, _ := self.sidecar.StorageLimits()
	kind, end, ok := storageGraceOf(limits)
	if ok {
		state.GraceKind = kind
		if kind == StorageGraceKindLapse {
			state.GraceReason = self.sidecar.storageGraceReason()
		}
		state.GraceEnd = end
		state.GraceWarning = storageGraceNextWarning(kind, end, self.sidecar.clock.Now())
	}
	self.stateLock.Lock()
	changed := !self.closed && (kind != self.lastKind || !end.Equal(self.lastEnd))
	if changed {
		self.lastKind, self.lastEnd = kind, end
	}
	self.stateLock.Unlock()
	if changed {
		go self.Check()
	}
}

// Raises the warning due now, once, on an Owner's device, and waits for the next one. Nothing once closed: a check its
// timer or a moved grace started before the Close raises nothing after it.
func (self *StorageGraceStatus) Check() {
	self.checkLock.Lock()
	defer self.checkLock.Unlock()
	self.stateLock.Lock()
	closed := self.closed
	self.stateLock.Unlock()
	if closed {
		return
	}
	limits, _ := self.sidecar.StorageLimits()
	kind, end, ok := storageGraceOf(limits)
	now := self.sidecar.clock.Now()
	self.stateLock.Lock()
	self.lastKind, self.lastEnd = kind, end
	self.stateLock.Unlock()
	if ok {
		if err := self.raiseDue(kind, end, now); err != nil {
			self.sidecar.log.Warningf("[storage]a grace warning was not raised: %s", err)
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return
	}
	if self.stopTimer != nil {
		self.stopTimer()
		self.stopTimer = nil
	}
	if !ok {
		return
	}
	if next := storageGraceNextWarning(kind, end, now); !next.IsZero() {
		self.stopTimer = self.sidecar.clock.AfterFunc(next.Sub(now), self.Check)
	}
}

// Raises the newest lead passed unless its key is kept, keeping it first, so a kill between the two raises none
// rather than two. One whose key does not write is raised all the same, once by this source.
func (self *StorageGraceStatus) raiseDue(kind string, end time.Time, now time.Time) error {
	lead, due := storageGraceDueLead(kind, end, now)
	if !due || !now.Before(end) || self.isOwner == nil || !self.isOwner() {
		return nil
	}
	store, networkId, err := self.sidecar.storageStateStore()
	if errors.Is(err, errStorageStateNoNetwork) {
		return nil
	}
	if err != nil {
		return err
	}
	notices, err := readStorageGraceNotices(store)
	if err != nil {
		// a file that does not read would hold back every warning until the hosted copies are deleted: one warning
		// raised twice is the smaller harm, and the write below replaces it
		self.sidecar.log.Warningf("[storage]the grace warnings already raised are not known, so the one due is raised: %s", err)
		notices = &storageGraceNotices{Version: storageGraceNoticesVersion}
	}
	key := storageGraceNoticeKey(networkId, kind, end, lead)
	if slices.Contains(notices.Keys, key) {
		return nil
	}
	// the leads passed before this one are spent with it
	for _, earlier := range StorageGraceWarningLeads(kind) {
		if lead < earlier {
			if earlierKey := storageGraceNoticeKey(networkId, kind, end, earlier); !slices.Contains(notices.Keys, earlierKey) {
				notices.Keys = append(notices.Keys, earlierKey)
			}
		}
	}
	notices.Keys = append(notices.Keys, key)
	if excess := len(notices.Keys) - storageGraceNoticesMaxKeys; 0 < excess {
		notices.Keys = notices.Keys[excess:]
	}
	err = writeStorageGraceNotices(store, notices)
	if self.unkeptKey == key {
		// raised by an earlier check, which could not keep it
		return nil
	}
	if err != nil {
		// a disk with no room would hold back every warning until the hosted copies are deleted
		self.unkeptKey = key
		self.sidecar.log.Warningf("[storage]a grace warning raised is not kept, so a restart raises it again: %s", err)
	}
	state := self.sidecar.StorageStatus()
	self.sidecar.emitEvent(SidecarEvent{Kind: SidecarEventStorage, Storage: state})
	return nil
}

// Removes the source and stops the timer.
func (self *StorageGraceStatus) Close() {
	self.stateLock.Lock()
	self.closed = true
	if self.stopTimer != nil {
		self.stopTimer()
		self.stopTimer = nil
	}
	self.stateLock.Unlock()
	self.removeSource()
}

// grace.notices, empty where none is there.
func readStorageGraceNotices(store SidecarStore) (*storageGraceNotices, error) {
	reader, err := store.Open(storageGraceNoticesFileName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return &storageGraceNotices{Version: storageGraceNoticesVersion}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: grace.notices: %w", ErrSidecarStoreFailed, err)
	}
	defer reader.Close()
	content, err := io.ReadAll(io.LimitReader(reader, storageGraceNoticesMaxByteCount+1))
	if err != nil {
		return nil, fmt.Errorf("%w: grace.notices: %w", ErrSidecarStoreFailed, err)
	}
	if storageGraceNoticesMaxByteCount < len(content) {
		return nil, fmt.Errorf("%w: grace.notices is too long", ErrSidecarStoreFailed)
	}
	notices := &storageGraceNotices{}
	if err := json.Unmarshal(content, notices); err != nil || notices.Version != storageGraceNoticesVersion {
		return nil, fmt.Errorf("%w: grace.notices does not decode", ErrSidecarStoreFailed)
	}
	return notices, nil
}

// Writes grace.notices, durably.
func writeStorageGraceNotices(store SidecarStore, notices *storageGraceNotices) error {
	notices.Version = storageGraceNoticesVersion
	content, err := json.Marshal(notices)
	if err != nil {
		return err
	}
	writer, err := store.Create(storageGraceNoticesFileName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return err
	}
	return writer.Commit()
}
