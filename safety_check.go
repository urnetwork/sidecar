//go:build !ios_extension && !sidecar_http

// The check on this device as its person sees it (DESIGN-COMPUTE §27.5, §27.10): whether it can run here, whether its
// files are here, how far they are, and why not. The page says it before automatic approvals are turned on, never after.
//
//	ready    the files are verified; it decides
//	needed   they aren't here. The device's first tainted run in auto mode brings them, or the person does (GetSafetyCheck)
//	getting  they are coming
//	failed   the last download ended without them, or the model doesn't start: the reason says which
//	none     it can't run here: the reason says why. Every request of this device's agents comes to the person
//
// Reading it asks the network nothing. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
)

// Where the check stands on this device.
type SafetyCheckStateId string

const (
	SafetyCheckReady   SafetyCheckStateId = "ready"
	SafetyCheckNeeded  SafetyCheckStateId = "needed"
	SafetyCheckGetting SafetyCheckStateId = "getting"
	SafetyCheckFailed  SafetyCheckStateId = "failed"
	SafetyCheckNone    SafetyCheckStateId = "none"
)

// Why the check isn't here.
type SafetyCheckReason string

const (
	// none: too little memory; no build for this device; a browser; this device may not approve for its person; the
	// release ships the check off.
	SafetyCheckReasonMemory      SafetyCheckReason = "memory"
	SafetyCheckReasonDevice      SafetyCheckReason = "device"
	SafetyCheckReasonBrowser     SafetyCheckReason = "browser"
	SafetyCheckReasonNoApprovals SafetyCheckReason = "no_approvals"
	SafetyCheckReasonOff         SafetyCheckReason = "off"
	// failed: the api can't be reached; no room; what came is not the release's file; the api holds no copy; the model
	// doesn't start.
	SafetyCheckReasonOffline SafetyCheckReason = "offline"
	SafetyCheckReasonSpace   SafetyCheckReason = "space"
	SafetyCheckReasonChanged SafetyCheckReason = "changed"
	SafetyCheckReasonAbsent  SafetyCheckReason = "absent"
	SafetyCheckReasonEngine  SafetyCheckReason = "engine"
)

// The check on this device.
type SafetyCheck struct {
	State  SafetyCheckStateId `json:"state"`
	Reason SafetyCheckReason  `json:"reason,omitempty"`
	// The size of its files, and how much of them is here.
	ByteCount     int64 `json:"byte_count"`
	DoneByteCount int64 `json:"done_byte_count"`
	// The model that checks, who made it and its license; empty where the release has none for this device.
	Model     string `json:"model,omitempty"`
	Publisher string `json:"publisher,omitempty"`
	License   string `json:"license,omitempty"`
}

// Why a fetch ended without the files.
func safetyCheckReasonOf(err error) SafetyCheckReason {
	switch {
	case errors.Is(err, ErrInferDownloadNoSpace):
		return SafetyCheckReasonSpace
	case errors.Is(err, ErrInferDownloadAbsent):
		return SafetyCheckReasonAbsent
	case errors.Is(err, ErrInferDownloadUnavailable):
		return SafetyCheckReasonOffline
	}
	return SafetyCheckReasonChanged
}

// The check on this Sidecar's device (see the file comment). An error where the network's signed state doesn't say yet
// whether this device may approve for its person.
func (self *Sidecar) SafetyCheck(ctx context.Context) (*SafetyCheck, error) {
	component, err := self.Safety()
	if err != nil {
		return nil, err
	}
	return component.Check(ctx)
}

// See SafetyCheck.
func (self *SafetyComponent) Check(ctx context.Context) (*SafetyCheck, error) {
	none := func(reason SafetyCheckReason) (*SafetyCheck, error) {
		return &SafetyCheck{State: SafetyCheckNone, Reason: reason}, nil
	}
	if self.modes == nil {
		return none(SafetyCheckReasonBrowser)
	}
	vault, err := self.vault()
	if err != nil {
		return nil, err
	}
	capable, err := self.sidecar.AutoCapable(vault.MemberId)
	if err != nil {
		return nil, err
	}
	if !capable {
		return none(SafetyCheckReasonNoApprovals)
	}
	scorer, store, checked := func() (SafetyScorer, *SafetyModelStore, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.scorer, self.store, self.checked
	}()
	if scorer == nil || store == nil {
		return none(SafetyCheckReasonDevice)
	}
	model, files, reason := store.fits(ctx)
	if reason != "" {
		return none(reason)
	}
	check := &SafetyCheck{State: SafetyCheckNeeded, Model: model.Name, Publisher: model.Publisher, License: model.License}
	for _, file := range files {
		check.ByteCount += file.file.ByteCount
	}
	if !checked && !store.Ready() {
		self.verify(ctx, store)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch {
	case store.Ready() && self.loadErr != nil:
		check.State, check.Reason, check.DoneByteCount = SafetyCheckFailed, SafetyCheckReasonEngine, check.ByteCount
	case store.Ready():
		check.State, check.DoneByteCount = SafetyCheckReady, check.ByteCount
	case self.fetching && self.fetchStarted:
		check.State, check.DoneByteCount = SafetyCheckGetting, min(self.fetchedByteCount, check.ByteCount)
	case self.fetchErr != nil:
		check.State, check.Reason, check.DoneByteCount = SafetyCheckFailed, safetyCheckReasonOf(self.fetchErr), min(self.fetchedByteCount, check.ByteCount)
	}
	return check, nil
}

// Whether the device can run its model, and its files; else why not.
func (self *SafetyModelStore) fits(ctx context.Context) (*SafetyManifestModel, []*safetyStoreFile, SafetyCheckReason) {
	if self.excluded != "" {
		return nil, nil, SafetyCheckReasonNoApprovals
	}
	model, _, files, err := self.selection(ctx)
	switch {
	case errors.Is(err, errSafetyMemory):
		return nil, nil, SafetyCheckReasonMemory
	case err != nil:
		return nil, nil, SafetyCheckReasonDevice
	case !model.Auto:
		return nil, nil, SafetyCheckReasonOff
	}
	return model, files, ""
}

// Brings the check's files now, on the person's word, and answers at once: SafetyCheck says how it goes. Nothing where
// they are here, coming or of no use here.
func (self *Sidecar) GetSafetyCheck(ctx context.Context) error {
	component, err := self.Safety()
	if err != nil {
		return err
	}
	check, err := component.Check(ctx)
	if err != nil {
		return err
	}
	if check.State == SafetyCheckNeeded || check.State == SafetyCheckFailed {
		component.fetchForPerson()
	}
	return nil
}

// Stops a download of the check's files that runs. What came stays for the next one.
func (self *Sidecar) CancelSafetyCheck() error {
	component, err := self.Safety()
	if err != nil {
		return err
	}
	component.stopFetch()
	return nil
}
