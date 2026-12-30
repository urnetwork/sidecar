//go:build !sidecar_http && !ios_extension

// Between a person's yes to a full copy and the copy's taking over (storage_take_over.go; owner decision 1654): one new holder,
// however many copies and Owners there are, and nobody signed out for a copy that couldn't go on.
//
//	ready    the copy's device checks all that it will need, and leaves the copy as it was: its answer is that it could
//	ends     this device signs the removal of the lost holder, keeps it (storage.copies), and hands it to our servers with the
//	         device that goes on. They write both in one act and take one such device for each lost holder, so the second of two
//	         yeses is refused by the name of the first one's device, though none of the devices reaches another
//	         (POST /network/remove-client's storage_to). An enclave's starts are signed out one by one: the oldest of them
//	         stands for the storage, whoever asks, and goes first
//	again    an answer of our servers that got lost may have been a yes, so the same bytes go again until one comes. Where the
//	         holder answers meanwhile nothing of it arrived, and the taking over ends
//	first    a yes that comes later for the same copy is the first one's again. For another copy it is refused until the
//	         device that went on is itself removed from the network
//
// Our servers learn which device goes on in whose place, and no more.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

var (
	// our servers may have ended the lost holder's sign-in, and their answer didn't come
	errStorageHolderEndWaits = errors.New("storage: our servers haven't answered whether the lost device is signed out")
	// it is signed out, and still answers for now
	errStorageHolderEnds = errors.New("storage: the lost device answers though its sign-in ended")
)

// Which device's storage goes on where, for our servers: the sign-in that ends, by which they know the lost holder, and the
// device that goes on.
type storageSuccession struct {
	HolderId    Id
	SuccessorId Id
}

// Our servers had SuccessorId go on with the storage before.
type storageSuccessorError struct {
	SuccessorId Id
}

// Its words, with no name.
func (self *storageSuccessorError) Error() string {
	return "storage: another device went on with the network's storage before"
}

// Whether this device's copy, or the storage that it had before, could go on in the lost holder's place now, as ask has it.
// Under takeLock. Nothing is kept or changed, and any error is why it couldn't.
func (self *Sidecar) checkStorageTakeReady(ctx context.Context, state *ConfigState, inUse StorageStoreRef, record *storageCopiesRecord, ask *storageTakeAsk) error {
	left, stop, err := self.checkStorageTakeContent(ctx, ask)
	if err != nil {
		return err
	}
	lost := make(chan error, 1)
	go func() { lost <- self.checkStorageHolderLost(ctx, state, ask.HolderId, "the device with that copy") }()
	elsewhere := self.checkStorageElsewhere(ctx, state, inUse)
	if err := <-lost; err != nil {
		return err
	}
	if elsewhere != nil {
		return elsewhere
	}
	take := &storageTake{Ask: ask, Left: left}
	if left != nil {
		sequencer, networkId, err := self.pushedLog()
		if err != nil {
			return err
		}
		_, err = self.checkedStorageTakeRun(ctx, sequencer, networkId, take)
		return err
	}
	if stop != nil {
		// a pass that still waits for the lost holder
		stop()
	}
	return self.checkStorageCopyReady(ctx, record.Own, take)
}

// Whether what ask was shown is what this device has: who its log was stopped for where it is the storage from before a move,
// nil for a copy, and what ends the copy's pass that runs, nil for none.
func (self *Sidecar) checkStorageTakeContent(ctx context.Context, ask *storageTakeAsk) (left *storageTakeLeft, stop context.CancelFunc, err error) {
	if ask.Left {
		left, err := self.checkStorageLeft(ctx, ask)
		return left, nil, err
	}
	copies := self.storageCopies()
	copies.stateLock.Lock()
	defer copies.stateLock.Unlock()
	switch {
	case copies.own == nil:
		return nil, nil, errStorageTakeUnknown
	case !bytes.Equal(copies.own.ContentSha256, ask.ContentSha256):
		return nil, nil, errStorageTakeChanged
	}
	return nil, copies.stop, nil
}

// Whether the copy own opens and its log, gone on with what the devices read, reaches what take's signatures were signed at. What the
// look leaves in the copy's directory goes again.
func (self *Sidecar) checkStorageCopyReady(ctx context.Context, own *storageCopyOwn, take *storageTake) (readyErr error) {
	identity, copies := self.currentIdentity(), self.storageCopies()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	for !copies.directoryLock.TryLock() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-self.clock.After(100 * time.Millisecond):
		}
	}
	defer copies.directoryLock.Unlock()
	copied, err := self.openOwnStorageCopy(ctx, own)
	if err != nil {
		return err
	}
	defer func() { readyErr = errors.Join(readyErr, copied.Close()) }()
	state, err := copied.release(ctx)
	if err != nil {
		return storageCopyReleaseRefusal(ctx, err)
	}
	cluster, err := copied.backend.BlobStore().FirstCluster()
	if err != nil {
		return err
	}
	defer func() { readyErr = errors.Join(readyErr, copied.cutLog(context.WithoutCancel(ctx), state)) }()
	_, err = self.checkedStorageTakeRun(ctx, self.storageCopySequencer(cluster, copied.backend), identity.NetworkId, take)
	return err
}

// The refusal for a copy that can't be opened as a store, err itself where it may open later.
func storageCopyReleaseRefusal(ctx context.Context, err error) error {
	if ctx.Err() == nil && (errors.Is(err, ErrStorageDamaged) || errors.Is(err, ErrStorageExportInvalid) || errors.Is(err, ErrStorageCopyUnfinished)) {
		return errStorageTakeDamaged
	}
	return err
}

// The sequencer of a copy's log, whose bytes are at cluster and whose controls at control.
func (self *Sidecar) storageCopySequencer(cluster BlobCluster, control ConfigSequencerControl) *ConfigSequencer {
	settings := DefaultConfigSequencerSettings()
	settings.Clock, settings.Control, settings.Verifier = self.clock, control, ConfigLogSettingsWithSpendCheck(settings.Verifier)
	if self.sidecarApi != nil {
		settings.SigningKeyFetcher = func(networkId Id) SigningKeyFetcher { return self.sidecarApi }
	}
	return NewConfigSequencer(cluster, settings, nil)
}

// What goes on from the end of sequencer's log for take, nil for nothing, and a refusal where that is another log or ends before
// what was signed. Writes none of it.
func (self *Sidecar) checkedStorageTakeRun(ctx context.Context, sequencer *ConfigSequencer, networkId Id, take *storageTake) (*ConfigAdoptedRun, error) {
	run, err := self.storageTakeRun(ctx, sequencer, networkId, take)
	if storageTakeLogRefused(err) {
		return nil, errStorageTakeForked
	}
	if err != nil {
		return nil, err
	}
	state := (*ConfigState)(nil)
	if run != nil {
		state = run.State()
	} else if state, err = sequencer.State(ctx, networkId); err != nil {
		return nil, err
	}
	if !storageTakeReaches(state, networkId, take.Ask.Statements) {
		// neither device has the log as far as the one that signed had read it
		return nil, errStorageTakeShort
	}
	return run, nil
}

// Signs the removals that end the lost holder's sign-ins, and answers whose they are, the one first by which our servers know
// it. Nothing is sent, and where this device's removals don't go to our servers nothing can end it.
func (self *Sidecar) signStorageHolderEnd(ctx context.Context, state *ConfigState, holderId Id, check SidecarPresenceCheck) ([]Id, [][]byte, error) {
	signInIds := storageHolderSignIns(state, holderId)
	if self.storageCopies().endSignIns != nil {
		return signInIds, nil, nil
	}
	act, signed, err := self.signSignInEnds(context.WithValue(ctx, enclavePresenceKey{}, check), signInIds)
	if err != nil {
		return nil, nil, err
	}
	removes, err := act.pendingRemoves(signed)
	if err != nil {
		return nil, nil, err
	}
	if len(removes) != len(signInIds) {
		return nil, nil, errStorageHolderSignedIn
	}
	ends := [][]byte{}
	for _, remove := range removes {
		ends = append(ends, remove.signed)
	}
	return signInIds, ends, nil
}

// Has our servers end the lost holder's sign-in for the kept yes, and take its copy's device as the one that goes on. After it the
// yes may go to that device. A refusal ends the taking over with nothing changed there; errStorageHolderEndWaits leaves it
// for the next time.
func (self *Sidecar) endStorageHolder(ctx context.Context) error {
	record, err := self.storageCopiesRecord()
	if err != nil || record.Drive == nil || record.Drive.Stage != storageDriveEnds {
		return err
	}
	drive, taken := record.Drive, (*storageSuccessorError)(nil)
	err = self.postStorageHolderEnds(ctx, drive)
	switch {
	case errors.As(err, &taken):
		// the storage is there by now, or will be
		self.storageJoin().signal(false)
		if self.noteStorageOtherHolder(ctx, nil, taken.SuccessorId) {
			err = &storageOtherHolderError{HolderId: taken.SuccessorId}
		} else {
			err = self.storageTakenBy(taken.SuccessorId)
		}
	case errors.Is(err, errEnclaveClientStands):
		self.log.Infof("[storage]the lost holder of the storage was not signed out: %s", err)
		err = errStorageHolderSignedIn
	case err != nil:
		self.log.Infof("[storage]our servers did not say whether the lost holder is signed out: %s", err)
		return errStorageHolderEndWaits
	}
	if err != nil {
		return errors.Join(err, self.changeStorageDrive(drive, func(record *storageCopiesRecord) { record.Drive = nil }))
	}
	return self.changeStorageDrive(drive, func(record *storageCopiesRecord) {
		if record.Drive.Stage != storageDriveEnds {
			return
		}
		ask := *record.Drive.Ask
		ask.HolderEnded = true
		record.Drive.Ask, record.Drive.Stage, record.Drive.EndIds, record.Drive.Ends = &ask, storageDriveAsked, nil, nil
	})
}

// Posts what signStorageHolderEnd signed. storageSuccessorError where another device went on before, errEnclaveClientStands where
// our servers refuse, and any other error where they didn't answer.
func (self *Sidecar) postStorageHolderEnds(ctx context.Context, drive *storageTakeDrive) error {
	succession := &storageSuccession{HolderId: drive.EndIds[0], SuccessorId: drive.CopyId}
	if end := self.storageCopies().endSignIns; end != nil {
		return end(ctx, drive.EndIds, succession)
	}
	if self.sidecarApi == nil {
		return ErrSidecarClosed
	}
	if len(drive.Ends) != len(drive.EndIds) {
		return fmt.Errorf("%w: they were not asked", errEnclaveClientStands)
	}
	// they judge the signer of somebody else's removal by it
	self.letInsNow(ctx)
	for i, signed := range drive.Ends {
		remove := &sidecarPendingRemove{signed: signed}
		if i == 0 {
			remove.storageTo = &succession.SuccessorId
		}
		err := self.sidecarApi.RemoveClientSigned(ctx, signed, nil, nil, remove.storageTo)
		if err != nil && !sidecarRemoveAnswered(err) {
			return err
		}
		remove.answered = true
		errors.As(err, &remove.refusal)
		if err := remove.signInEnded(); err != nil {
			return err
		}
	}
	return nil
}

// The next step while our servers are still to answer. Where the holder answers again, or the storage is another device's by now,
// the taking over ends.
func (self *Sidecar) stepStorageDriveEnds(ctx context.Context, drive *storageTakeDrive) (time.Duration, error) {
	settings := self.storageCopies().settings
	inUse, network := self.storageCopiesOf()
	if !network || *inUse.HolderId != drive.Ask.HolderId || self.storageHolderAnswers(ctx, settings.HolderAskTime) ||
		storageTakeAskLifetime <= self.clock.Now().Sub(time.UnixMilli(drive.AtMs)) {
		return 0, self.changeStorageDrive(drive, func(record *storageCopiesRecord) {
			if record.Drive.Stage == storageDriveEnds {
				record.Drive = nil
			}
		})
	}
	if err := self.endStorageHolder(ctx); errors.Is(err, errStorageHolderEndWaits) {
		return settings.RetryInterval, nil
	} else if err != nil {
		return 0, err
	}
	return 0, nil
}

// The sign-ins by which the lost holder can come back, its own first, by which the log and our servers know it as the storage's
// holder: for an enclave that is the start that has the storage now, removed or not. After it each other start's of that enclave,
// the oldest first, that no removal in state ended. One whose admission is over counts too, since our servers don't go by that.
func storageHolderSignIns(state *ConfigState, holderId Id) []Id {
	admission, enclave := ConfigRowEnclaveAdmission(state.SidecarRow(holderId))
	if !enclave {
		return []Id{holderId}
	}
	startIds := slices.DeleteFunc(state.SidecarIds(), func(sidecarId Id) bool {
		start, isStart := ConfigRowEnclaveAdmission(state.SidecarRow(sidecarId))
		return !isStart || start.EnclaveTagId != admission.EnclaveTagId || sidecarId == holderId || state.SidecarRow(sidecarId).GetRevokedAt() != 0
	})
	slices.SortFunc(startIds, func(left Id, right Id) int {
		return cmp.Or(cmp.Compare(state.SidecarRow(left).GetAdmittedAt(), state.SidecarRow(right).GetAdmittedAt()), left.Cmp(right))
	})
	return append([]Id{holderId}, startIds...)
}
