//go:build !sidecar_http && !ios_extension

// The device's side of a restore by a person with no other device left (storage_recover_alone.go), as an app or the
// browser's Worker calls it, in the order the person meets it:
//
//	look     StorageImport checks the export whole and writes nothing; its AloneSummary is what the page shows first:
//	         when it was made and which devices it knows. Everything newer is gone, and the page says so
//	restore  StorageRestoreAlone, on the person's word that no other device is left and with the 12 words: the words'
//	         code checked against the export's log, the export into this device's empty store, the lock-down with it,
//	         and the code's statement filed. Reading and writing wait out Recovery's window, which the store must be
//	         open to see end, once before the statement lapses (StorageAloneStatus)
//	stopped  a restore cut on the way goes on with the same export, or is given up (storage_recover_alone_stopped.go)
//	go on    StorageRestoreAloneGoOn with the 12 words again, since nothing of them is kept: the anchor and the keys
//	         (RecoverWithCode), and then every device, request and Delegation the export brought is removed, which ends
//	         the lock-down
//	nobody   first it is made sure that no other device has the storage online, and where the export's log names one that had
//	         it, that our servers signed the export's devices out (storage_recover_alone_holder.go)
//	new code where the export held a recovery open by a code of the person's, somebody else may know the words.
//	         StorageAloneStatus.NeedsNewCode then asks for a new code (RotateRecovery), which ends the lock-down. It also
//	         closes that recovery where this device's admission didn't: its veto would be refused, since it came in by a
//	         code too
//	take over the store waits for a device that lost its keys or signed out, and serves nobody else, so the one after it on
//	         the same disk could never be let in. The words that the record names put this one in its place: the store's
//	         record alone changes, and this device's own statement waits out the whole window. What the other one filed or
//	         was given goes with everybody else's
//
// Each step is asked again after a stop, and goes on from what stands.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The store stands restored and locked, and the code's statement was not filed: the words are entered again.
	ErrStorageRecoverUnfiled = errors.New("storage: the store is restored, and the recovery code is still to be filed")
	// This device is not admitted yet: StorageAloneStatus says from when it is.
	ErrStorageRecoverWaits = errors.New("storage: the restored store waits for this device's admission")
)

// The tunables of a restore alone.
type StorageRecoverAloneSettings struct {
	// How long the restore waits for this device to read the restored log, before it leaves the filing for later.
	ReadTimeout time.Duration
	// How often it looks.
	ReadInterval time.Duration
}

// The defaults: one minute, looked at every quarter second. The log is on this device.
func DefaultStorageRecoverAloneSettings() *StorageRecoverAloneSettings {
	return &StorageRecoverAloneSettings{ReadTimeout: time.Minute, ReadInterval: 250 * time.Millisecond}
}

// Restores offer into this device's own empty store and files code's statement for this device: see the file header's
// restore row. The caller keeps the offer and closes it. The code is erased whatever the outcome. After a stop
// the same export goes on where the last run ended. Refusals, each with nothing written: CheckAlone's,
// ErrStorageRecoverInUse, ErrStorageRecoverElsewhere, ErrStorageRefused without the person's word,
// ErrStorageStoreUnreachable where this device holds no store of its own, ErrStorageDiskFull where the disk has no room for
// the export. ErrStorageRecoverUnfiled, with the store restored, where the statement did not go out.
func (self *Sidecar) StorageRestoreAlone(ctx context.Context, offer StorageAloneOffer, code *RecoveryCode, origin SidecarActOrigin) (*SidecarRecovery, error) {
	if offer == nil || code == nil {
		return nil, fmt.Errorf("%w: no export or no recovery code", ErrSidecarApiArgs)
	}
	defer code.Erase()
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, err
	}
	ctx, release := self.holdOpen(ctx)
	defer release()
	identity, storage := self.currentIdentity(), self.storageComponent()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	if storage == nil || self.StorageMode() != StorageModeIsland {
		return nil, ErrStorageStoreUnreachable
	}
	export := offer.Export()
	if export == nil {
		return nil, fmt.Errorf("%w: an export not checked whole is not restored", ErrStorageExportInvalid)
	}
	if export.NetworkId != identity.NetworkId {
		return nil, fmt.Errorf("%w: another network's export", ErrStorageExportInvalid)
	}
	switch self.NetworkStart() {
	case SidecarNetworkStartAsked, SidecarNetworkStartReturn:
		// the person asked this device to start the network anew
		return nil, ErrStorageRecoverInUse
	}
	alone, err := newStorageRecoverAlone(offer, export, identity.SidecarId, code)
	if err != nil {
		return nil, err
	}
	if err := self.checkStorageAloneOnline(ctx, identity.NetworkId, export.GenesisSha256); errors.Is(err, ErrStorageRecoverElsewhere) {
		return nil, err
	}
	err = storage.withAloneDisk(ctx, identity.NetworkId, func(disk StorageAloneDisk) error {
		return disk.Restore(ctx, offer, alone, origin)
	})
	if err != nil {
		return nil, err
	}
	self.RefreshCurrentStore()
	self.StorageChanged()
	if err := self.awaitRecoveryAuthority(ctx, DefaultStorageRecoverAloneSettings()); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStorageRecoverUnfiled, err)
	}
	recovery, err := self.RecoverWithCode(ctx, code, origin)
	if err != nil {
		return recovery, fmt.Errorf("%w: %w", ErrStorageRecoverUnfiled, err)
	}
	return recovery, nil
}

// Goes on with a restored store's recovery by the words, entered again: see the file header's go on row. Files the
// statement where the restore did not, answers where the wait stands before the admission, and after it ends with the
// removal of everybody the export brought. Where the store waits for another device, this one takes its place first: other
// words than the restore's are ErrSidecarRecoveryUnbound, and count as a try, and nothing changed then. check answers the
// network's presence requirement, nil for a person who has none to show.
func (self *Sidecar) StorageRestoreAloneGoOn(ctx context.Context, code *RecoveryCode, origin SidecarActOrigin, check SidecarPresenceCheck) (*SidecarRecovery, error) {
	ctx, release := self.holdOpen(ctx)
	defer release()
	if code != nil {
		defer code.Erase()
		// a store that waits for another device answers this one's reads only after it
		if err := self.takeOverStorageAlone(ctx, code, origin); err != nil {
			return nil, err
		}
	}
	if code != nil && origin == SidecarActConfirmed && self.currentIdentity() != nil {
		// a device that has just started still reads its log, and the person may type faster
		if err := self.awaitRecoveryAuthority(ctx, DefaultStorageRecoverAloneSettings()); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSidecarActNoAuthority, err)
		}
	}
	recovery, err := self.recoverWithCodeOnceRead(ctx, code, origin, DefaultStorageRecoverAloneSettings())
	if err != nil || recovery.Phase != SidecarRecoveryAnchored {
		return recovery, err
	}
	return recovery, self.StorageRestoreAloneEnd(ctx, origin, check)
}

// Puts this device in the place of the one that the store on this disk waits for: see the file header's take over row.
// Nothing where the store waits for none, or for this one.
func (self *Sidecar) takeOverStorageAlone(ctx context.Context, code *RecoveryCode, origin SidecarActOrigin) error {
	service, identity, err := self.storageAloneService()
	if err != nil {
		// the words can still go on with what this device filed
		return nil
	}
	waitsFor, err := service.AloneWaitsFor(ctx)
	if err != nil || waitsFor == nil || waitsFor.SidecarId == identity.SidecarId {
		return err
	}
	if err := storageMigrateConfirmed(origin); err != nil {
		return err
	}
	alone, err := self.storageAloneOf(waitsFor.MemberId, identity.SidecarId, code)
	if err != nil {
		return err
	}
	if err := self.instance.checkRecoveryCode(alone.KeySha256, waitsFor.KeySha256, ErrSidecarRecoveryUnbound); err != nil {
		return err
	}
	state, err := service.LogState(ctx)
	if err != nil {
		return err
	}
	if state != nil && state.SidecarRow(identity.SidecarId) != nil {
		if _, standing := state.standingSidecar(identity.SidecarId, self.clock.Now().UnixMilli()); !standing {
			// the log never lets a removed device in again
			return ErrStorageRecoverKnown
		}
	}
	if err := self.storageComponent().withAloneDisk(ctx, identity.NetworkId, func(disk StorageAloneDisk) error {
		return disk.TakeOver(ctx, identity.NetworkId, alone)
	}); err != nil {
		return err
	}
	self.RefreshCurrentStore()
	self.StorageChanged()
	if err := self.awaitRecoveryAuthority(ctx, DefaultStorageRecoverAloneSettings()); err != nil {
		return fmt.Errorf("%w: %w", ErrStorageRecoverUnfiled, err)
	}
	return nil
}

// memberId's device sidecarId with the key that code derives, which goes on living. ErrSidecarRecoveryUnbound where this
// device's sign-in is another member's.
func (self *Sidecar) storageAloneOf(memberId Id, sidecarId Id, code *RecoveryCode) (*StorageRecoverAlone, error) {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return nil, ErrSidecarNoIdentity
	}
	byJwt, err := loadSidecarByJwt(secrets)
	if err != nil {
		return nil, err
	}
	if ownMemberId, ok := sidecarJwtRecoveryMemberId(byJwt); !ok || ownMemberId != memberId {
		return nil, fmt.Errorf("%w: the restored store is another member's", ErrSidecarRecoveryUnbound)
	}
	keySha256, err := storageAloneKeySha256(code)
	if err != nil {
		return nil, err
	}
	return &StorageRecoverAlone{SidecarId: sidecarId, MemberId: memberId, KeySha256: keySha256}, nil
}

// What a restore alone may do on this device now.
type StorageRestoreAlonePhase string

const (
	// Nothing: this device holds no store of its own, or one that is in use.
	StorageRestoreAloneNone StorageRestoreAlonePhase = ""
	// The network has no log and this device's store is empty: an export may be restored.
	StorageRestoreAloneReady StorageRestoreAlonePhase = "ready"
	// A restore stopped on the way: the same export goes on with it, and until then the store opens for nobody.
	StorageRestoreAloneStopped StorageRestoreAlonePhase = "stopped"
	// The store is restored and locked down: its StorageAloneStatus says how far it is. One that waits for another device
	// reads as one whose statement is still to be filed, which is what the words do then.
	StorageRestoreAloneLocked StorageRestoreAlonePhase = "locked"
)

// When a restore that begins now lets this device in at the soonest, and when its statement lapses unless the store was
// open in between: what a person is told before they begin. StorageAloneStatus has the times once it landed.
func (self *Sidecar) StorageRestoreAloneTimes() (admitsAt time.Time, lapsesAt time.Time) {
	return self.statementTime().Add(DefaultConfigRecoverySettings().Window), time.UnixMilli(self.statementNotAfterMs())
}

// What a restore alone may do on this device now, and with StorageRestoreAloneLocked how far it is, nil otherwise.
// ErrStorageStoreUnreachable while the store is not open yet, or another tab or program holds it.
func (self *Sidecar) StorageRestoreAloneStatus(ctx context.Context) (StorageRestoreAlonePhase, *StorageAloneStatus, error) {
	storage := self.storageComponent()
	if self.currentIdentity() == nil {
		return StorageRestoreAloneNone, nil, ErrSidecarNoIdentity
	}
	if storage == nil {
		return StorageRestoreAloneNone, nil, nil
	}
	island := self.StorageMode() == StorageModeIsland
	service, identity, err := self.storageAloneService()
	switch {
	case err != nil && !island:
		return StorageRestoreAloneNone, nil, nil
	case err != nil && storage.restoreStopped():
		return StorageRestoreAloneStopped, nil, nil
	case err != nil:
		return StorageRestoreAloneNone, nil, err
	}
	// a plan that was bought meanwhile keeps the store open and locked, so what the lock waits for is asked all the same
	waitsFor, err := service.AloneWaitsFor(ctx)
	if err != nil {
		return StorageRestoreAloneNone, nil, err
	}
	if waitsFor != nil && waitsFor.SidecarId != identity.SidecarId {
		return StorageRestoreAloneLocked, &StorageAloneStatus{Locked: true}, nil
	}
	status, err := service.AloneStatus(ctx)
	switch {
	case err != nil:
		return StorageRestoreAloneNone, nil, err
	case status.Locked:
		return StorageRestoreAloneLocked, status, nil
	case !island:
		return StorageRestoreAloneNone, nil, nil
	case self.NetworkStart() == SidecarNetworkStartAbsent:
		return StorageRestoreAloneReady, nil, nil
	}
	return StorageRestoreAloneNone, nil, nil
}

// Removes whoever the export brought beside this device: open requests by a code, Delegations, then every other device.
// The person said at the restore that none of them is left. ErrStorageRecoverElsewhere and ErrStorageRecoverSignedIn, with
// nothing removed, where that isn't sure (storage_recover_alone_holder.go). A store with no lock-down has nothing to remove,
// and a stop between two removals leaves the rest for the next call. A recovery that this device can't stop stays, and with
// it the lock-down, until the person makes a new code: StorageAloneStatus.NeedsNewCode. So does the lock-down alone where
// the admission closed that recovery.
func (self *Sidecar) StorageRestoreAloneEnd(ctx context.Context, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	if err := storageMigrateConfirmed(origin); err != nil {
		return err
	}
	ctx, release := self.holdOpen(ctx)
	defer release()
	service, identity, err := self.storageAloneService()
	if err != nil {
		return err
	}
	status, err := service.AloneStatus(ctx)
	if err != nil || !status.Locked {
		return err
	}
	if !status.Admitted {
		return ErrStorageRecoverWaits
	}
	state, err := service.LogState(ctx)
	if err != nil {
		return err
	}
	if state == nil {
		return ErrStorageStoreUnreachable
	}
	if err := self.endStorageAloneHolder(ctx, state, identity, check); err != nil {
		return err
	}
	nowMs := self.clock.Now().UnixMilli()
	for _, row := range state.PendingProposals() {
		window, held := state.RecoveryWindow(row.GetProposalId())
		if !held || row.GetNotAfterMs() < nowMs || window.SidecarId != nil && *window.SidecarId == identity.SidecarId ||
			storageAloneContests(state, [sha256.Size]byte(row.GetProposalId()), identity.SidecarId) {
			continue
		}
		if err := self.runOneStatement(ctx, origin, check, bridge.SignedType_SIGNED_RECOVERY_VETO, &protocol.RecoveryVeto{ProposalId: row.GetProposalId()}); err != nil {
			return err
		}
	}
	for _, row := range state.Delegations() {
		if !storageAloneDelegationStands(row, nowMs) {
			continue
		}
		if _, err := self.SignDelegationRevoke(ctx, row.GetDelegationId(), false, 0, time.Time{}, origin, check); err != nil {
			return err
		}
	}
	for _, sidecarId := range state.SidecarIds() {
		if sidecarId == identity.SidecarId || !storageAloneAdmissionStands(state.SidecarRow(sidecarId), nowMs) {
			continue
		}
		if err := self.removeAloneDevice(ctx, sidecarId, origin, check); err != nil {
			return err
		}
	}
	return nil
}

// Removes one device as lost: with the effects of the person's own removal where it is the member's device, and by the
// statement alone for a tagged one, and for one whose storage was on its way to our servers as the export was made.
func (self *Sidecar) removeAloneDevice(ctx context.Context, sidecarId Id, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	derivation, err := self.previewDeviceRevoke(sidecarId, DeviceRevokeLost, time.Time{}, 0)
	var refusal *DeviceRevokeError
	if errors.As(err, &refusal) && (refusal.Code == DeviceRevokeCodeNotOwn || refusal.Code == DeviceRevokeCodeMoving) {
		return self.runOneStatement(ctx, origin, check, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
			SidecarId: sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST,
		})
	}
	if err != nil {
		return err
	}
	_, err = self.RevokeDevicePlan(ctx, derivation.plan.PlanId, nil, origin, check)
	return err
}

// The store this device holds and its identity.
func (self *Sidecar) storageAloneService() (StorageHeld, *SidecarIdentity, error) {
	storage, identity := self.storageComponent(), self.currentIdentity()
	if identity == nil {
		return nil, nil, ErrSidecarNoIdentity
	}
	if storage == nil {
		return nil, nil, ErrStorageStoreUnreachable
	}
	service := storage.held()
	if service == nil {
		return nil, nil, ErrStorageStoreUnreachable
	}
	return service, identity, nil
}

// Waits until this device has read the restored log, so that the code's statement can be judged and signed.
func (self *Sidecar) awaitRecoveryAuthority(ctx context.Context, settings *StorageRecoverAloneSettings) error {
	ctx, cancel := context.WithTimeout(ctx, settings.ReadTimeout)
	defer cancel()
	self.AskNetworkLog()
	for {
		if self.authority() != nil || self.recoveryJoiningAuthority() != nil {
			return nil
		}
		select {
		case <-self.clock.After(settings.ReadInterval):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// RecoverWithCode, again while this device's store doesn't answer yet (storageAloneUnread), as right after the admission
// or a start. Nothing of the words is kept, so the person would have to enter them again. The last error is returned once
// settings.ReadTimeout is over.
func (self *Sidecar) recoverWithCodeOnceRead(ctx context.Context, code *RecoveryCode, origin SidecarActOrigin, settings *StorageRecoverAloneSettings) (*SidecarRecovery, error) {
	if code == nil {
		return self.RecoverWithCode(ctx, nil, origin)
	}
	defer code.Erase()
	waiting, cancel := context.WithTimeout(ctx, settings.ReadTimeout)
	defer cancel()
	for {
		// a try erases the code it is given
		try := *code
		recovery, err := self.RecoverWithCode(ctx, &try, origin)
		if !storageAloneUnread(err) {
			return recovery, err
		}
		select {
		case <-self.clock.After(settings.ReadInterval):
		case <-waiting.Done():
			return recovery, err
		}
	}
}

// Whether err only says that the store doesn't answer yet: it serves no newest base, or its key service can't tell for now,
// which refuses nothing.
func storageAloneUnread(err error) bool {
	if errors.Is(err, ErrConfigHeadUnavailable) {
		return true
	}
	gkmError, answered := GkmErrorOf(err)
	return answered && gkmError.RefusesNothing()
}

// Who restores: this device, the export's member, and the hash of the key code derives, which goes on living.
func newStorageRecoverAlone(offer StorageAloneOffer, export *StorageAloneExport, sidecarId Id, code *RecoveryCode) (*StorageRecoverAlone, error) {
	if len(export.MemberIds) != 1 {
		return nil, ErrStorageRecoverMembers
	}
	keySha256, err := storageAloneKeySha256(code)
	if err != nil {
		return nil, err
	}
	alone := &StorageRecoverAlone{SidecarId: sidecarId, MemberId: export.MemberIds[0], KeySha256: keySha256}
	return alone, offer.CheckAlone(alone)
}

// The hash of the signing key that code derives, which goes on living.
func storageAloneKeySha256(code *RecoveryCode) ([]byte, error) {
	if code.erased {
		return nil, ErrRecoveryCodeErased
	}
	keys, err := deriveRecoveryKeys(code.entropy[:])
	if err != nil {
		return nil, err
	}
	defer keys.Erase()
	return keys.KeySha256(), nil
}

// Whether the store did not open because its restore did not finish.
func (self *storageComponent) restoreStopped() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return errors.Is(self.openErr, ErrStorageRecoveryUnfinished)
}

// Runs restore over this device's own disk with its store closed, and opens what it left. ErrStorageStoreUnreachable
// where the store is another network's, the network's own, or being restored already.
func (self *storageComponent) withAloneDisk(ctx context.Context, networkId Id, restore func(disk StorageAloneDisk) error) error {
	keeper := self.keeper()
	self.stateLock.Lock()
	refused := self.closed || self.restoring || keeper == nil || self.networkId == nil || *self.networkId != networkId ||
		self.service != nil && self.network
	self.restoring = self.restoring || !refused
	self.stateLock.Unlock()
	if refused {
		return ErrStorageStoreUnreachable
	}
	defer func() {
		self.stateLock.Lock()
		self.restoring = false
		self.stateLock.Unlock()
		self.reconcile()
	}()
	self.closeStore()
	// the store's lock refuses an opening that was under way: ErrStorageHeld, with nothing written
	disk, err := keeper.OpenAloneDisk(ctx, storePlaceName(networkId, self.storePlaceId(networkId)))
	if err != nil {
		return err
	}
	return errors.Join(restore(disk), disk.Close())
}
