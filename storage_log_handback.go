//go:build !sidecar_http && !ios_extension

// A renewal's hosted log handed back to api where no store took it (§7.9's downgrade row; §11.13.1's downgrade row;
// D-EVS-80; QD-1569). A payment within a grace leaves api's log stopped at its tip until the network says who
// continues it: the holder that took the log hands back what it added since (storage_migrate_whole_access.go), and
// where none took it an Owner's device says so, with the tip it verified.
//
//	when      the tier names the hosted store again, this Owner's device still uses it with no move of its own open,
//	          and the log was seen stopped: the tier named another store meanwhile, or api refused an entry with
//	          local_store
//	claim     the config repo is cut first under an id every Owner's device derives from the tip, and opened again after
//	          the answer. A move down cuts it too before it takes the log, and evs takes one move's cut, so a log a
//	          device took, or is taking, is never handed back beside it
//	kept      the tip of a claim is kept in storage.state from before the cut until the repo was opened again. A claim that
//	          is kept is ended first at the next try, whatever became of the log, which goes on once api answered: under
//	          its new tip the id is another one. The claim of a device that never came back any other ends, which holds an
//	          entry past the claim's tip: api sequences none before it answered, so no hand-back waits under that claim
//	refused   an answer that api takes no such hand-back ends the asking until the log is seen stopped again: it was
//	          handed back already, or another device's store continues it

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The domain of a hand-back's claim id: an identifier.
const storageLogHandbackDomain = "ur storage log hand-back v1"

// Hands the hosted log back where one is due (the file header). Called at each limits answer.
func (self *Sidecar) handBackHostedLog(ctx context.Context) error {
	if !self.storageModeKnown() || self.sidecarApi == nil {
		return nil
	}
	inUse, initialized := self.storageJoinInUse()
	record, err := self.storageStateRecord()
	if err != nil || !initialized || !storageRefHosted(inUse) {
		return nil
	}
	hosted := storageRefHosted(self.currentStoreRef())
	follower := self.ConfigFollower()
	if !record.HostedLogStopped && (!hosted || self.sidecarApi.hostedLogStopped()) {
		var verified *bridge.AuthPin
		if follower != nil && follower.Client() != nil && follower.Client().State() != nil {
			verified = follower.Client().State().Pin()
		}
		if err := self.keepHostedLogStopped(verified); err != nil {
			return err
		}
		record.HostedLogStopped = true
	}
	due := hosted && record.HostedLogStopped && !record.StoreMoveOpen
	if !due && record.HostedLogClaim == nil || follower == nil || follower.Client() == nil {
		return nil
	}
	if due {
		if err := follower.Client().CatchUp(ctx); err != nil {
			return err
		}
	}
	if !self.storageGraceOwnerDevice() {
		return nil
	}
	state := follower.Client().State()
	if state == nil || state.Base() == nil {
		return nil
	}
	source := inUse.clone()
	source.GenesisSha256 = state.genesisChain[:]
	from, err := self.storageMigrationClient(ctx, source)
	if err != nil {
		return err
	}
	configRepoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil {
		return err
	}
	if !due {
		_, err := self.endHostedLogClaim(ctx, from, configRepoId)
		return err
	}
	return self.handBackHostedLogAt(ctx, from, configRepoId, state.Pin(), state.pinAt)
}

// Ends the claim this device kept from a try before, if any. moved says that a device's store has the log.
func (self *Sidecar) endHostedLogClaim(ctx context.Context, from *EvsClient, configRepoId Id) (moved bool, err error) {
	record, err := self.storageStateRecord()
	if err != nil || record.HostedLogClaim == nil {
		return false, err
	}
	err = storageLogHandbackMove(ctx, from, configRepoId, record.HostedLogClaim.pin(), protocol.EvsRepoState_EVS_REPO_ACTIVE)
	switch {
	case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED):
		moved = true
	case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY):
		// stopped under another claim or a move, which the caller meets too. The kept one goes once that is over
		return false, nil
	case err != nil:
		return false, fmt.Errorf("the hosted log's claim was not ended: %w", err)
	}
	return moved, self.updateStorageStateRecord(func(record *StorageStateRecord) { record.HostedLogClaim = nil })
}

// Ends the claim another device left on the config repo, and answers whether it found one: each entry below tip that
// pinAt still has is asked for once (the file header's kept row).
func (self *Sidecar) endHostedLogClaimLeft(ctx context.Context, from *EvsClient, configRepoId Id, tip uint64, pinAt func(n uint64) *bridge.AuthPin) (bool, error) {
	record, err := self.storageStateRecord()
	if err != nil {
		return false, err
	}
	most := DefaultSidecarStorageSettings().Migrate.HandbackClaimCount
	if settings := self.storageMigrateSettings(); settings != nil && 0 < settings.HandbackClaimCount {
		most = settings.HandbackClaimCount
	}
	n, ended := record.HostedLogClaimsFrom, false
	for asked := 0; n < tip && asked < most && !ended; n += 1 {
		pin := pinAt(n)
		if pin == nil {
			continue
		}
		asked += 1
		// one try each: a repo stopped under another id answers busy, which no wait changes
		err := from.http.callMessage(ctx, storageMigrateMoveCall(storageLogHandbackClaimId(pin), configRepoId,
			protocol.EvsRepoState_EVS_REPO_ACTIVE, protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED), nil)
		if err != nil && !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY) {
			return false, err
		}
		ended = err == nil
	}
	return ended, self.updateStorageStateRecord(func(record *StorageStateRecord) { record.HostedLogClaimsFrom = n })
}

// Asks evs to stop the config repo, or to open it, under the claim of the log that stopped at pin.
func storageLogHandbackMove(ctx context.Context, from *EvsClient, configRepoId Id, pin *bridge.AuthPin, to protocol.EvsRepoState) error {
	return storageMigrateMove(ctx, from, storageLogHandbackClaimId(pin), configRepoId, to, protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED)
}

// The claim, the answer and the claim's end, for the log that stopped at pin. pinAt answers the log's entries before it,
// nil for one this device no longer has.
func (self *Sidecar) handBackHostedLogAt(ctx context.Context, from *EvsClient, configRepoId Id, pin *bridge.AuthPin, pinAt func(n uint64) *bridge.AuthPin) error {
	moved, err := self.endHostedLogClaim(ctx, from, configRepoId)
	if err != nil {
		return err
	}
	if moved {
		return self.keepHostedLogHandedBack()
	}
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) { record.HostedLogClaim = newStorageStatePin(pin) }); err != nil {
		return err
	}
	err = storageLogHandbackMove(ctx, from, configRepoId, pin, protocol.EvsRepoState_EVS_REPO_MOVING)
	if IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY) {
		ended, leftErr := self.endHostedLogClaimLeft(ctx, from, configRepoId, pin.GetVersion(), pinAt)
		if leftErr != nil {
			return leftErr
		}
		if ended {
			err = storageLogHandbackMove(ctx, from, configRepoId, pin, protocol.EvsRepoState_EVS_REPO_MOVING)
		}
	}
	switch {
	case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED):
		// a device's store has the log, and hands it back itself
		return self.keepHostedLogHandedBack()
	case err != nil:
		return fmt.Errorf("the hosted log is claimed or did not answer: %w", err)
	}
	adopted, adoptErr := self.sidecarApi.PostConfigAdopt(ctx, &ConfigAdoption{Pin: pin})
	if adoptErr == nil && !equalConfigAdoptionPin(adopted, pin) {
		adoptErr = fmt.Errorf("%w: api answered another tip than the one handed back", ErrConfigAdoptDisagrees)
	}
	if err := storageLogHandbackMove(ctx, from, configRepoId, pin, protocol.EvsRepoState_EVS_REPO_ACTIVE); err != nil {
		return errors.Join(adoptErr, err)
	}
	if adoptErr != nil && !configAdoptRefused(adoptErr) {
		return errors.Join(adoptErr, self.updateStorageStateRecord(func(record *StorageStateRecord) { record.HostedLogClaim = nil }))
	}
	return errors.Join(adoptErr, self.keepHostedLogHandedBack())
}

// Keeps that the hosted log this device uses was seen stopped, by when it had verified the log up to verified, nil for
// none of it.
func (self *Sidecar) keepHostedLogStopped(verified *bridge.AuthPin) error {
	return self.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.HostedLogStopped, record.HostedLogClaimsFrom = true, verified.GetVersion()
	})
}

// Keeps that no hand-back of the hosted log is due any more, and no claim of this device's stands.
func (self *Sidecar) keepHostedLogHandedBack() error {
	self.sidecarApi.setHostedLogStopped(false)
	return self.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.HostedLogStopped, record.HostedLogClaim, record.HostedLogClaimsFrom = false, nil, 0
	})
}

// The id a hand-back of the log stopped at pin cuts the config repo under, the same on every Owner's device, so one
// that stopped midway is finished by any other.
func storageLogHandbackClaimId(pin *bridge.AuthPin) Id {
	digest := sha256.New()
	digest.Write([]byte(storageLogHandbackDomain))
	digest.Write(binary.BigEndian.AppendUint64(nil, pin.GetVersion()))
	digest.Write(pin.GetChain())
	var id Id
	copy(id[:], digest.Sum(nil))
	return id
}
