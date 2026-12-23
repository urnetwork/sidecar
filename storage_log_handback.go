//go:build !sidecar_http && !sidecar_page && !ios_extension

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
	if !record.HostedLogStopped && (!hosted || self.sidecarApi.hostedLogStopped()) {
		if err := self.keepHostedLogStopped(true); err != nil {
			return err
		}
		record.HostedLogStopped = true
	}
	if !hosted || !record.HostedLogStopped || record.StoreMoveOpen {
		return nil
	}
	follower := self.ConfigFollower()
	if follower == nil || follower.Client() == nil {
		return nil
	}
	if err := follower.Client().CatchUp(ctx); err != nil {
		return err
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
	return self.handBackHostedLogAt(ctx, from, configRepoId, state.Pin())
}

// The claim, the answer and the claim's end, for the log that stopped at pin.
func (self *Sidecar) handBackHostedLogAt(ctx context.Context, from *EvsClient, configRepoId Id, pin *bridge.AuthPin) error {
	claimId := storageLogHandbackClaimId(pin)
	err := storageMigrateMove(ctx, from, claimId, configRepoId, protocol.EvsRepoState_EVS_REPO_MOVING, protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED)
	switch {
	case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED):
		// a device's store has the log, and hands it back itself
		return self.keepHostedLogStopped(false)
	case err != nil:
		return fmt.Errorf("the hosted log is claimed or did not answer: %w", err)
	}
	adopted, adoptErr := self.sidecarApi.PostConfigAdopt(ctx, &ConfigAdoption{Pin: pin})
	if adoptErr == nil && !equalConfigAdoptionPin(adopted, pin) {
		adoptErr = fmt.Errorf("%w: api answered another tip than the one handed back", ErrConfigAdoptDisagrees)
	}
	if err := storageMigrateMove(ctx, from, claimId, configRepoId, protocol.EvsRepoState_EVS_REPO_ACTIVE, protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED); err != nil {
		return errors.Join(adoptErr, err)
	}
	if adoptErr != nil && !configAdoptRefused(adoptErr) {
		return adoptErr
	}
	return errors.Join(adoptErr, self.keepHostedLogStopped(false))
}

// Keeps whether the hosted log this device uses was seen stopped.
func (self *Sidecar) keepHostedLogStopped(stopped bool) error {
	if !stopped {
		self.sidecarApi.setHostedLogStopped(false)
	}
	return self.updateStorageStateRecord(func(record *StorageStateRecord) { record.HostedLogStopped = stopped })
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
