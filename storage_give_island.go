//go:build !sidecar_http && !ios_extension

// An island whose own log names another device the network's store indexer (§7.9's Indexers and handoff rows; §11.12's
// designate row; D-TEAM-36, D-EVS-77): the network store's first move.
//
//	given     the island becomes the network's store in place, under its own Genesis, and this device holds it until the
//	          one named takes it over (storageJoinHolder). Everybody keeps what they had: this device goes on reading
//	          and writing the same store, and the move is the one any network store makes between two devices
//	          (storage_migrate_whole_across.go). An island answers no other device's evs/store, so nothing could pull one
//	join      the device named finds this one in the listeners list, joins its store as any device joins the network's,
//	          and takes it over by its own person's word (offerStoreTake). It alone takes a holder that the log does
//	          not name (storageGivesStoreTo): every other device sees the store indexer offline until the move is over
//	taken     where this device names itself in that one's place, the island is given no more, and the store it holds is
//	          the network's as if it had named itself at first
//	app       an app or a browser holds no network store, but for its own island while it gives it away, or what is
//	          left of it (givesIsland). It takes no hold on the instance: the store pauses with its app, as an island does
//	back      the island is one again, in place, once the log names no store indexer and no device of a member's uses
//	          it: the person removed the device named before it joined (storageIslandTakenBack)
//	not       an island whose log named its store indexer before it admitted this device: an export brought back from a
//	          holder that is lost, whose naming is of that holder (storage_restore.go). Nor one named to the indexer
//	          enclave, which pulls nothing: its volume opens for a store that is the network's already
//
// Safe for concurrent use.

package sidecar

import (
	"crypto/sha256"
	"time"
)

// Tells the store tracker whether the island in use, which becomes the network's store in place now, does so for another
// device to take over (StorageStateRecord.IslandGiven): its log does not name this device. taken is whether it is recorded
// as given still though its log names this device since (the file header's taken row).
func init() {
	storageIslandGiven = func(sidecar *Sidecar) (given bool, taken bool) {
		if sidecar == nil {
			return false, false
		}
		identity := sidecar.currentIdentity()
		record, err := sidecar.storageStateRecord()
		if identity == nil || err != nil {
			return false, false
		}
		state, err := sidecar.verifiedConfigState()
		if err != nil || !storageJoinStateOf(state, sidecar.storageKeptInUse(record)) {
			return false, false
		}
		indexer, named := state.StoreIndexer()
		given = !named || indexer.SidecarId != identity.SidecarId
		return given, !given && record.IslandGiven
	}
}

// Whether state, the log of the island inUse that thisId holds, has it given to another device (the file header's given
// and not rows).
func storageIslandGives(state *ConfigState, inUse StorageStoreRef, thisId Id) bool {
	if state == nil || inUse.Mode != StorageModeIsland || inUse.HolderId == nil || *inUse.HolderId != thisId ||
		len(inUse.GenesisSha256) != sha256.Size || !storageJoinStateOf(state, inUse) {
		return false
	}
	indexer, named := state.StoreIndexer()
	if !named || indexer.SidecarId == thisId {
		return false
	}
	own, standing := state.standingSidecar(thisId, state.timeMs)
	if !standing || indexer.At <= configAdmissionSince(own) {
		return false
	}
	_, enclave := ConfigRowEnclaveAdmission(state.SidecarRow(indexer.SidecarId))
	return !enclave
}

// storageIslandGives of a device whose own service has the store open to other devices.
func (self *Sidecar) storageGivesIsland(state *ConfigState, inUse StorageStoreRef, thisId Id) bool {
	if !storageIslandGives(state, inUse, thisId) {
		return false
	}
	component := self.storageComponent()
	if component == nil || !component.holdsStores() {
		return false
	}
	_, confined := component.fs.(storageIndexerVolume)
	return !confined
}

// Whether this device's store is its own island on the way to another device, or what is left of it, by record and by its
// log now: the one network store an app's or a browser's role holds.
func (self *Sidecar) givesIsland(record *StorageStateRecord) bool {
	if record.IslandGiven || record.StoreLeft {
		return true
	}
	identity := self.currentIdentity()
	state, err := self.verifiedConfigState()
	return identity != nil && err == nil && self.storageGivesIsland(state, self.storageKeptInUse(record), identity.SidecarId)
}

// Whether the island that thisId gave away is one again by state, its log (the file header's back row). A device that was
// suspended or parked keeps its naming, and one that joined keeps the store it uses.
func storageIslandTakenBack(state *ConfigState, inUse StorageStoreRef, thisId Id) bool {
	if state == nil || len(inUse.GenesisSha256) != sha256.Size || !storageJoinStateOf(state, inUse) ||
		len(state.otherStoreDesignations(Id{})) != 0 {
		return false
	}
	for sidecarId, row := range state.sidecars {
		if sidecarId == thisId || row.GetRevokedAt() != 0 || row.GetEphemeral() || configRowPaired(row) {
			continue
		}
		if _, untagged := configRowMember(row); untagged {
			return false
		}
	}
	return true
}

// Whether state, the log that holderId lists as the network's, names thisId to take that store over from it: an Owner's
// own consented device serves it until then, as the one whose island the network's store began in.
func storageGivesStoreTo(state *ConfigState, holderId Id, thisId Id, now time.Time) bool {
	indexer, named := state.StoreIndexer()
	return named && indexer.SidecarId == thisId && holderId != thisId &&
		state.OwnersConsentedDevice(holderId, time.UnixMilli(max(state.timeMs, now.UnixMilli())))
}

// Takes back each whole move of an island that thisId holds, recorded where its log named another device: the island is
// given in place, and that device takes it over by its own move.
func (self *StorageMigrationEngine) withdrawIslandMoves(thisId Id) error {
	migrations, err := self.List()
	if err != nil {
		return err
	}
	for _, migration := range migrations {
		if !migration.Whole || migration.Reason != SidecarMigrationDesignated || migration.Source.Mode != StorageModeIsland ||
			storageMigrateHolder(migration.Source) != thisId {
			continue
		}
		if err := self.withdrawMigration(migration); err != nil {
			return err
		}
	}
	return nil
}
