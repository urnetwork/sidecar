//go:build !sidecar_http && !ios_extension

// The end of a move to the hosted store on the device whose storage it was (storage_upgrade_run.go), once every repo in
// use moved:
//
//	waits    while the store here holds a repo that its moving hasn't freed whole, or a deleted one, which its person can
//	         still restore for up to 7 days. One that is restored moves like any other
//	ends     this device's designation in the log, so that every device leaves this store
//	leaves   recorded with the store's directory first: this device's own clients change over to our servers, or to the
//	         device that brought the storage home from there meanwhile, the store closes, in use or as the move's source,
//	         and the directory goes. A cut in there goes on from the record, since nothing opens the store again
//
// A storage kept from an earlier device lies at another place and isn't touched.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// How many repos one look at the store lists at a time.
const storageUpgradeRepoListCount = 1000

// Goes on with the cleaning as far as it gets now. The record says done once nothing is left.
func (self *storageUpgradeRun) clean(ctx context.Context) error {
	// what is in use here again since the last look
	if err := self.moveFiles(ctx); err != nil {
		return err
	}
	empty, err := self.homeEmpty(ctx)
	if err != nil || !empty {
		return err
	}
	if err := self.endSource(ctx); err != nil {
		return err
	}
	self.migration.Upgrade.LeftStore = self.held.service.directory
	if err := self.save(); err != nil {
		return err
	}
	return self.mover.leaveHome(ctx, self.engine, self.migration)
}

// Whether the store here holds nothing of a repo any more that is, or can come, into use.
func (self *storageUpgradeRun) homeEmpty(ctx context.Context) (bool, error) {
	cluster, err := self.held.service.backend.BlobStore().FirstCluster()
	if err != nil {
		return false, err
	}
	state, err := self.mover.sidecar.verifiedConfigState()
	if err != nil {
		return false, errors.Join(ErrStorageMoveAway, err)
	}
	acl, err := state.Acl()
	if err != nil {
		return false, err
	}
	return storageHomeEmpty(ctx, cluster, func(repoId Id) (bool, error) {
		if repo := self.migration.repo(repoId); repo != nil && repo.Stays != nil {
			// another member's device brings it, or somebody makes a device its admin
			return true, nil
		}
		if storageSecondDeleted(acl.Repo(repoId)) {
			// the store here takes a deletion that only the log has at its next daily walk (evsservice/reconcile.go): of a device
			// that came since the log went, whom this store refuses, or of one cut off after the log's entry
			return true, nil
		}
		tip, err := self.held.service.sequencer.Tip(ctx, self.held.service.networkId)
		// a log of this device's behind the store's names it to no look (takeRepos), and the next look finds it
		return err == nil && self.lookedPin.GetVersion() < tip.GetVersion(), err
	})
}

// homeEmpty of the store at cluster. known says whether a repo that is in use there has its own way from it.
func storageHomeEmpty(ctx context.Context, cluster BlobCluster, known func(repoId Id) (bool, error)) (bool, error) {
	for after, more := "", true; more; {
		var infos []*BlobInfo
		var err error
		if infos, more, err = cluster.List(ctx, EvsRepoObjectKeyPrefix, after, storageUpgradeRepoListCount); err != nil {
			return false, err
		}
		for _, info := range infos {
			after = info.Key
			repoId, ok := parseStorageExportKeyId(strings.TrimPrefix(info.Key, EvsRepoObjectKeyPrefix))
			if !ok {
				return false, fmt.Errorf("%w: %s names no repo", ErrStorageDamaged, info.Key)
			}
			object, _, err := ReadEvsRepoObject(ctx, cluster, repoId)
			if errors.Is(err, ErrEvsRepoNotFound) {
				continue
			}
			if err != nil {
				return false, err
			}
			switch object.GetState() {
			case protocol.EvsRepoState_EVS_REPO_KEYING, protocol.EvsRepoState_EVS_REPO_SHREDDED:
				// nobody has written to it yet, or it is gone
			case protocol.EvsRepoState_EVS_REPO_MOVED:
				if object.GetMovedFrees() != protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE {
					return false, nil
				}
			case protocol.EvsRepoState_EVS_REPO_DELETED, protocol.EvsRepoState_EVS_REPO_SHREDDING:
				return false, nil
			default:
				if waits, err := known(repoId); err != nil || waits {
					return false, err
				}
				// nothing says where it belongs
				return false, fmt.Errorf("%w: repo %s is still in use on this device", ErrStorageMigrationState, repoId)
			}
		}
		if len(infos) == 0 {
			break
		}
	}
	return true, nil
}

// Has the log say that nothing comes from this device any more.
func (self *storageUpgradeRun) endSource(ctx context.Context) error {
	ownId := self.held.identity.SidecarId
	if !hostedStorageComesFrom(self.held.state, ownId) {
		return nil
	}
	act, err := self.mover.sidecar.newAct(SidecarActConfirmed)
	if err != nil {
		return err
	}
	if err := addHostedDesignation(act, ownId, true); err != nil {
		return err
	}
	pins, err := act.Run(ctx, nil)
	if errors.Is(err, ErrSidecarActPending) {
		return errors.Join(ErrStorageMoveAway, err)
	}
	if err != nil {
		return err
	}
	_, err = self.mover.awaitLog(ctx, pins[len(pins)-1])
	return err
}

// Whether a hosted designation of sidecarId stands at state.
func hostedStorageComesFrom(state *ConfigState, sidecarId Id) bool {
	for _, designation := range state.HostedStorageSources() {
		if designation.SidecarId == sidecarId {
			return true
		}
	}
	return false
}

// Tells the list of what moved whether this device still brings its store, where a build has one.
func init() {
	sidecarBringsStore = (*Sidecar).bringsStore
}

// Whether the store in use is this device's own and may still have a repo that no other device has: it doesn't move, or its
// move to our servers has more to do than clean up.
func (self *Sidecar) bringsStore() bool {
	if !self.storeInUseOwn() {
		return false
	}
	identity, engine := self.currentIdentity(), self.StorageMigrations()
	if identity == nil || engine == nil {
		return true
	}
	migrations, err := engine.List()
	return err != nil || !slices.ContainsFunc(migrations, func(migration *SidecarMigration) bool {
		return migration.cleansUpAt(identity.SidecarId) && !slices.ContainsFunc(migration.Repos, func(repo *SidecarMigrationRepo) bool {
			return !repo.Finished() || repo.Stays != nil
		})
	})
}

// Whether this device is leaving the store that the move took from it, or has left it: nothing opens that one again.
func (self *SidecarMigration) leavesStore() bool {
	return self.Upgrade != nil && self.Upgrade.LeftStore != ""
}

// Leaves the store whose designation ended, and removes it. The record names its directory.
func (self *storageTeamMover) leaveHome(ctx context.Context, engine *StorageMigrationEngine, migration *SidecarMigration) error {
	identity, component := self.sidecar.currentIdentity(), self.sidecar.storageComponent()
	if identity == nil || component == nil {
		return ErrStorageMoveAway
	}
	state, err := self.sidecar.verifiedConfigState()
	if err != nil {
		return errors.Join(ErrStorageMoveAway, err)
	}
	if !bytes.Equal(state.genesisChain[:], migration.Source.GenesisSha256) || hostedStorageComesFrom(state, identity.SidecarId) {
		return fmt.Errorf("%w: the log still names this device as where the storage is", ErrStorageMigrationState)
	}
	placeId := component.storePlaceId(identity.NetworkId)
	if storePlaceName(identity.NetworkId, placeId) != migration.Upgrade.LeftStore {
		return fmt.Errorf("%w: this device's storage is at another place", ErrStorageMigrationState)
	}
	destination := *migration.Destination
	if holder, named := state.StoreIndexer(); named && holder.SidecarId != identity.SidecarId && !storageRefHosted(self.sidecar.currentStoreRef()) {
		// another device brought the storage home from our servers meanwhile
		destination = storageHomeRef(state, holder.SidecarId)
	}
	if _, err := self.sidecar.CompleteStoreMoveTo(destination); err != nil {
		return errors.Join(ErrStorageMoveAway, err)
	}
	self.sidecar.hostedRepos().clear()
	component.reconcile()
	// its jobs would go on over a directory that is going, and take what is missing for damage
	if component.Service() != nil || component.sourceStandsAt(migration.Upgrade.LeftStore) {
		return fmt.Errorf("%w: the store that moved is still open", ErrStorageMoveAway)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := self.sidecar.removeStoreAt(identity.NetworkId, placeId); err != nil {
		return err
	}
	if err := self.sidecar.updateStorageStateRecordFor(&identity.NetworkId, func(record *StorageStateRecord) {
		if bytes.Equal(record.NewReposAtHosted, migration.Source.GenesisSha256) {
			record.NewReposAtHosted = nil
		}
	}); err != nil {
		return err
	}
	migration.State = SidecarMigrationDone
	if err := engine.save(migration); err != nil {
		return err
	}
	self.sidecar.StorageChanged()
	return nil
}
