//go:build !sidecar_http && !ios_extension

// Going on without the device whose storage was moving to the hosted store (owner decision 1292), on another device of an
// Owner's. What only that device held is given up; the list of people and devices, and every repo that arrived, stay.
//
//	asks      our servers whose move it is, and whether that device has been away for long enough
//	records   the device and the repos that aren't in use with the hosted store, before the first entry. A cut goes on from
//	          there, and never takes in a repo that was made since
//	deletes   each of those repos, without now, so that for 7 days it can be undone. The hosted store drops a hidden copy
//	          of such a repo by itself. A vault or mailbox of another person's is theirs to delete, and the network's
//	          directory and list of listeners stay, since a network has each only once
//	ends      the designation of that device, so that nothing is waited for any more
//	removes   the device, last, as the person's own removal does
//
// The network's settings have to be with the hosted store: nothing works without them.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Where the going on without a device is recorded, beside storage.state.
const storageWithoutFileName = "storage.without"

var (
	// The device that moves the storage was heard from lately.
	ErrStorageMoveHeard = errors.New("storage: the device that moves the storage is there")
	// The network's settings never reached the hosted store, so there is nothing to go on with.
	ErrStorageMoveSettings = errors.New("storage: the network's settings are on the device that moves the storage alone")
)

type storageWithoutRecord struct {
	MigrationId Id `json:"migration_id"`
	SidecarId   Id `json:"sidecar_id"`
	// What wasn't in use with the hosted store at the person's yes.
	RepoIds []Id `json:"repo_ids,omitempty"`
}

// See StorageTeamMover.
func (self *storageTeamMover) GoOnWithout(ctx context.Context, migrationId Id) error {
	return storageUpgradeMissing(self.goOnWithout(ctx, migrationId))
}

func (self *storageTeamMover) goOnWithout(ctx context.Context, migrationId Id) error {
	identity, follower := self.sidecar.currentIdentity(), self.sidecar.ConfigFollower()
	if identity == nil || follower == nil || follower.Client() == nil {
		return ErrStorageMoveAway
	}
	if err := follower.Client().CatchUp(ctx); err != nil {
		return errors.Join(ErrStorageMoveAway, err)
	}
	state, err := self.sidecar.verifiedConfigState()
	if err != nil {
		return errors.Join(ErrStorageMoveAway, err)
	}
	if !state.ownersOwnDevice(identity.SidecarId, max(state.timeMs, self.sidecar.clock.Now().UnixMilli())) {
		return fmt.Errorf("%w: only an Owner's device goes on without another", ErrStorageRefused)
	}
	store, _, err := self.sidecar.storageStateStore()
	if err != nil {
		return err
	}
	record, err := evsCacheReadJson[storageWithoutRecord](store, storageWithoutFileName)
	if err != nil {
		return err
	}
	if record == nil || record.MigrationId != migrationId {
		if record, err = self.beginWithout(ctx, state, migrationId); err != nil {
			return err
		}
		if err := evsCacheWriteJson(store, storageWithoutFileName, record); err != nil {
			return err
		}
	}
	if hostedStorageComesFrom(state, record.SidecarId) {
		// asked again at each call: the device may have come back since the record was made
		if err := storageWithoutGiven(state, record.SidecarId); err != nil {
			return err
		}
		if state, err = self.giveUpSource(ctx, state, record); err != nil {
			return err
		}
	}
	if row := state.SidecarRow(record.SidecarId); row != nil && row.GetRevokedAt() == 0 {
		if err := self.sidecar.removeAloneDevice(ctx, record.SidecarId, SidecarActConfirmed, sidecarActCheckOf(ctx)); err != nil {
			return storageActPending(err)
		}
	}
	return store.Remove(storageWithoutFileName)
}

// What the person's yes to go on without migrationId's device is about. It writes nothing.
func (self *storageTeamMover) beginWithout(ctx context.Context, state *ConfigState, migrationId Id) (*storageWithoutRecord, error) {
	served, err := self.sidecar.StorageMoves().Served(ctx)
	if err != nil {
		return nil, err
	}
	at := slices.IndexFunc(served.Moves, func(move *StorageServedMove) bool { return move != nil && move.MigrationId == migrationId })
	if at < 0 {
		return nil, ErrStorageMigrationUnknown
	}
	if !served.Moves[at].Lost {
		return nil, ErrStorageMoveHeard
	}
	device, err := self.sidecar.computeApi().GetIdentityByClient(ctx, served.Moves[at].ClientId)
	if err != nil {
		return nil, err
	}
	if device.SidecarId == self.sidecar.currentIdentity().SidecarId || !hostedStorageComesFrom(state, device.SidecarId) {
		// our servers name the device, and the log has to agree that it is one whose storage was moving
		return nil, fmt.Errorf("%w: the log names no storage of that device's", ErrStorageMigrationState)
	}
	if err := storageWithoutGiven(state, device.SidecarId); err != nil {
		return nil, err
	}
	record := &storageWithoutRecord{MigrationId: migrationId, SidecarId: device.SidecarId}
	record.RepoIds, err = self.notArrived(ctx, state)
	return record, err
}

// Refuses to go on without a device that gave its store over by a merge entry: that store never opens again, so what
// arrived whole has to open first, and none of it may be deleted.
func storageWithoutGiven(state *ConfigState, sidecarId Id) error {
	if _, given := state.HostedStoreMerge(sidecarId); given {
		return ErrStorageMigrationIncomplete
	}
	return nil
}

// The network's repos that aren't in use with the hosted store, those left out that were deleted.
func (self *storageTeamMover) notArrived(ctx context.Context, state *ConfigState) ([]Id, error) {
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	configRepoId, ok := acl.ConfigRepoId()
	if !ok {
		return nil, ErrStorageMoveSettings
	}
	there, err := self.sidecar.hostedRepos().args.Ask(ctx, configRepoId, acl.RepoIds())
	if err != nil {
		return nil, err
	}
	if !there[configRepoId] {
		return nil, ErrStorageMoveSettings
	}
	return slices.DeleteFunc(acl.RepoIds(), func(repoId Id) bool {
		deletion := acl.Repo(repoId).GetDeletion()
		return there[repoId] || deletion != nil && deletion.GetRestoredAt() == 0
	}), nil
}

// Deletes what the record names and still isn't there, then ends the device's designation.
func (self *storageTeamMover) giveUpSource(ctx context.Context, state *ConfigState, record *storageWithoutRecord) (*ConfigState, error) {
	missing, err := self.notArrived(ctx, state)
	if err != nil {
		return nil, err
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	ownId := self.sidecar.currentIdentity().SidecarId
	memberId, _ := configRowMember(state.SidecarRow(ownId))
	for _, repoId := range missing {
		repo := acl.Repo(repoId)
		if !slices.Contains(record.RepoIds, repoId) || !storageLostRepoGoes(repo, memberId) {
			continue
		}
		act, err := self.sidecar.newAct(SidecarActConfirmed)
		if err != nil {
			return nil, err
		}
		if err := addLostRepoDelete(act, repo, ownId); err != nil {
			return nil, err
		}
		if _, err := act.Run(ctx, nil); err != nil {
			return nil, storageActPending(err)
		}
	}
	act, err := self.sidecar.newAct(SidecarActConfirmed)
	if err != nil {
		return nil, err
	}
	if err := addHostedDesignation(act, record.SidecarId, true); err != nil {
		return nil, err
	}
	pins, err := act.Run(ctx, nil)
	if err != nil {
		return nil, storageActPending(err)
	}
	return self.awaitLog(ctx, pins[len(pins)-1])
}

// Whether a repo that was on the lost device alone is this person's to delete.
func storageLostRepoGoes(repo *protocol.AclRepo, memberId Id) bool {
	switch repo.GetKind() {
	case protocol.RepoKind_REPO_KIND_CONFIG, protocol.RepoKind_REPO_KIND_DIRECTORY, protocol.RepoKind_REPO_KIND_LISTENERS:
		return false
	}
	return len(repo.GetOwnerMemberId()) == 0 || bytes.Equal(repo.GetOwnerMemberId(), memberId.Bytes())
}

// Adds the repo's deletion, and before it this device's right to it where it has none.
func addLostRepoDelete(act *sidecarAct, repo *protocol.AclRepo, ownId Id) error {
	admin := slices.ContainsFunc(repo.GetAdmins(), func(admin *protocol.AclRepoAdminRow) bool {
		return AclRepoAdminStands(admin) && bytes.Equal(admin.GetSidecarId(), ownId.Bytes())
	})
	if !admin {
		if err := act.Add(bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
			RepoId: repo.GetRepoId(), SidecarId: ownId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
		}); err != nil {
			return err
		}
	}
	return act.Add(bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{RepoId: repo.GetRepoId(), DeletionId: NewEvsRepoId().Bytes()})
}

// err, as a wait where the act is signed and goes out by itself.
func storageActPending(err error) error {
	if errors.Is(err, ErrSidecarActPending) {
		return errors.Join(ErrStorageMoveAway, err)
	}
	return err
}

// The presence check that ctx holds an act at (withStorageMoveCheck), nil for none.
func sidecarActCheckOf(ctx context.Context) SidecarPresenceCheck {
	hold, _ := ctx.Value(sidecarActHoldKey{}).(sidecarActHold)
	if hold == nil {
		return nil
	}
	return func(countersignedBytes []byte) (*bridge.WebAuthnEvidence, error) {
		return hold(countersignedBytes, true)
	}
}
