//go:build !sidecar_http && !ios_extension

// Going on without the device whose storage was moving to the hosted store (owner decision 1292), on another device of an
// Owner's. What only that device held is given up; the list of people and devices, and every repo that arrived, stay.
//
//	asks      our servers whose move it is, and whether that device has been away for long enough
//	opens     where the device gave its store over by a merge entry, what lies whole and closed with the hosted store: by
//	          the digest that the device filed before that entry (EvsRepo.openHeldMerge). A copy that isn't whole stays
//	          closed and is named, and so is a repo whose keys that device alone has. Then nothing else is done: nothing
//	          of such a device's is deleted here, and its designation is what lets its copies open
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
	"net/http"
	"slices"
	"strings"
	"time"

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

// What keeps this device from going on without the one that gave its store over. The person can turn that one on again, or
// delete these repos.
type StorageMoveLeftError struct {
	RepoIds []Id
	// Only the other device has their keys. Else their copies with the hosted store aren't whole.
	Keyless bool
}

func (self *StorageMoveLeftError) Error() string {
	names := []string{}
	for _, repoId := range self.RepoIds {
		names = append(names, repoId.String())
	}
	if self.Keyless {
		return "storage: only the device that is gone can read what it brought: " + strings.Join(names, ", ")
	}
	return "storage: what the device that is gone brought isn't whole with the hosted store and stays closed: " + strings.Join(names, ", ")
}

func (self *StorageMoveLeftError) Unwrap() error {
	return ErrStorageMigrationIncomplete
}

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
		if entry, given := state.HostedStoreMerge(record.SidecarId); given {
			state, err = self.openGiven(ctx, state, entry)
		} else {
			state, err = self.deleteMissing(ctx, state, record)
		}
		if err != nil {
			return err
		}
		if state, err = self.endSource(ctx, state, record.SidecarId); err != nil {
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
	record := &storageWithoutRecord{MigrationId: migrationId, SidecarId: device.SidecarId}
	if _, given := state.HostedStoreMerge(device.SidecarId); given {
		return record, nil
	}
	record.RepoIds, err = self.notArrived(ctx, state)
	return record, err
}

// Whether the repo's rows name sidecarId as one of its admins: true for what that device entered itself.
func storageRepoAdminIs(repo *protocol.AclRepo, sidecarId Id) bool {
	return slices.ContainsFunc(repo.GetAdmins(), func(admin *protocol.AclRepoAdminRow) bool {
		return AclRepoAdminStands(admin) && bytes.Equal(admin.GetSidecarId(), sidecarId.Bytes())
	})
}

// Whether the hosted store answered that it holds no whole copy to open. A right or an entry that it doesn't know yet is
// asked for again.
func storageMergeNotWhole(err error) bool {
	refusal, ok := EvsErrorOf(err)
	return ok && !storageMigrateRetryableRepoError(err) &&
		(refusal.Status == http.StatusConflict && refusal.Code != protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING || storageUpgradeNoRepo(err))
}

// Opens what the device of entry brought and didn't open itself, before anything of that device ends. *StorageMoveLeftError
// where a copy isn't whole, or where that device alone could read what it brought: the network would have it and nobody
// could open it once that device is removed.
func (self *storageTeamMover) openGiven(ctx context.Context, state *ConfigState, entry ConfigHostedMerge) (*ConfigState, error) {
	missing, err := self.notArrived(ctx, state)
	if err != nil {
		return nil, err
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	client, err := self.sidecar.storageMigrationClient(ctx, StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: bytes.Clone(state.genesisChain[:])})
	if err != nil {
		return nil, errors.Join(ErrStorageMoveAway, err)
	}
	ownId := self.sidecar.currentIdentity().SidecarId
	memberId, _ := configRowMember(state.SidecarRow(ownId))
	left := []Id{}
	for _, repoId := range missing {
		repo := acl.Repo(repoId)
		if !storageRepoAdminIs(repo, entry.SidecarId) {
			continue
		}
		if aclRepoRowOwnerBound(repo) && !bytes.Equal(repo.GetOwnerMemberId(), memberId.Bytes()) {
			// another Owner's own: a device of theirs opens it
			left = append(left, repoId)
			continue
		}
		if !storageRepoAdminIs(repo, ownId) {
			if state, err = self.becomeAdmin(ctx, repo, ownId); err != nil {
				return nil, err
			}
		}
		if _, _, err := client.Repo(repoId).openHeldMerge(ctx, entry.MigrationId); storageMergeNotWhole(err) {
			self.sidecar.log.Warningf("[storage]the copy of repo %s that the other device brought stays closed: %s", repoId, err)
			left = append(left, repoId)
		} else if err != nil {
			return nil, errors.Join(ErrStorageMoveAway, err)
		}
	}
	if 0 < len(left) {
		return nil, &StorageMoveLeftError{RepoIds: left}
	}
	evs := self.sidecar.EvsClient()
	if evs == nil || evs.args.Gkm == nil {
		return nil, ErrStorageMoveAway
	}
	left, err = storageMergeKeyless(ctx, state, evs.args.Gkm.CurrentRepoKey, entry.SidecarId, ownId, self.sidecar.clock.Now())
	if err != nil {
		return nil, errors.Join(ErrStorageMoveAway, err)
	}
	if 0 < len(left) {
		return nil, &StorageMoveLeftError{RepoIds: left, Keyless: true}
	}
	return state, nil
}

// The repos that sidecarId brought, that this device may read, and whose keys nobody handed to it. Our servers take a merged
// repo's keys for others only once it's open, from the device that brought it.
func storageMergeKeyless(ctx context.Context, state *ConfigState, key func(ctx context.Context, repoId Id) (*EvsRepoKey, error), sidecarId Id, ownId Id, now time.Time) ([]Id, error) {
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	keyless := []Id{}
	for _, repoId := range acl.RepoIds() {
		repo := acl.Repo(repoId)
		if storageSecondDeleted(repo) || !storageRepoAdminIs(repo, sidecarId) ||
			!acl.EvsAccess(AclSidecarSubject(ownId), repoId, AclTokenAudienceEvs, now).Rights.Has(AclEvsRead) {
			continue
		}
		if _, err := key(ctx, repoId); errors.Is(err, ErrGkmKeyMissing) {
			keyless = append(keyless, repoId)
		} else if err != nil {
			return nil, err
		}
	}
	return keyless, nil
}

// Files this device as the repo's admin, whose word the hosted store takes, and waits for the log to say so.
func (self *storageTeamMover) becomeAdmin(ctx context.Context, repo *protocol.AclRepo, ownId Id) (*ConfigState, error) {
	act, err := self.sidecar.newAct(SidecarActConfirmed)
	if err != nil {
		return nil, err
	}
	if err := addOwnRepoAdmin(act, repo, ownId); err != nil {
		return nil, err
	}
	pins, err := act.Run(ctx, nil)
	if err != nil {
		return nil, storageActPending(err)
	}
	return self.awaitLog(ctx, pins[len(pins)-1])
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

// Deletes what the record names and still isn't there.
func (self *storageTeamMover) deleteMissing(ctx context.Context, state *ConfigState, record *storageWithoutRecord) (*ConfigState, error) {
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
	return state, nil
}

// Ends the device's designation, so that nothing is waited for any more.
func (self *storageTeamMover) endSource(ctx context.Context, state *ConfigState, sidecarId Id) (*ConfigState, error) {
	act, err := self.sidecar.newAct(SidecarActConfirmed)
	if err != nil {
		return nil, err
	}
	if err := act.Add(bridge.SignedType_SIGNED_INDEXER_SET, hostedDesignationEnd(state, sidecarId)); err != nil {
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
	if !storageRepoAdminIs(repo, ownId) {
		if err := addOwnRepoAdmin(act, repo, ownId); err != nil {
			return err
		}
	}
	return act.Add(bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{RepoId: repo.GetRepoId(), DeletionId: NewEvsRepoId().Bytes()})
}

func addOwnRepoAdmin(act *sidecarAct, repo *protocol.AclRepo, ownId Id) error {
	return act.Add(bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
		RepoId: repo.GetRepoId(), SidecarId: ownId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
	})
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
