//go:build !sidecar_http && !ios_extension

// Going on without the device whose storage was moving to the hosted store (owner decision 1292), on another device of an
// Owner's. What only that device held is given up; the list of people and devices, and every repo that arrived, stay.
//
//	asks      our servers whose move it is, and whether that device has been away for long enough
//	opens     where the device gave its store over by a merge entry, what lies whole and closed with the hosted store: by
//	          the digest that the device filed before that entry (EvsRepo.openHeldMerge). A copy that isn't whole stays
//	          closed and is named, and so is a repo whose keys that device alone has, as gkm says it. Then nothing else is
//	          done until the person's second yes names each of them. That yes is recorded, and those alone are deleted. Where
//	          gkm doesn't say who has a repo's keys, the network's other devices that may have them are named instead, and
//	          no yes helps before each was heard for some minutes since, or is removed
//	records   the device and the repos that aren't in use with the hosted store, before the first entry. A cut goes on from
//	          there, and never takes in a repo that was made since
//	deletes   each of those repos, without now, so that for 7 days it can be undone. The hosted store drops a hidden copy
//	          of such a repo by itself. A vault or mailbox of another person's is theirs to delete, and the network's
//	          directory and list of listeners stay, since a network has each only once
//	ends      the designation of that device, so that nothing is waited for any more
//	removes   the device, last, as the person's own removal does
//
// The network's settings have to be with the hosted store: nothing works without them.
//
// A device may be lost before its person ever said yes on it, with its designation in the log and nothing of its store there.
// Our servers offer going on without it as well, by its own id. Removing it ends its turn by itself (endRemoved).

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

// How long another device has to be heard for after this one first missed a repo's keys, so that it had the time to hand them
// on.
const storageWithoutHeardInterval = 3 * time.Minute

// Gives the config log's side the end of a removed device's turn, which a build without the storage's moves doesn't have.
func init() {
	endRemovedStorageTurn = func(ctx context.Context, sidecar *Sidecar, sidecarId Id, entry *bridge.AuthPin) {
		(&storageMoveWithout{sidecar: sidecar}).endRemoved(ctx, sidecarId, entry)
	}
}

var (
	// The device that moves the storage was heard from lately.
	ErrStorageMoveHeard = errors.New("storage: the device that moves the storage is there")
	// The network's settings never reached the hosted store, so there is nothing to go on with.
	ErrStorageMoveSettings = errors.New("storage: the network's settings are on the device that moves the storage alone")
)

// What keeps this device from going on without the one that gave its store over. The person can turn that one on again, or
// say yes once more to going on without these repos (StorageMoves.GoOnWithout's leave).
type StorageMoveLeftError struct {
	// Their copies with the hosted store aren't whole, or are another Owner's own to open.
	RepoIds []Id
	// Only the other device has their keys.
	KeylessIds []Id
}

// See error.
func (self *StorageMoveLeftError) Error() string {
	parts := []string{}
	for _, part := range []struct {
		text    string
		repoIds []Id
	}{
		{text: "it stays closed with the hosted store", repoIds: self.RepoIds},
		{text: "only that device can read it", repoIds: self.KeylessIds},
	} {
		for _, repoId := range part.repoIds {
			parts = append(parts, fmt.Sprintf("%s (%s)", repoId, part.text))
		}
	}
	return "storage: not everything that the device that is gone brought can be kept: " + strings.Join(parts, ", ")
}

// Every repo that it names.
func (self *StorageMoveLeftError) All() []Id {
	return slices.Concat(self.RepoIds, self.KeylessIds)
}

// The refusal beneath, where one is.
func (self *StorageMoveLeftError) Unwrap() error {
	return ErrStorageMigrationIncomplete
}

// Nobody could say whether another device than the one that is gone has the keys of these repos. Nothing is given up, whatever
// a yes names, until each of Devices was heard for some minutes, or is removed from the network.
type StorageMoveHoldersError struct {
	RepoIds []Id
	// HeardAtMs is 0 where our servers don't say it.
	Devices []*StorageServedDevice
}

// See error.
func (self *StorageMoveHoldersError) Error() string {
	return fmt.Sprintf("storage: %d of the network's other devices may have the keys of what the device that is gone brought: turn them on first, for a few minutes, or remove those that won't come back",
		len(self.Devices))
}

// The refusal beneath.
func (self *StorageMoveHoldersError) Unwrap() error {
	return ErrStorageMigrationIncomplete
}

// What the person's yes to go on without a device is kept as.
type storageWithoutRecord struct {
	MigrationId Id `json:"migration_id"`
	SidecarId   Id `json:"sidecar_id"`
	// What the person's yes gives up: what wasn't in use with the hosted store then, or, of a device that gave its store
	// over, what they named.
	RepoIds []Id `json:"repo_ids,omitempty"`
	// They were named to the person. Those of a yes from before the merge entry weren't.
	Named bool `json:"named,omitempty"`
	// When this device first missed a repo's keys that another may have, by our servers' clock.
	Asked []storageWithoutAsk `json:"asked,omitempty"`
	// It holds Asked alone, and no yes to go on from.
	Waits bool `json:"waits,omitempty"`
}

// One repo whose keys this device missed, and when it first did.
type storageWithoutAsk struct {
	RepoId Id    `json:"repo_id"`
	AtMs   int64 `json:"at_ms"`
}

// When the repo's keys were first missed, nowMs for the first time. 0 where our servers' clock isn't known yet.
func (self *storageWithoutRecord) askedAt(repoId Id, nowMs int64) int64 {
	for _, ask := range self.Asked {
		if ask.RepoId == repoId {
			return ask.AtMs
		}
	}
	if nowMs != 0 {
		self.Asked = append(self.Asked, storageWithoutAsk{RepoId: repoId, AtMs: nowMs})
	}
	return nowMs
}

// Whether a call for migrationId goes on from the record, without asking our servers again whether the device is lost. Of a
// device that gave its store over it does only after a yes that named what can't be kept: until then nothing was given up,
// and the person may have turned that device on again instead.
func (self *storageWithoutRecord) goesOn(state *ConfigState, migrationId Id) bool {
	if self == nil || self.MigrationId != migrationId || self.Waits {
		return false
	}
	_, given := state.HostedStoreMerge(self.SidecarId)
	return self.Named || !given
}

// Takes in what the person's yes names in leave, and says whether that and the yes before it name everything in left.
func (self *storageWithoutRecord) takesIn(left *StorageMoveLeftError, leave []Id) bool {
	if !self.Named {
		self.RepoIds, self.Named = nil, true
	}
	for _, repoId := range left.All() {
		if slices.Contains(self.RepoIds, repoId) {
			continue
		}
		if !slices.Contains(leave, repoId) {
			return false
		}
		self.RepoIds = append(self.RepoIds, repoId)
	}
	return true
}

// Goes on without a device. It needs no storage here and names nothing of the mover's (storage_upgrade.go), which holds a
// store open: ur.io's page, whose program has no store in it, does it too.
type storageMoveWithout struct {
	sidecar *Sidecar
}

// See StorageMoves.
func (self *storageMoveWithout) goOnWithout(ctx context.Context, migrationId Id, leave []Id) error {
	return storageUpgradeMissing(self.goOn(ctx, migrationId, leave))
}

// Goes on without the devices that don't answer, after the person's yes to what that leaves behind.
func (self *storageMoveWithout) goOn(ctx context.Context, migrationId Id, leave []Id) error {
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
	if !record.goesOn(state, migrationId) {
		begun, err := self.beginWithout(ctx, state, migrationId)
		if err != nil {
			return err
		}
		if record != nil && record.MigrationId == migrationId && record.SidecarId == begun.SidecarId {
			begun.Asked = record.Asked
		}
		record = begun
		if record.goesOn(state, migrationId) {
			if err := evsCacheWriteJson(store, storageWithoutFileName, record); err != nil {
				return err
			}
		}
	}
	if hostedStorageComesFrom(state, record.SidecarId) {
		// asked again at each call: the device may have come back since the record was made
		goes := []Id{}
		if entry, given := state.HostedStoreMerge(record.SidecarId); given {
			opened, left, err := self.openGiven(ctx, state, entry, record)
			if holders := (*StorageMoveHoldersError)(nil); errors.As(err, &holders) {
				record.Waits = !record.Named
				if err := evsCacheWriteJson(store, storageWithoutFileName, record); err != nil {
					return err
				}
			}
			if err != nil {
				return err
			}
			if !record.takesIn(left, leave) {
				return left
			}
			if err := evsCacheWriteJson(store, storageWithoutFileName, record); err != nil {
				return err
			}
			state, goes = opened, left.All()
		} else {
			missing, err := self.notArrived(ctx, state)
			if err != nil {
				return err
			}
			goes = slices.DeleteFunc(missing, func(repoId Id) bool { return !slices.Contains(record.RepoIds, repoId) })
		}
		if err := self.deleteLost(ctx, state, goes); err != nil {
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
func (self *storageMoveWithout) beginWithout(ctx context.Context, state *ConfigState, migrationId Id) (*storageWithoutRecord, error) {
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
	deviceId := served.Moves[at].SidecarId
	if deviceId == (Id{}) {
		device, err := self.sidecar.computeApi().GetIdentityByClient(ctx, served.Moves[at].ClientId)
		if err != nil {
			return nil, err
		}
		deviceId = device.SidecarId
	}
	if deviceId == self.sidecar.currentIdentity().SidecarId || !hostedStorageComesFrom(state, deviceId) {
		// our servers name the device, and the log has to agree that it is one whose storage was moving
		return nil, fmt.Errorf("%w: the log names no storage of that device's", ErrStorageMigrationState)
	}
	record := &storageWithoutRecord{MigrationId: migrationId, SidecarId: deviceId}
	if _, given := state.HostedStoreMerge(deviceId); given {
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

// How this device opens what another one gave over; its calls are seams for tests.
type storageGivenOpener struct {
	ownId    Id
	memberId Id
	now      time.Time
	// Opens the repo's copy of the merge moveId by what the hosted store holds of it.
	open func(ctx context.Context, repoId Id, moveId Id) error
	// Makes this device the repo's admin, and answers the log that says so.
	admit func(ctx context.Context, repo *protocol.AclRepo) (*ConfigState, error)
	// The repo's newest key, ErrGkmKeyMissing where nobody handed it to this device.
	key func(ctx context.Context, repoId Id) (*EvsRepoKey, error)
	// Whether a device other than this one and goneId has the repo's keys, an error where gkm doesn't say.
	held func(ctx context.Context, repoId Id, goneId Id) (bool, error)
	// When our servers last heard from the network's devices, empty where they don't say.
	heard func(ctx context.Context) *StorageServedMoves
	// When the repo's keys were first missed, now for the first time (storageWithoutRecord.askedAt).
	askedAt func(repoId Id, nowMs int64) int64
}

// Opens what the device of entry brought and didn't open itself, before anything of that device ends. The answers are the
// log as it is then, and what can't be kept.
func (self *storageMoveWithout) openGiven(ctx context.Context, state *ConfigState, entry ConfigHostedMerge, record *storageWithoutRecord) (*ConfigState, *StorageMoveLeftError, error) {
	missing, err := self.notArrived(ctx, state)
	if err != nil {
		return nil, nil, err
	}
	client, err := self.sidecar.storageMigrationClient(ctx, StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: bytes.Clone(state.genesisChain[:])})
	if err != nil {
		return nil, nil, errors.Join(ErrStorageMoveAway, err)
	}
	evs, ownId := self.sidecar.EvsClient(), self.sidecar.currentIdentity().SidecarId
	if evs == nil || evs.args.Gkm == nil {
		return nil, nil, ErrStorageMoveAway
	}
	memberId, _ := configRowMember(state.SidecarRow(ownId))
	opener := &storageGivenOpener{
		ownId: ownId, memberId: memberId, now: self.sidecar.clock.Now(), key: evs.args.Gkm.CurrentRepoKey,
		open: func(ctx context.Context, repoId Id, moveId Id) error {
			_, _, err := client.Repo(repoId).openHeldMerge(ctx, moveId)
			if storageMergeNotWhole(err) {
				self.sidecar.log.Warningf("[storage]the copy of repo %s that the other device brought stays closed: %s", repoId, err)
			}
			return err
		},
		admit: func(ctx context.Context, repo *protocol.AclRepo) (*ConfigState, error) {
			return self.becomeAdmin(ctx, repo, ownId)
		},
		held: func(ctx context.Context, repoId Id, goneId Id) (bool, error) {
			keys, ok := evs.args.Gkm.(interface {
				HeldElsewhere(ctx context.Context, repoId Id, without Id) (bool, error)
			})
			if !ok {
				return false, ErrGkmUnavailable
			}
			held, err := keys.HeldElsewhere(ctx, repoId, goneId)
			if held || err != nil {
				self.sidecar.log.Infof("[storage]the keys of repo %s are missing here: another device has them: %t, %v", repoId, held, err)
			}
			return held, err
		},
		heard: func(ctx context.Context) *StorageServedMoves {
			served, err := self.sidecar.StorageMoves().Served(ctx)
			if err != nil {
				self.sidecar.log.Infof("[storage]when the network's devices were last heard was not read: %s", err)
				return &StorageServedMoves{}
			}
			return served
		},
		askedAt: record.askedAt,
	}
	opened, left, err := opener.openAll(ctx, state, entry, missing)
	if holders := (*StorageMoveHoldersError)(nil); errors.As(err, &holders) {
		names := self.sidecar.deviceNames()
		for _, device := range holders.Devices {
			if device.DeviceName == "" {
				device.DeviceName = names[device.SidecarId]
			}
		}
	}
	return opened, left, err
}

// Opens each of missing that the device of entry brought. One whose copy isn't whole is named, and so is one that this
// device may read and that the other alone could: the network would have it and nobody could open it once that device is
// removed.
func (self *storageGivenOpener) openAll(ctx context.Context, state *ConfigState, entry ConfigHostedMerge, missing []Id) (*ConfigState, *StorageMoveLeftError, error) {
	acl, err := state.Acl()
	if err != nil {
		return nil, nil, err
	}
	left := &StorageMoveLeftError{}
	for _, repoId := range missing {
		repo := acl.Repo(repoId)
		if !storageRepoAdminIs(repo, entry.SidecarId) {
			continue
		}
		if aclRepoRowOwnerBound(repo) && !bytes.Equal(repo.GetOwnerMemberId(), self.memberId.Bytes()) {
			// another Owner's own: a device of theirs opens it
			left.RepoIds = append(left.RepoIds, repoId)
			continue
		}
		if !storageRepoAdminIs(repo, self.ownId) {
			if state, err = self.admit(ctx, repo); err != nil {
				return nil, nil, err
			}
		}
		if err := self.open(ctx, repoId, entry.MigrationId); storageMergeNotWhole(err) {
			left.RepoIds = append(left.RepoIds, repoId)
		} else if err != nil {
			return nil, nil, errors.Join(ErrStorageMoveAway, err)
		}
	}
	if left.KeylessIds, err = self.keyless(ctx, state, entry.SidecarId, left.RepoIds); err != nil {
		if holders := (*StorageMoveHoldersError)(nil); errors.As(err, &holders) {
			return nil, nil, err
		}
		return nil, nil, errors.Join(ErrStorageMoveAway, err)
	}
	return state, left, nil
}

// The repos that sidecarId brought, that this device may read, and whose keys that device alone has, those in closed left out.
// One whose keys another device has isn't among them: it hands them on once it's on. A *StorageMoveHoldersError where that
// can't be told yet.
func (self *storageGivenOpener) keyless(ctx context.Context, state *ConfigState, sidecarId Id, closed []Id) ([]Id, error) {
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	keyless, unsaid := []Id{}, []Id{}
	for _, repoId := range acl.RepoIds() {
		repo := acl.Repo(repoId)
		if storageSecondDeleted(repo) || slices.Contains(closed, repoId) || !storageRepoAdminIs(repo, sidecarId) || !self.mayRead(acl, repoId, self.ownId) {
			continue
		}
		if _, err := self.key(ctx, repoId); err == nil {
			continue
		} else if !errors.Is(err, ErrGkmKeyMissing) {
			return nil, err
		}
		held, err := self.held(ctx, repoId, sidecarId)
		switch {
		case err != nil && ctx.Err() != nil:
			return nil, err
		case err != nil:
			unsaid = append(unsaid, repoId)
		case !held:
			keyless = append(keyless, repoId)
		}
	}
	if len(unsaid) == 0 {
		return keyless, nil
	}
	alone, err := self.awaitHolders(ctx, state, acl, sidecarId, unsaid)
	return append(keyless, alone...), err
}

// Those of repoIds, for which gkm doesn't say who has the keys, that no device but goneId can have: every other one that may
// read the repo was heard for long enough since this one first missed its keys, and handed none on.
func (self *storageGivenOpener) awaitHolders(ctx context.Context, state *ConfigState, acl *AclState, goneId Id, repoIds []Id) ([]Id, error) {
	served := self.heard(ctx)
	devices := map[Id]*StorageServedDevice{}
	for _, device := range served.Heard {
		if device != nil {
			devices[device.SidecarId] = device
		}
	}
	alone, holders := []Id{}, &StorageMoveHoldersError{}
	for _, repoId := range repoIds {
		askedAtMs, waits := self.askedAt(repoId, served.NowMs), false
		for _, sidecarId := range state.SidecarIds() {
			if sidecarId == self.ownId || sidecarId == goneId || !self.mayHold(state, acl, repoId, sidecarId) {
				continue
			}
			device := devices[sidecarId]
			if device == nil {
				device = &StorageServedDevice{SidecarId: sidecarId}
			}
			if askedAtMs != 0 && askedAtMs+storageWithoutHeardInterval.Milliseconds() <= device.HeardAtMs {
				continue
			}
			waits = true
			if !slices.ContainsFunc(holders.Devices, func(held *StorageServedDevice) bool { return held.SidecarId == sidecarId }) {
				holders.Devices = append(holders.Devices, device)
			}
		}
		if waits {
			holders.RepoIds = append(holders.RepoIds, repoId)
		} else {
			alone = append(alone, repoId)
		}
	}
	if len(holders.RepoIds) != 0 {
		return nil, holders
	}
	return alone, nil
}

// Whether the network's device sidecarId may have the repo's keys. One that is parked or suspended has no rights meanwhile, but
// may come back with them.
func (self *storageGivenOpener) mayHold(state *ConfigState, acl *AclState, repoId Id, sidecarId Id) bool {
	row := state.SidecarRow(sidecarId)
	if row.GetRevokedAt() != 0 {
		return false
	}
	memberId, _ := configRowMember(row)
	if state.Parked(sidecarId) || acl.Suspended(sidecarId) || acl.Suspended(memberId) {
		return true
	}
	_, standing := state.standingSidecar(sidecarId, max(state.timeMs, self.now.UnixMilli()))
	return standing && self.mayRead(acl, repoId, sidecarId)
}

// Whether the log lets the device read the repo now.
func (self *storageGivenOpener) mayRead(acl *AclState, repoId Id, sidecarId Id) bool {
	return acl.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceEvs, self.now).Rights.Has(AclEvsRead)
}

// Files this device as the repo's admin, whose word the hosted store takes, and waits for the log to say so.
func (self *storageMoveWithout) becomeAdmin(ctx context.Context, repo *protocol.AclRepo, ownId Id) (*ConfigState, error) {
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
	return storageLogAt(ctx, self.sidecar, pins[len(pins)-1])
}

// The network's repos that aren't in use with the hosted store, those left out that were deleted.
func (self *storageMoveWithout) notArrived(ctx context.Context, state *ConfigState) ([]Id, error) {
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

// Deletes each of repoIds that is this person's to delete, so that it can be undone for 7 days.
func (self *storageMoveWithout) deleteLost(ctx context.Context, state *ConfigState, repoIds []Id) error {
	acl, err := state.Acl()
	if err != nil {
		return err
	}
	ownId := self.sidecar.currentIdentity().SidecarId
	memberId, _ := configRowMember(state.SidecarRow(ownId))
	for _, repoId := range repoIds {
		repo := acl.Repo(repoId)
		if !storageLostRepoGoes(repo, memberId) {
			continue
		}
		act, err := self.sidecar.newAct(SidecarActConfirmed)
		if err != nil {
			return err
		}
		if err := addLostRepoDelete(act, repo, ownId); err != nil {
			return err
		}
		if _, err := act.Run(ctx, nil); err != nil {
			return storageActPending(err)
		}
	}
	return nil
}

// Ends the device's designation, so that nothing is waited for any more.
func (self *storageMoveWithout) endSource(ctx context.Context, state *ConfigState, sidecarId Id) (*ConfigState, error) {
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
	return storageLogAt(ctx, self.sidecar, pins[len(pins)-1])
}

// Ends the turn of a device that was removed at entry, where nothing of its store is known here: the storage of the devices
// after it would wait for it. Anything else that it leaves is the person's to answer for (GoOnWithout), and so is this where it
// fails, since our servers offer that for a removed device at once. The removal stands either way.
func (self *storageMoveWithout) endRemoved(ctx context.Context, sidecarId Id, entry *bridge.AuthPin) {
	state, err := self.sidecar.verifiedConfigState()
	if err != nil || !hostedStorageComesFrom(state, sidecarId) {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storageUpgradeEndTimeout)
	defer cancel()
	if err := func() error {
		state, err := storageLogAt(ctx, self.sidecar, entry)
		if err != nil {
			return err
		}
		identity := self.sidecar.currentIdentity()
		if identity == nil || !state.ownersOwnDevice(identity.SidecarId, max(state.timeMs, self.sidecar.clock.Now().UnixMilli())) {
			return fmt.Errorf("%w: an Owner's device ends it", ErrStorageRefused)
		}
		missing, err := self.notArrived(ctx, state)
		if err != nil {
			return err
		}
		if !storageRemovedBroughtNothing(state, sidecarId, missing) {
			return ErrStorageMigrationIncomplete
		}
		_, err = self.endSource(ctx, state, sidecarId)
		return err
	}(); err != nil {
		self.sidecar.log.Infof("[storage]the removed device's part of the move stands: %s", err)
	}
}

// Whether sidecarId was removed with nothing of its store known here: it gave nothing over, and each of missing, the repos
// that aren't in use with the hosted store, is another device's to bring.
func storageRemovedBroughtNothing(state *ConfigState, sidecarId Id, missing []Id) bool {
	row := state.SidecarRow(sidecarId)
	_, given := state.HostedStoreMerge(sidecarId)
	acl, err := state.Acl()
	if err != nil || row == nil || row.GetRevokedAt() == 0 || given {
		return false
	}
	return !slices.ContainsFunc(missing, func(repoId Id) bool {
		repo := acl.Repo(repoId)
		return storageRepoAdminIs(repo, sidecarId) || !slices.ContainsFunc(state.HostedStorageSources(), func(source ConfigIndexer) bool {
			_, given := state.HostedStoreMerge(source.SidecarId)
			return given && storageRepoAdminIs(repo, source.SidecarId)
		})
	})
}

// What a yes that names repos gives up, as the person is asked for it.
type storageLeave struct {
	// The repos that the log has and that aren't deleted, each once.
	repoIds []Id
	// The names of those that go to the trash. The others stay closed, being another person's or the network's one of a kind.
	trashNames []string
}

// newStorageLeave of this member by the log as the device has it, and without one where it has none.
func (self *Sidecar) storageLeaveOf(repoIds []Id) *storageLeave {
	state, err := self.verifiedConfigState()
	if err != nil {
		return newStorageLeave(nil, Id{}, repoIds)
	}
	acl, err := state.Acl()
	identity := self.currentIdentity()
	if err != nil || identity == nil {
		return newStorageLeave(nil, Id{}, repoIds)
	}
	memberId, _ := configRowMember(state.SidecarRow(identity.SidecarId))
	return newStorageLeave(acl, memberId, repoIds)
}

// Without a log to read, a nil acl, every repo counts as one that goes to the trash.
func newStorageLeave(acl *AclState, memberId Id, repoIds []Id) *storageLeave {
	leave := &storageLeave{}
	for _, repoId := range repoIds {
		if slices.Contains(leave.repoIds, repoId) {
			continue
		}
		repo := &protocol.AclRepo{}
		if acl != nil {
			if repo = acl.Repo(repoId); repo == nil || storageSecondDeleted(repo) {
				continue
			}
		}
		leave.repoIds = append(leave.repoIds, repoId)
		if storageLostRepoGoes(repo, memberId) {
			leave.trashNames = append(leave.trashNames, storageLeftName(repoId, repo.GetKind()))
		}
	}
	return leave
}

// A repo's name in a prompt: what it's for, or how its id begins, by which ur lists it. Its own name is behind its keys.
func storageLeftName(repoId Id, kind protocol.RepoKind) string {
	switch kind {
	case protocol.RepoKind_REPO_KIND_RECORD:
		return "sessions"
	case protocol.RepoKind_REPO_KIND_VAULT:
		return "passwords"
	case protocol.RepoKind_REPO_KIND_MAILBOX:
		return "mail"
	case protocol.RepoKind_REPO_KIND_MAILCFG:
		return "mail settings"
	}
	return repoId.String()[:8]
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

// Adds this device as an admin of the repo.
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
