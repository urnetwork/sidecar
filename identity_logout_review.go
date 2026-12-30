//go:build !ios_extension && !sidecar_http

// What a person reads before they sign this device out of its network, and the sign-out that act confirms (§5.6;
// QD-1767). Signing out of the account only closes the Sidecar and keeps its state; this is the device's own row's
// Sign out, which revokes the device and wipes what it holds of the network.
//
// The review names every repo whose only copy goes with the device: each one of a Community store this device holds,
// and each one an earlier store of this device still waits to move out of. The config repo, the directory and the
// listeners are the network's own bookkeeping, which a new store writes again, so the review leaves them out, and so it
// does a vault this device's store holds nothing of: an app makes its member's vault by itself. It also counts the
// changes this device has not sent yet, and names each shared inbox, and the Team's record, whose keys nobody else is known
// to hold, having handed them on to whoever still lacks them (config_inbox_keys.go). The act names the review it confirms
// and is refused where the device would lose something else by then, so nobody confirms a loss they were not shown.

package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// What the device would lose has changed since the review the sign-out names: show it again.
var ErrSidecarLogoutReviewStale = errors.New("what this device would lose has changed since it was shown: review the sign-out again")

// One repo whose only copy this device holds. Its name is the directory's, which the app joins by the id.
type SidecarLogoutRepo struct {
	RepoId Id                `json:"repo_id"`
	Kind   protocol.RepoKind `json:"kind"`
}

// What signing this device out loses.
type SidecarLogoutReview struct {
	NetworkId Id `json:"network_id"`
	SidecarId Id `json:"sidecar_id"`
	// By repo id. A person moves or exports them first, or loses them.
	OnlyCopies []SidecarLogoutRepo `json:"only_copies"`
	// The shared inboxes this device reads whose keys may go with it, by repo id. A person waits until somebody else
	// reads the inbox, or loses its mail for everyone.
	Inboxes []*InboxKeys `json:"inboxes,omitempty"`
	// Changes written here and not yet delivered to the network's store.
	Queued int `json:"queued"`
	// Names this review to LogoutReviewed.
	ReviewSha256 string `json:"review_sha256"`
}

// What signing this device out of its network would lose now. It changes nothing but the keys it hands on. ErrSidecarDevicesPrecondition while
// the Sidecar is locked or not enrolled, and ErrSidecarActNoAuthority before it has verified its network, since the
// repos it holds are not known then. A network that nobody has started, as its store says, has none, and a device that waits
// to be let in was given none.
func (self *Sidecar) ReviewLogout() (*SidecarLogoutReview, error) {
	identity, err := self.devicesReady()
	if err != nil {
		return nil, err
	}
	state, err := self.configState()
	if err != nil {
		if self.NetworkStart() != SidecarNetworkStartAbsent && self.logStanding().State != SidecarWaitWaiting {
			return nil, ErrSidecarActNoAuthority
		}
		status := self.StorageStatus()
		review := &SidecarLogoutReview{
			NetworkId: identity.NetworkId, SidecarId: identity.SidecarId, Queued: status.Queued + status.Left, OnlyCopies: []SidecarLogoutRepo{},
		}
		review.ReviewSha256 = review.digest(identity.Generation)
		return review, nil
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	kinds := map[Id]protocol.RepoKind{}
	for _, repoId := range acl.RepoIds() {
		if row := acl.Repo(repoId); row != nil {
			kinds[repoId] = row.GetKind()
		}
	}
	migrations, err := func() ([]*SidecarMigration, error) {
		ctx, cancel := context.WithTimeout(self.ctx, self.inboxKeyWait())
		defer cancel()
		return self.logoutMigrations(ctx)
	}()
	if err != nil {
		return nil, err
	}
	status := self.StorageStatus()
	review := &SidecarLogoutReview{
		NetworkId: identity.NetworkId, SidecarId: identity.SidecarId, Queued: status.Queued + status.Left,
		OnlyCopies: logoutOnlyCopies(identity.SidecarId, status, kinds, migrations, self.logoutVaultEmpty),
		Inboxes:    self.logoutInboxes(state, identity.SidecarId),
	}
	review.ReviewSha256 = review.digest(identity.Generation)
	return review, nil
}

// The moves that say what a store of this device's still has, oldest first. One by which this device gave its whole storage
// to another one names no folder that went, so it is left out once nothing is left here (gaveAll).
func (self *Sidecar) logoutMigrations(ctx context.Context) ([]*SidecarMigration, error) {
	engine, component := self.StorageMigrations(), self.storageComponent()
	if engine == nil {
		return nil, nil
	}
	migrations, err := engine.List()
	if err != nil || component == nil {
		return migrations, err
	}
	gave, err := component.gaveAll(ctx)
	if err != nil {
		// they stay named
		self.log.Infof("[identity]what is left of the storage that this device gave away was not read: %s", err)
	}
	if !gave {
		return migrations, nil
	}
	return slices.DeleteFunc(migrations, func(migration *SidecarMigration) bool {
		return migration.State == SidecarMigrationDone && migration.home() && migration.Home.Elsewhere
	}), nil
}

// Signs this device out as LogoutWith does, once the person has confirmed the review args names. ErrSidecarActMode for any
// other caller, ErrSidecarLogoutReviewStale where the device would lose something else now; LogoutWith's own errors: a
// store on this device goes by its own yes alone (SidecarLogoutArgs.DeleteStorage), which the review doesn't stand for.
func (self *Sidecar) LogoutReviewed(ctx context.Context, args *SidecarLogoutArgs) error {
	networkId, err := self.BeginLogoutReviewed(ctx, args)
	if err != nil {
		return err
	}
	return self.instance.FinishNetworkErase(networkId)
}

// LogoutReviewed up to the network's end in this Sidecar, for a host that runs more of the network (BeginLogout).
func (self *Sidecar) BeginLogoutReviewed(ctx context.Context, args *SidecarLogoutArgs) (Id, error) {
	if args == nil || args.Origin != SidecarActConfirmed || args.HarnessAncestor {
		return Id{}, ErrSidecarActMode
	}
	review, err := self.ReviewLogout()
	if err != nil {
		return Id{}, err
	}
	if args.ReviewSha256 != review.ReviewSha256 {
		return Id{}, ErrSidecarLogoutReviewStale
	}
	return self.BeginLogout(ctx, args)
}

// The shared inboxes, and the Team's record, that sidecarId, this device, reads and whose keys may go with it, once it
// handed them on.
func (self *Sidecar) logoutInboxes(state *ConfigState, sidecarId Id) []*InboxKeys {
	handOn := func() func(ctx context.Context, repoId Id) (bool, error) {
		self.revokePlans.stateLock.Lock()
		defer self.revokePlans.stateLock.Unlock()
		return self.revokePlans.inboxKeyHandOn
	}()
	if handOn == nil {
		handOn = self.handOnInboxKey
	}
	leaving := state.inboxesLosingDevices([]Id{sidecarId}, nil, Id{})
	ctx, cancel := context.WithTimeout(self.ctx, self.inboxKeyWait())
	defer cancel()
	inboxes := []*InboxKeys{}
	for _, inbox := range leaving {
		if inbox.Keys == InboxKeysOthers {
			handed, err := handOn(ctx, inbox.RepoId)
			if handed {
				continue
			}
			if err != nil {
				self.log.Infof("[identity]the keys of repo %s (%s) were not handed on: %s", inbox.RepoId, inbox.Kind(), err)
			}
			inbox.Keys = InboxKeysUnhanded
		}
		inboxes = append(inboxes, inbox)
	}
	movedCtx, cancelMoved := context.WithTimeout(self.ctx, self.inboxKeyWait())
	defer cancelMoved()
	moved, err := self.movedReposAfter(movedCtx, state, state.movedRemoval([]Id{sidecarId}, nil))
	if err != nil {
		self.log.Infof("[identity]the repos this device moved something into were not looked at: %s", err)
	}
	return append(inboxes, moved...)
}

// Whether this device's store in use holds nothing of a vault: it lists no object, so no statement of any of its refs
// either, or the vault an app has just made has no key yet. False where the store does not answer that, so the review
// names the vault.
func (self *Sidecar) logoutVaultEmpty(vaultId Id) bool {
	client := self.EvsClient()
	if client == nil {
		return false
	}
	timeout := self.settings.Storage.Migrate.ProposalCountTimeout
	if timeout <= 0 {
		timeout = DefaultSidecarStorageSettings().Migrate.ProposalCountTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	objectCount := int64(0)
	err := storageMigrateListObjects(ctx, client, vaultId, func(*protocol.EvsListedObject) error {
		// one says it, and the join's page asks each time it is read
		objectCount += 1
		return io.EOF
	})
	return storageMigrateHoldsNone(objectCount, err)
}

// The repos whose only copy sidecarId holds: with the current store here, every repo of the network but a vault that
// holds nothing by vaultEmpty, and whatever the current store is, each repo a store here has not moved out, and each a
// move under way has brought here. migrations are oldest first, so a later move decides: a repo that moved away and came
// back is only here again. While the current store is only cleaned up after its move to our servers, it is as one left here:
// that move's record names all there is in it, and what was made since is with our servers alone.
func logoutOnlyCopies(sidecarId Id, status *SidecarStorageState, kinds map[Id]protocol.RepoKind, migrations []*SidecarMigration, vaultEmpty func(vaultId Id) bool) []SidecarLogoutRepo {
	only := map[Id]protocol.RepoKind{}
	if status.HolderThis && !slices.ContainsFunc(migrations, func(migration *SidecarMigration) bool { return migration.cleansUpAt(sidecarId) }) {
		for repoId, kind := range kinds {
			if kind == protocol.RepoKind_REPO_KIND_VAULT && vaultEmpty(repoId) {
				continue
			}
			only[repoId] = kind
		}
	}
	for _, migration := range migrations {
		if migration == nil {
			continue
		}
		leaves := logoutHeldStore(sidecarId, migration.Source)
		arrives := migration.Destination != nil && logoutHeldStore(sidecarId, *migration.Destination)
		for _, repo := range migration.Repos {
			switch {
			case repo == nil:
			case arrives && migration.logoutBrings(repo):
				// a move that ended brought it into the current store, which another device may hold by now
				kind, known := kinds[repo.RepoId]
				if known && (status.HolderThis || migration.State != SidecarMigrationDone) &&
					(kind != protocol.RepoKind_REPO_KIND_VAULT || !vaultEmpty(repo.RepoId)) {
					only[repo.RepoId] = kind
				}
			case !leaves:
			case logoutRepoMoved(repo.Step):
				delete(only, repo.RepoId)
			default:
				only[repo.RepoId] = cmp.Or(kinds[repo.RepoId], repo.Kind)
			}
		}
	}
	repos := []SidecarLogoutRepo{}
	for repoId, kind := range only {
		switch kind {
		case protocol.RepoKind_REPO_KIND_CONFIG, protocol.RepoKind_REPO_KIND_DIRECTORY, protocol.RepoKind_REPO_KIND_LISTENERS:
			continue
		}
		repos = append(repos, SidecarLogoutRepo{RepoId: repoId, Kind: kind})
	}
	slices.SortFunc(repos, func(a SidecarLogoutRepo, b SidecarLogoutRepo) int { return a.RepoId.Cmp(b.RepoId) })
	return repos
}

// Whether the migration brought everything out of the store on sidecarId to our servers and only cleans up there.
func (self *SidecarMigration) cleansUpAt(sidecarId Id) bool {
	return self != nil && self.Upgrade != nil && self.State == SidecarMigrationRunning && self.Stage == StorageMoveStageCleaning &&
		logoutHeldStore(sidecarId, self.Source)
}

// Whether store, a migration's source or destination, is on this device.
func logoutHeldStore(sidecarId Id, store StorageStoreRef) bool {
	switch store.Mode {
	case StorageModeIsland, StorageModeNetwork:
		return store.HolderId != nil && *store.HolderId == sidecarId
	}
	return false
}

// Whether the destination has verified its copy of a repo, so this device's is no longer the only one.
func logoutRepoMoved(step SidecarMigrationStep) bool {
	switch step {
	case SidecarMigrationStepVerified, SidecarMigrationStepActivated, SidecarMigrationStepFreeing,
		SidecarMigrationStepDelivering, SidecarMigrationStepFreed:
		return true
	}
	return false
}

// Whether the move brings repo to its destination by now. From the change-over on that is all of it, whatever arrived yet:
// the source is closed to everybody, and this device alone goes on with the move.
func (self *SidecarMigration) logoutBrings(repo *SidecarMigrationRepo) bool {
	changesOver := self.State != SidecarMigrationDone && (self.LogHandedOver || self.Home != nil && self.Home.Committed)
	return logoutRepoMoved(repo.Step) || changesOver && !repo.Finished()
}

// Names what a person was shown: the enrollment, each repo and whether changes wait, not how many, since the count
// moves on its own.
func (self *SidecarLogoutReview) digest(generation int64) string {
	digest := sha256.New()
	digest.Write([]byte("urnetwork-sidecar-v1/logout-review\x00"))
	digest.Write(self.NetworkId.Bytes())
	digest.Write(self.SidecarId.Bytes())
	digest.Write(binary.BigEndian.AppendUint64(nil, uint64(generation)))
	waiting := byte(0)
	if 0 < self.Queued {
		waiting = 1
	}
	digest.Write([]byte{waiting})
	for _, repo := range self.OnlyCopies {
		digest.Write(repo.RepoId.Bytes())
	}
	for _, inbox := range self.Inboxes {
		digest.Write([]byte("\x00inbox\x00" + inbox.Keys))
		digest.Write(inbox.RepoId.Bytes())
	}
	return hex.EncodeToString(digest.Sum(nil))
}
