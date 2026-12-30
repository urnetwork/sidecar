//go:build !sidecar_http && !ios_extension

// Repos that our servers deleted for good after a plan's end (owner decision 1504), taken out of the network's log.
// Nobody of the network signed that deletion, so the log goes on naming them as standing, and while it does nothing takes
// their place: a member has one vault and one mailbox, a repository keeps its name.
//
//	learned   from the hosted evs, which answers 409 SHREDDING for a repo that this device just asked for. A repo that
//	          nobody asks for stays named, and is in nobody's way
//	proof     that answer alone, given again right before each statement. One that is moved, unknown, not finished,
//	          arriving or deleted for 7 days, a token refused, or no answer at all proves nothing, and the repo stays
//	only      while the network's store in use is the hosted one, its plan keeps storage there now, so that somebody pays
//	          again, and no storage moves or comes back on this device. What api said last may be from before the plan
//	          ended, as on a device that slept through it, so api is asked anew before anything is filed; while it doesn't
//	          answer, the repo stays
//	who       a device that administers the repo. One of a member's own (vault, mailbox, saved passwords, an agent's) may
//	          have lost its admins since, so another consented device of the member adds itself first, as it does for a vault
//	          that was never finished. Any other whose admins are all gone stays named: taking it over is a person's act
//	files     RepoDelete with now, since nothing is left that a restore could bring back. The deletion at evs is under way
//	          already, so nothing is asked of it. Several devices may do this at once: the log takes one
//	new       what needs such a repo makes a new one, under a new id, as it did the first time: the member's next look for
//	          their vault or mailbox, the next password saved, an agent's next start, a person who makes the repository
//	          again. The old row stays in the log as deleted
//
// The repos with the network's settings are never deleted at a plan's end, so an answer about one of them does nothing.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// evs has the repo in another state than for good deleted, or doesn't say.
	errEvsRepoNotEnded = errors.New("evs: the repo isn't deleted for good")
	// Nothing leaves the log for a deletion while this holds.
	errEvsEndedRepoWaits = errors.New("evs: the network's storage isn't with URnetwork, isn't paid for, or moves")
)

// EvsClientArgs.RepoEnded: never blocks.
func (self *Sidecar) noteEndedRepo(repoId Id) {
	if self.storage.ended.note(repoId, self.clock.Now()) {
		go self.takeEndedRepos()
	}
}

// Looks at what was noted again: api answered, so somebody may pay again.
func (self *Sidecar) wakeEndedRepos() {
	if self.storage.ended.wake() {
		go self.takeEndedRepos()
	}
}

// Watches for repos that our servers deleted after a plan's end and takes each out of the network's log, once its storage is seen
// to be gone.
func (self *Sidecar) takeEndedRepos() {
	ended := &self.storage.ended
	for {
		repoIds, more := ended.next(self.clock.Now())
		if !more {
			return
		}
		taker := &evsEndedRepoTaker{
			state: func() (*AclState, error) {
				state, err := self.verifiedConfigState()
				if err != nil {
					return nil, err
				}
				return state.Acl()
			},
			client: self.EvsClient,
			stands: self.endedRepoStorageStands,
			// one answer does for the repos of one look
			ask: sync.OnceValue(func() error { return self.refreshStorageLimits(self.ctx, self.sidecarApi) }),
		}
		for _, repoId := range repoIds {
			if self.ctx == nil || self.ctx.Err() != nil {
				continue
			}
			identity := self.currentIdentity()
			if identity == nil {
				continue
			}
			if err := taker.take(self.ctx, identity.SidecarId, repoId); err != nil && !errors.Is(err, errEvsEndedRepoWaits) {
				self.log.Infof("[evs]repo %s, which is deleted for good, stays in the network's log: %s", repoId, err)
			}
		}
	}
}

// nil while a repo that the hosted evs has deleted for good may leave the log: see the file header.
func (self *Sidecar) endedRepoStorageStands() error {
	networkId := self.enrolledNetworkId()
	if networkId == nil {
		return errEvsEndedRepoWaits
	}
	self.storage.stateLock.Lock()
	limits, limitsNetwork := self.storage.limits.limits, self.storage.limits.networkId
	self.storage.stateLock.Unlock()
	if limitsNetwork == nil || *limitsNetwork != *networkId || !evsEndedRepoStoragePaid(limits) {
		return errEvsEndedRepoWaits
	}
	record, err := self.storageStateRecord()
	if err != nil {
		return err
	}
	if !evsEndedRepoStoreStands(record) {
		return errEvsEndedRepoWaits
	}
	engine := self.StorageMigrations()
	if engine == nil {
		return errEvsEndedRepoWaits
	}
	migrations, err := engine.List()
	if err != nil {
		return err
	}
	if slices.ContainsFunc(migrations, evsEndedRepoMoveOpen) {
		return errEvsEndedRepoWaits
	}
	return nil
}

// Whether the network's plan keeps storage with the hosted store, as api answered: not where files only stay there for
// a while after a plan (StorageRule), nor where api doesn't say.
func evsEndedRepoStoragePaid(limits *QuotaLimits) bool {
	return limits != nil && limits.StorageHosted != nil && *limits.StorageHosted && limits.StorageRule == "" && limits.PlanEnd == nil
}

// Whether this device uses the hosted store, and no change of stores is open on it.
func evsEndedRepoStoreStands(record *StorageStateRecord) bool {
	return record != nil && !record.StoreMoveOpen && record.StoreInUse != nil && record.StoreInUse.valid() &&
		record.StoreInUse.Mode == StorageModeHosted &&
		// one arrives on this device, was brought back here or stays here by the person's choice
		record.StoreArriving == nil && record.StoreHome == nil && record.StoreRestored == nil
}

// Whether the migration carries a whole storage, or is one a person chose, and isn't done.
func evsEndedRepoMoveOpen(migration *SidecarMigration) bool {
	return migration.State != SidecarMigrationDone && (migration.Whole || migration.Home != nil || migration.Upgrade != nil)
}

// Whether our servers delete repos of the kind after a plan's end (server's model.PlanEndContentKind).
func evsEndedRepoKind(kind protocol.RepoKind) bool {
	switch kind {
	case protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_RECORD, protocol.RepoKind_REPO_KIND_TEAM_RECORD,
		protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_MAILBOX, protocol.RepoKind_REPO_KIND_SECRET,
		protocol.RepoKind_REPO_KIND_AGENT:
		return true
	}
	return false
}

// What the taking of an ended repo out of the log reads and files.
type evsEndedRepoTaker struct {
	// the newest verified state
	state func() (*AclState, error)
	// the network's client, nil for none
	client func() *EvsClient
	// nil while the network's storage is one that a deletion may be believed of, by what api said last
	stands func() error
	// has api say anew what the network's plan keeps, which stands reads
	ask func() error
}

// Files RepoDelete as sidecarId for repoId where evs has it deleted for good, once more proven right before. Nil also
// where there is nothing to do: the log holds no such repo as standing, or it's another device's to file.
func (self *evsEndedRepoTaker) take(ctx context.Context, sidecarId Id, repoId Id) error {
	named, admin, err := self.named(sidecarId, repoId)
	if err != nil || !named {
		return err
	}
	client := self.client()
	if client == nil || client.args.FileStatement == nil {
		return errEvsEndedRepoWaits
	}
	if err := self.stands(); err != nil {
		return err
	}
	if err := self.ask(); err != nil {
		return fmt.Errorf("%w: %w", errEvsEndedRepoWaits, err)
	}
	if err := self.ended(ctx, client, repoId); err != nil {
		return err
	}
	if !admin {
		add := &protocol.RepoAdmin{RepoId: repoId.Bytes(), SidecarId: sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD}
		if err := client.args.FileStatement(ctx, bridge.SignedType_SIGNED_REPO_ADMIN, add); err != nil {
			return self.unlessTaken(sidecarId, repoId, fmt.Errorf("evs: RepoAdmin: %w", err))
		}
		if err := self.ended(ctx, client, repoId); err != nil {
			return err
		}
	}
	deletion := &protocol.RepoDelete{RepoId: repoId.Bytes(), DeletionId: NewEvsRepoId().Bytes(), Now: true}
	if err := client.args.FileStatement(ctx, bridge.SignedType_SIGNED_REPO_DELETE, deletion); err != nil {
		return self.unlessTaken(sidecarId, repoId, fmt.Errorf("evs: RepoDelete: %w", err))
	}
	return nil
}

// Whether the log names repoId as standing and sidecarId may take it out, and whether it is the repo's admin already.
func (self *evsEndedRepoTaker) named(sidecarId Id, repoId Id) (named bool, admin bool, returnErr error) {
	state, err := self.state()
	if err != nil {
		return false, false, err
	}
	repo := state.Repo(repoId)
	if repo == nil || !aclRepoRowStands(repo) || !evsEndedRepoKind(repo.GetKind()) {
		return false, false, nil
	}
	admin = slices.ContainsFunc(repo.GetAdmins(), func(row *protocol.AclRepoAdminRow) bool {
		return AclRepoAdminStands(row) && slices.Equal(row.GetSidecarId(), sidecarId.Bytes())
	})
	if !aclRepoKindOwnerBound(repo.GetKind()) {
		return admin, admin, nil
	}
	ownerId, err := IdFromBytes(repo.GetOwnerMemberId())
	if err != nil {
		return false, false, nil
	}
	return state.ConsentedFor(sidecarId, ownerId) && state.ApprovalCapable(sidecarId), admin, nil
}

// nil where evs, asked now, has the repo deleted for good while the network's storage stands.
func (self *evsEndedRepoTaker) ended(ctx context.Context, client *EvsClient, repoId Id) error {
	if err := self.stands(); err != nil {
		return err
	}
	_, err := client.Repo(repoId).object(ctx)
	switch {
	case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING):
		return self.stands()
	case err != nil:
		return fmt.Errorf("%w: %w", errEvsRepoNotEnded, err)
	}
	return errEvsRepoNotEnded
}

// nil for a statement that was refused because another device's landed first, else err.
func (self *evsEndedRepoTaker) unlessTaken(sidecarId Id, repoId Id, err error) error {
	if named, _, stateErr := self.named(sidecarId, repoId); stateErr == nil && !named {
		return nil
	}
	return err
}
