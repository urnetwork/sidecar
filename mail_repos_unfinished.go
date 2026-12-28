//go:build !ios_extension

// What a device began of the network's mail and never finished, and how another device puts a new one in its place
// (R-MAIL-3; DESIGN-UI.md B1, B21). Turning mail on files the mailcfg's RepoCreate, places the repo and makes its first
// key, and then does the same for the member's mailbox. Where the device breaks off in between, its repo stands in the
// log with no key. That device alone goes on with it (EnsureMailConfig, EnsureMailbox), so where it is gone nobody does,
// and mail stays off.
//
//	unfinished   a repo another device created, of which gkm gave this device no key, and of which evs says that it never
//	             became active. evs takes no write before that, so nothing was ever kept in it
//	not so       one evs has as active: this device waits for its seat there, and never replaces it
//	replaced by  a config writer for the mailcfg, and for a mailbox a device of its member that may write, once a person
//	             said yes to that very repo
//	replace      this device adds itself as the repo's admin, looks once more, and files RepoDelete, without now: evs
//	             forgets a repo it is still keying after a lost site is seeded again, and one judged wrongly can be
//	             restored for 7 days. The next EnsureMailConfig or EnsureMailbox makes the new one
//
// The device that began it finds its repo deleted when it comes back, and takes the one that stands.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// Another device began to turn mail on and didn't finish: that device goes on with it, or a person has this one put a
	// new repo in its place (MailClient.EnableOver).
	ErrMailBegunElsewhere = errors.New("mail: another of the network's devices began to turn mail on and didn't finish")
	// The repo a person was asked about is not one that a device left unfinished, or is that no more.
	ErrMailNotUnfinished = errors.New("mail: that is not what another device left unfinished")
)

// A repo of the network's mail that another device began and never finished. See the file header.
type MailUnfinished struct {
	// What EnableOver is given.
	RepoId Id
	// The device that began it, zero where the log names none any more, and its name in the network's config, "" where
	// that isn't known here.
	SidecarId Id
	Device    string
	// Whether this device may put a new one in its place.
	MayReplace bool
}

// What another device left unfinished, nil for nothing: the network's mailcfg, else memberId's mailbox.
func (self *MailRepos) Unfinished(ctx context.Context, memberId Id) (*MailUnfinished, error) {
	state, err := self.verifiedState()
	if err != nil {
		return nil, err
	}
	for _, each := range []struct {
		kind    protocol.RepoKind
		matches func(repo *protocol.AclRepo) bool
	}{
		{kind: protocol.RepoKind_REPO_KIND_MAILCFG, matches: mailRepoNetworkConfig},
		{kind: protocol.RepoKind_REPO_KIND_MAILBOX, matches: func(repo *protocol.AclRepo) bool { return mailRepoOwnedBy(repo, memberId) }},
	} {
		repoId, repo, found := self.standing(state, each.kind, each.matches)
		if !found || self.created(repo) {
			continue
		}
		unfinished, err := self.unfinishedAt(ctx, state, repoId)
		if err != nil {
			return nil, err
		}
		if unfinished {
			return &MailUnfinished{RepoId: repoId, SidecarId: mailRepoCreator(repo), MayReplace: self.mayReplace(state, repo)}, nil
		}
	}
	return nil, nil
}

// Whether repoId was left before it had a key: by gkm's word and by evs's, in a store that would have it. One that came into
// use after repoId was filed says nothing of it: it is where the storage was before, until a device of its member's has
// brought it (storage_own_part.go).
func (self *MailRepos) unfinishedAt(ctx context.Context, state *AclState, repoId Id) (bool, error) {
	if err := self.keyStands(ctx, repoId); !errors.Is(err, ErrMailConfigUnseated) {
		return false, err
	}
	if active, err := self.evs.Repo(repoId).Activated(ctx); err != nil || active {
		return false, err
	}
	configRepoId, ok := state.ConfigRepoId()
	if !ok {
		return false, nil
	}
	return evsStoreKept(ctx, self.evs.Repo(configRepoId), state.view.Genesis(), state.Repo(repoId))
}

// Whether this device's member and standing let it replace repo.
func (self *MailRepos) mayReplace(state *AclState, repo *protocol.AclRepo) bool {
	switch repo.GetKind() {
	case protocol.RepoKind_REPO_KIND_MAILCFG:
		return mailRepoNetworkConfig(repo) && self.configWriter(state)
	case protocol.RepoKind_REPO_KIND_MAILBOX:
		ownerMemberId, err := IdFromBytes(repo.GetOwnerMemberId())
		return err == nil && self.consentedWriter(state, ownerMemberId)
	}
	return false
}

// Deletes what another device left unfinished, so that the next EnsureMailConfig or EnsureMailbox makes a new one. The
// person said yes to repoId. Nil also where it is deleted already. ErrMailNotUnfinished where it is another repo than
// that, was finished meanwhile, or is not this device's to replace.
func (self *MailRepos) ReplaceUnfinished(ctx context.Context, repoId Id) error {
	select {
	case self.createToken <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-self.createToken }()

	state, err := self.verifiedState()
	if err != nil {
		return err
	}
	repo := state.Repo(repoId)
	switch {
	case repo == nil:
		return ErrMailNotUnfinished
	case !mailRepoStands(repo) || self.replacedHere(repoId, repo):
		return nil
	case self.created(repo):
		return fmt.Errorf("%w: this device began it, and goes on with it", ErrMailNotUnfinished)
	case !self.mayReplace(state, repo):
		return fmt.Errorf("%w: it is not this device's to replace", ErrMailNotUnfinished)
	case self.fileStatement == nil:
		return ErrMailReposNoState
	}
	unfinished := func() error {
		if unfinished, err := self.unfinishedAt(ctx, state, repoId); err != nil {
			return err
		} else if !unfinished {
			return ErrMailNotUnfinished
		}
		return nil
	}
	if err := unfinished(); err != nil {
		return err
	}
	admin := slices.ContainsFunc(repo.GetAdmins(), func(admin *protocol.AclRepoAdminRow) bool {
		return AclRepoAdminStands(admin) && bytes.Equal(admin.GetSidecarId(), self.sidecarId.Bytes())
	})
	if !admin {
		add := &protocol.RepoAdmin{RepoId: repoId.Bytes(), SidecarId: self.sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD}
		if err := self.fileStatement(ctx, bridge.SignedType_SIGNED_REPO_ADMIN, add); err != nil {
			return fmt.Errorf("mail repos: RepoAdmin: %w", err)
		}
		// the device that began it may have come back while that was filed
		if err := unfinished(); err != nil {
			return err
		}
	}
	deletionId := NewEvsRepoId()
	deletion := &protocol.RepoDelete{RepoId: repoId.Bytes(), DeletionId: deletionId.Bytes()}
	if err := self.fileStatement(ctx, bridge.SignedType_SIGNED_REPO_DELETE, deletion); err != nil {
		return fmt.Errorf("mail repos: RepoDelete: %w", err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.replacedRepoIds[repoId] = deletionId
	return nil
}

// Whether this process deleted repo and the state doesn't show it yet. One restored since stands again.
func (self *MailRepos) replacedHere(repoId Id, repo *protocol.AclRepo) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	deletionId, replaced := self.replacedRepoIds[repoId]
	return replaced && !bytes.Equal(repo.GetDeletion().GetDeletionId(), deletionId.Bytes())
}

// mailRepoOfKind, without what this process replaced.
func (self *MailRepos) standing(state *AclState, kind protocol.RepoKind, matches func(repo *protocol.AclRepo) bool) (Id, *protocol.AclRepo, bool) {
	return mailRepoOfKind(state, kind, func(repo *protocol.AclRepo) bool {
		repoId, err := IdFromBytes(repo.GetRepoId())
		return err == nil && matches(repo) && !self.replacedHere(repoId, repo)
	})
}

// The device that created repo, as mailRepoCreatedAt tells its creation; zero for a repo with no standing admin left.
func mailRepoCreator(repo *protocol.AclRepo) Id {
	createdAt := mailRepoCreatedAt(repo)
	for _, admin := range repo.GetAdmins() {
		if !AclRepoAdminStands(admin) || admin.GetAt() != createdAt {
			continue
		}
		if sidecarId, err := IdFromBytes(admin.GetSidecarId()); err == nil {
			return sidecarId
		}
	}
	return Id{}
}

// The repo a creation of this process left to go on with, nil where the log has deleted it since: another device replaced
// it.
func mailRepoRemembered(state *AclState, remembered *Id) *Id {
	if remembered == nil {
		return nil
	}
	if repo := state.Repo(*remembered); repo != nil && !mailRepoStands(repo) {
		return nil
	}
	return remembered
}

// How long after its network was made a config's first copy may have become active at a store, for the store to be the
// one the network began with.
const evsFirstStoreWait = time.Hour

// Whether the store of config, the network's config repo, holds what it held when the repo of row was filed: that repo is as
// old there as the network, or older than row's.
func evsStoreKept(ctx context.Context, config *EvsRepo, genesis *bridge.Genesis, row *protocol.AclRepo) (bool, error) {
	object, err := config.object(ctx)
	if err != nil || object.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		return false, err
	}
	activeAt := time.UnixMilli(object.GetStateMs())
	if row.GetHoldersShrunkAt() == 0 && !time.UnixMilli(row.GetHoldersShrunkTimeMs()).Before(activeAt) {
		// the time is the RepoCreate's own, while the repo lost no reader
		return true, nil
	}
	return !time.UnixMilli(genesis.GetTimeMs()).Add(evsFirstStoreWait).Before(activeAt), nil
}
