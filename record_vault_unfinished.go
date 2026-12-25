//go:build !sidecar_http && !ios_extension

// A member's vault that the device making it never finished, and the new one another of the member's devices makes in
// its place (record_vault_member.go; mail_repos_unfinished.go does the same for mail, once a person said yes). Making a
// vault files its RepoCreate, places it, makes its first key and has evs take it as active. Where the device breaks off
// in between and is gone for good, the log names a vault to which nobody has the key, for all time, and everything the
// member's devices keep waits for it.
//
//	unfinished   evs says that the vault never became active. evs takes no write before that, so nothing was ever kept in
//	             it, and a key somebody may hold of it opens nothing. The device that makes it needs seconds, so it is left
//	             UnfinishedWait
//	not so       one that evs has or had as active: a device without its key waits for it, and never replaces it
//	unsure       a store that lost its repos answers the same of a vault with years in it, until the member's devices have
//	             brought them back (§19.10). The config's repo there is younger than the vault then, and the vault is left
//	             alone. So it is where the config moved to this store after the vault was filed
//	replace      a device that may make the vault (recordVaultCreator) adds itself as its admin, looks once more, and files
//	             RepoDelete, without now, so that even one judged wrongly can be restored for 7 days. evs refuses to delete
//	             a repo it still keys, which is the proof that it held nothing, and takes no push of it from then on
//	             (QD-880). It is asked twice, §8.9's 5 s apart, by which every host of evs holds the deletion. Where evs
//	             takes it the vault was finished in between, and is restored at once, also by a device that stopped before
//	             it knew (its store names the vault meanwhile). The next look finds no vault and makes one, and of the
//	             vaults several devices make at once one stays, as ever (record_vault.go)
//	replaced     by another device: this one leaves it UnfinishedWait to restore the vault, before it makes one
//
// The device that began it finds its vault deleted when it comes back, and takes the one that stands. What it wrote
// before it went is in no vault: until evs has a vault as active a device seals nothing for it (recordWriter.routesOf),
// and what is written meanwhile waits in the spool, for whichever vault stands. A sealed entry names its vault for good
// and could go to no other.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The device making the vault hasn't finished it yet, or this one just put it away.
var errRecordVaultUnfinished = errors.New("record vault: waiting for the vault to be finished")

// How long after its network was made a config's first copy may have become active at a store, for the store to be the
// one the network began with.
const recordVaultFirstStoreWait = time.Hour

// The vault evs has as active, as this device learned it, kept in the record's store: a later start knows it before evs
// answers. Safe for concurrent use.
type recordVaultFinished struct {
	file *repoAdminFiled

	stateLock sync.Mutex
	read      bool
	vaultId   Id
}

// Whether vaultId is known as active. A store that doesn't answer, locked for one, knows nothing yet.
func (self *recordVaultFinished) is(vaultId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.read {
		kept, err := self.file.read()
		if err != nil {
			return false
		}
		self.vaultId, self.read = kept, true
	}
	return self.vaultId == vaultId
}

// Keeps vaultId as active.
func (self *recordVaultFinished) keep(vaultId Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.file.keep(vaultId); err != nil {
		return err
	}
	self.vaultId, self.read = vaultId, true
	return nil
}

// Whether logId is the vault this device's member has under auth and evs isn't known to have it as active: this device
// or another may still put it away. Only for a device that keeps its member's vault, since no other learns it.
func (self *recordVaultMember) unfinished(auth RecordAuthView, logId Id) bool {
	memberId, ok := auth.Member(self.sidecarId)
	if !ok || !self.VaultCreator(self.sidecarId, memberId) {
		return false
	}
	vaultId, ok := auth.Vault(memberId)
	return ok && vaultId == logId && !self.finished.is(vaultId)
}

// Nil once evs has vaultId as active. An unfinished one is waited for, and then put away: see the file header.
func (self *recordVaultMember) settleUnfinished(ctx context.Context, vaultId Id) error {
	if self.finished.is(vaultId) || self.adminVaultId == vaultId {
		// an admin's vault was active when this device filed itself
		return nil
	}
	active, err := self.activated(ctx, vaultId)
	if err != nil {
		return err
	}
	if active {
		if !self.replacingAsked {
			// an earlier run was about to put it away, and didn't
			if err := self.replacing.store.Remove(self.replacing.name); err != nil {
				return err
			}
			self.replacingAsked = true
		}
		return nil
	}
	state := self.config.State()
	repo := state.Repo(vaultId)
	now := self.clock.Now()
	if self.unfinishedVaultId != vaultId {
		self.unfinishedVaultId, self.unfinishedAt = vaultId, now
	}
	if vaultId == self.replacedVaultId || repo == nil ||
		now.Sub(time.UnixMilli(repo.GetHoldersShrunkTimeMs())) < self.settings.UnfinishedWait && now.Sub(self.unfinishedAt) < self.settings.UnfinishedWait {
		return errRecordVaultUnfinished
	}
	if kept, err := self.storeKept(ctx, state, repo); err != nil || !kept {
		return errors.Join(errRecordVaultUnfinished, err)
	}
	if !repoAdminStands(repo, self.sidecarId) {
		if repoAdminNamed(repo, self.sidecarId) {
			// another admin took this device out
			return errRecordVaultUnfinished
		}
		if err := self.fileAdmin(ctx, vaultId); err != nil {
			return err
		}
		// the device that began it may have come back while that was filed
		if active, err := self.activated(ctx, vaultId); err != nil || active {
			return err
		}
	}
	if !aclRepoRowStands(self.config.State().Repo(vaultId)) {
		// another device put it away meanwhile
		return errRecordVaultUnfinished
	}
	if err := self.replacing.keep(vaultId); err != nil {
		return err
	}
	self.replacingAsked = false
	return self.judgeReplaced(ctx, vaultId, self.evs.Repo(vaultId).Delete(ctx, false))
}

// Whether evs, asked to delete a repo, says that it was never active.
func evsNeverActive(err error) bool {
	return IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING) || IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
}

// Goes by evs's answer to the deletion of an unfinished vault: nil once the vault, finished in between, is restored, and
// errRecordVaultUnfinished where it is gone and the next look makes a new one.
func (self *recordVaultMember) judgeReplaced(ctx context.Context, vaultId Id, answer error) error {
	if evsNeverActive(answer) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-self.clock.After(self.evs.settings.ExchangeScopeWaitTimeout):
		}
		answer = self.evs.Repo(vaultId).takeDeletion(ctx, false)
	}
	var end error
	switch {
	case answer == nil:
		if err := self.evs.Repo(vaultId).Restore(ctx); err != nil {
			return fmt.Errorf("record vault: the restore of a vault finished meanwhile: %w", err)
		}
	case evsNeverActive(answer):
		self.replacedVaultId, end = vaultId, errRecordVaultUnfinished
	default:
		return fmt.Errorf("record vault: the unfinished vault's RepoDelete: %w", answer)
	}
	if err := self.replacing.store.Remove(self.replacing.name); err != nil {
		return err
	}
	self.replacingAsked = true
	return end
}

// Ends what this device began and broke off: a vault its RepoDelete put away, without evs's word yet.
func (self *recordVaultMember) endReplacing(ctx context.Context) error {
	if self.replacingAsked {
		return nil
	}
	vaultId, err := self.replacing.read()
	if err != nil {
		return err
	}
	if vaultId == (Id{}) {
		self.replacingAsked = true
		return nil
	}
	repo := self.config.State().Repo(vaultId)
	if aclRepoRowStands(repo) {
		// its RepoDelete never landed, or this state doesn't hold it yet
		return nil
	}
	if deletion := repo.GetDeletion(); deletion.GetNow() || !bytes.Equal(deletion.GetSigner(), self.sidecarId.Bytes()) {
		// another device's deletion, which is that one's to judge
		if err := self.replacing.store.Remove(self.replacing.name); err != nil {
			return err
		}
		self.replacingAsked = true
		return nil
	}
	err = self.judgeReplaced(ctx, vaultId, self.evs.Repo(vaultId).takeDeletion(ctx, false))
	if errors.Is(err, errRecordVaultUnfinished) {
		return nil
	}
	return err
}

// Whether the member has no vault because another of their devices just put an unfinished one away.
func (self *recordVaultMember) replacedElsewhere(acl *AclState, memberId Id) bool {
	now := self.clock.Now()
	replaced := false
	for _, repoId := range acl.RepoIds() {
		repo := acl.Repo(repoId)
		if repo.GetKind() != protocol.RepoKind_REPO_KIND_VAULT || !bytes.Equal(repo.GetOwnerMemberId(), memberId.Bytes()) {
			continue
		}
		if aclRepoRowStands(repo) {
			return false
		}
		deletion := repo.GetDeletion()
		age := now.Sub(time.UnixMilli(deletion.GetDeletedTimeMs()))
		if !deletion.GetNow() && !bytes.Equal(deletion.GetSigner(), self.sidecarId.Bytes()) && 0 <= age && age < self.settings.UnfinishedWait {
			replaced = true
		}
	}
	return replaced
}

// Whether evs has or had the vault as active.
func (self *recordVaultMember) activated(ctx context.Context, vaultId Id) (bool, error) {
	active, err := self.evs.Repo(vaultId).Activated(ctx)
	if IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED) {
		// put away just now, finished or not: the network's log says so next, and names what stands
		return false, errRecordVaultUnfinished
	}
	var refused *EvsError
	if errors.As(err, &refused) && refused.Status == http.StatusConflict {
		// a state past active: moved
		return true, nil
	}
	return active, err
}

// Whether the store holds what it held when the vault was filed: its config's repo is as old as the network, or older
// than the vault.
func (self *recordVaultMember) storeKept(ctx context.Context, state *ConfigState, vault *protocol.AclRepo) (bool, error) {
	genesis := state.Genesis()
	configRepoId, err := IdFromBytes(genesis.GetConfigRepoId())
	if err != nil {
		return false, err
	}
	config, err := self.evs.Repo(configRepoId).object(ctx)
	if err != nil || config.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		return false, err
	}
	activeAt := time.UnixMilli(config.GetStateMs())
	if vault.GetHoldersShrunkAt() == 0 && !time.UnixMilli(vault.GetHoldersShrunkTimeMs()).Before(activeAt) {
		// the time is the RepoCreate's own, while the vault lost no reader
		return true, nil
	}
	return !time.UnixMilli(genesis.GetTimeMs()).Add(recordVaultFirstStoreWait).Before(activeAt), nil
}

// Files RepoAdmin{add} for this device in its member's vault.
func (self *recordVaultMember) fileAdmin(ctx context.Context, vaultId Id) error {
	if self.evs.args.FileStatement == nil {
		return ErrEvsNoStatementPoster
	}
	statement := &protocol.RepoAdmin{RepoId: vaultId.Bytes(), SidecarId: self.sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD}
	if err := self.evs.args.FileStatement(ctx, bridge.SignedType_SIGNED_REPO_ADMIN, statement); err != nil {
		return fmt.Errorf("record vault: RepoAdmin: %w", err)
	}
	return nil
}
