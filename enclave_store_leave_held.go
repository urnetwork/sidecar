//go:build !sidecar_http && !ios_extension

// Which enclaves may have a folder of the network's storage on their disk alone, on a device that made none of the moves
// and once the storage has gone on to a place that knows nothing of them. The log lists each folder and says whose it is,
// but no longer who had the storage before, so each device keeps which enclaves it saw named.

package sidecar

import (
	"context"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// How many enclaves are kept, the newest last.
const enclavesHeldMaxCount = 64

func init() {
	registerSidecarEntryListener(func(sidecar *Sidecar, entry *SidecarAuthorityEntry) {
		if entry == nil || entry.Applied && !entry.PastHold {
			sidecar.noteEnclaveHolder()
		}
	})
}

// Keeps the enclave that the log names as the storage's holder, where it names one.
func (self *Sidecar) noteEnclaveHolder() {
	state, err := self.verifiedConfigState()
	if err != nil {
		return
	}
	indexer, named := state.StoreIndexer()
	if !named {
		return
	}
	tagId, enclave := enclaveStoreTagOf(state, indexer.SidecarId)
	if !enclave {
		return
	}
	if record, err := self.storageStateRecord(); err == nil && slices.Contains(record.EnclavesHeld, tagId) {
		return
	}
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) { record.noteEnclaveHeld(tagId) }); err != nil {
		self.log.Warningf("[enclave]that an enclave has the storage was not kept: %s", err)
	}
}

func (self *StorageStateRecord) noteEnclaveHeld(tagId Id) {
	self.EnclavesHeld = append(slices.DeleteFunc(self.EnclavesHeld, func(heldId Id) bool { return heldId == tagId }), tagId)
	if over := len(self.EnclavesHeld) - enclavesHeldMaxCount; 0 < over {
		self.EnclavesHeld = slices.Delete(self.EnclavesHeld, 0, over)
	}
}

// Whether tagId's enclave may have had the network's storage, as thisId knows it by heldIds, the enclaves it saw named.
// Never where the network was a Team before the enclave came, since a Team's storage goes into none. One that was there
// before this device may have had it: nobody told this device.
func enclaveMayHaveHeld(state *ConfigState, tagId Id, thisId Id, heldIds []Id) bool {
	if slices.Contains(heldIds, tagId) {
		return true
	}
	claim, row := state.tagClaims[tagId], state.SidecarRow(thisId)
	if claim == nil || row == nil {
		return true
	}
	if teamAt := storageTeamAt(state); teamAt != 0 && teamAt < claim.GetAt() {
		return false
	}
	return claim.GetAt() < row.GetAdmittedAt()
}

// The entry by which the network was a Team at the latest: the first admin of its directory or of a Team's record that its
// rows still name. 0 for none.
func storageTeamAt(state *ConfigState) uint64 {
	acl, err := state.Acl()
	if err != nil {
		return 0
	}
	teamAt := uint64(0)
	for _, repoId := range acl.RepoIds() {
		row := acl.Repo(repoId)
		if kind := row.GetKind(); kind != protocol.RepoKind_REPO_KIND_DIRECTORY && kind != protocol.RepoKind_REPO_KIND_TEAM_RECORD {
			continue
		}
		for _, admin := range row.GetAdmins() {
			if at := admin.GetAt(); at != 0 && (teamAt == 0 || at < teamAt) {
				teamAt = at
			}
		}
	}
	return teamAt
}

// The folders that a move by one of the network's people leaves to another, whoever of them made it: this device's own
// person's too, which another Owner's move left. Not what was deleted.
func storageReposLeftToPeople(state *ConfigState) ([]Id, error) {
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	deviceIds := map[Id]Id{}
	for sidecarId, row := range state.sidecars {
		if memberId, member := configRowMember(row); member && storageMigrateMemberDevice(row) {
			deviceIds[memberId] = sidecarId
		}
	}
	repoIds := []Id{}
	for _, repoId := range acl.RepoIds() {
		row := acl.Repo(repoId)
		if deletion := row.GetDeletion(); row == nil || deletion.GetDeletedAt() != 0 && deletion.GetRestoredAt() == 0 {
			continue
		}
		for _, sidecarId := range deviceIds {
			if storageRepoStays(state, row, sidecarId) != nil {
				repoIds = append(repoIds, repoId)
				break
			}
		}
	}
	return repoIds, nil
}

// Whether tagId's enclave may have a folder that the store in use doesn't have open. What the store doesn't say, as of a
// folder that this device may not read, counts as not open: the person is asked before the enclave is deleted.
func (self *Sidecar) enclaveKeepsFolders(ctx context.Context, state *ConfigState, tagId Id) (bool, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return false, ErrSidecarNoIdentity
	}
	record, err := self.storageStateRecord()
	if err != nil {
		return false, err
	}
	if !enclaveMayHaveHeld(state, tagId, identity.SidecarId, record.EnclavesHeld) {
		return false, nil
	}
	repoIds, err := storageReposLeftToPeople(state)
	if err != nil || len(repoIds) == 0 {
		return false, err
	}
	client := self.EvsClient()
	if client == nil {
		return false, ErrStorageStoreUnreachable
	}
	return slices.ContainsFunc(repoIds, func(repoId Id) bool {
		standing, _, err := storagePartStandingAt(ctx, client, repoId)
		return err != nil || standing != storagePartOpen
	}), nil
}
