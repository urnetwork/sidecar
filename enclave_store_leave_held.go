//go:build !sidecar_http && !ios_extension

// Which enclaves may have a folder of the network's storage on their disk alone, on a device that made none of the moves
// and once the storage has gone on to a place that knows nothing of them. The log lists each folder and says whose it is,
// but no longer who had the storage before, so each device keeps which enclaves it saw named.

package sidecar

import (
	"context"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"google.golang.org/protobuf/proto"
)

// How many enclaves are kept, the newest last.
const enclavesHeldMaxCount = 64

// Has every Sidecar note, from each new entry of the log, which enclaves had the storage.
func init() {
	registerSidecarEntryListener(func(sidecar *Sidecar, entry *SidecarAuthorityEntry) { sidecar.noteEnclaveHolders(entry) })
}

// Keeps the enclaves that entry names as the storage's holder. The state may be further by then, and name another one: a
// device that was off for the enclave's whole time as holder reads both entries in one page. A log that starts again at
// entry says nothing of what came before, so every enclave from before it may have had the storage. nil is the log's start
// on this device, where the state is all there is.
func (self *Sidecar) noteEnclaveHolders(entry *SidecarAuthorityEntry) {
	if entry != nil && entry.PastHold {
		return
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return
	}
	tagIds, unseenAt := []Id{}, uint64(0)
	note := func(sidecarId Id) {
		if tagId, enclave := enclaveStoreTagOf(state, sidecarId); enclave {
			tagIds = append(tagIds, tagId)
		} else if entry != nil && state.SidecarRow(sidecarId) == nil {
			// it left the log since
			unseenAt = max(unseenAt, entry.Pin.GetVersion())
		}
	}
	if entry == nil || entry.Landed {
		if indexer, named := state.StoreIndexer(); named {
			note(indexer.SidecarId)
		}
	}
	if entry != nil {
		if entry.Landed {
			unseenAt = max(unseenAt, entry.Pin.GetVersion())
		}
		for _, effect := range entry.Effects {
			statement := &protocol.IndexerSet{}
			if effect.Type != bridge.SignedType_SIGNED_INDEXER_SET || proto.Unmarshal(effect.Body, statement) != nil ||
				!statement.GetStore() || statement.GetRetire() || statement.GetScope() != protocol.IndexerScope_INDEXER_SCOPE_NETWORK {
				continue
			}
			if enclaveId, err := IdFromBytes(statement.GetEnclaveId()); err == nil && enclaveId != (Id{}) {
				tagIds = append(tagIds, EnclaveIdTagAtom(enclaveId))
			} else if sidecarId, err := IdFromBytes(statement.GetSidecarId()); err == nil {
				note(sidecarId)
			}
		}
	}
	record, err := self.storageStateRecord()
	if err == nil && unseenAt <= record.EnclavesUnseenAt &&
		!slices.ContainsFunc(tagIds, func(tagId Id) bool { return !slices.Contains(record.EnclavesHeld, tagId) }) {
		return
	}
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.EnclavesUnseenAt = max(record.EnclavesUnseenAt, unseenAt)
		for _, tagId := range tagIds {
			record.noteEnclaveHeld(tagId)
		}
	}); err != nil {
		self.log.Warningf("[enclave]that an enclave has the storage was not kept: %s", err)
	}
}

// Puts the enclave last among those this device saw hold the storage, dropping the oldest beyond the limit.
func (self *StorageStateRecord) noteEnclaveHeld(tagId Id) {
	self.EnclavesHeld = append(slices.DeleteFunc(self.EnclavesHeld, func(heldId Id) bool { return heldId == tagId }), tagId)
	if over := len(self.EnclavesHeld) - enclavesHeldMaxCount; 0 < over {
		self.EnclavesHeld = slices.Delete(self.EnclavesHeld, 0, over)
	}
}

// Whether tagId's enclave may have had the network's storage, as thisId knows it by record, which has the enclaves that it
// saw named. Never where the network was a Team before the enclave came, since a Team's storage goes into none. One that
// was there before this device, or before entries that this device never saw, may have had it: nobody told this device.
func enclaveMayHaveHeld(state *ConfigState, tagId Id, thisId Id, record *StorageStateRecord) bool {
	if slices.Contains(record.EnclavesHeld, tagId) {
		return true
	}
	claim, row := state.tagClaims[tagId], state.SidecarRow(thisId)
	if claim == nil || row == nil {
		return true
	}
	if teamAt := storageTeamAt(state); teamAt != 0 && teamAt < claim.GetAt() {
		return false
	}
	return claim.GetAt() < row.GetAdmittedAt() || claim.GetAt() < record.EnclavesUnseenAt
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
	if !enclaveMayHaveHeld(state, tagId, identity.SidecarId, record) {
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
