package gkmservice

import (
	"bytes"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Binds a moved GroupForm to the fresh cross-log arrival whose admin filed it.
func (self *GkmEngine) checkMovedFormArrival(request *GkmRequest, form *protocol.GroupForm) bool {
	move, err := sidecar.ParseGkmMovedLadder(form)
	if err != nil {
		request.BadRequest()
		return false
	}
	repo, err := self.repos.read(request.Ctx, request.Cluster, request.RepoId)
	if err != nil {
		self.answerStoreError(request, err)
		return false
	}
	if move == nil {
		if !sidecar.EvsRepoMergeArrival(repo.GetState()) {
			return true
		}
		request.Forbidden()
		return false
	}
	repo, _, err = sidecar.ReadEvsRepoObject(request.Ctx, request.Cluster, request.RepoId)
	if err != nil {
		self.answerStoreError(request, err)
		return false
	}
	if repo.GetState() != protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING ||
		!bytes.Equal(repo.GetMigrationId(), move.MigrationId.Bytes()) ||
		!bytes.Equal(repo.GetMigrationSourceGenesis(), move.SourceGenesis[:]) {
		request.Forbidden()
		return false
	}
	return true
}

// The moved form that vouches for generation in this group, if the generation came from another authorization log.
func (self *GkmEngine) movedGenerationForm(request *GkmRequest, groupId sidecar.Id, generation uint64) (*protocol.GroupForm, bool) {
	form, ok := self.reformOf(request, groupId, false)
	if !ok || form == nil || form.GetGeneration() < generation {
		return nil, ok
	}
	move, err := sidecar.ParseGkmMovedLadder(form)
	if err != nil {
		request.Unavailable()
		return nil, false
	}
	if move == nil {
		return nil, true
	}
	return form, self.checkActiveMovedGroup(request, form.GetGeneration())
}

// Only activation of a verified carried group establishes a destination pin floor for its writes.
func (self *GkmEngine) checkActiveMovedGroup(request *GkmRequest, generation uint64) bool {
	repo, _, err := sidecar.ReadEvsRepoObject(request.Ctx, request.Cluster, request.RepoId)
	if err != nil {
		self.answerStoreError(request, err)
		return false
	}
	if repo.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE || repo.GetMovedGkmFloor() != generation {
		request.Forbidden()
		return false
	}
	return true
}
