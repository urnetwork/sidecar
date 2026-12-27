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

// Holds a moved GroupForm past the repo's first to the form it follows, the repo's newest (formSeq): that one is of the
// same migration and source, and carries no generation this one leaves out. A mover forms the arrival again where the
// source turned its key while its history was copied (DESIGN 10.5's merge row). false once it has answered.
func (self *GkmEngine) checkMovedFormFollows(request *GkmRequest, form *protocol.GroupForm) bool {
	move, err := sidecar.ParseGkmMovedLadder(form)
	if err != nil {
		request.BadRequest()
		return false
	}
	if move == nil {
		return true
	}
	previousGroupId, err := sidecar.IdFromBytes(form.GetPreviousGroupId())
	if err != nil {
		request.BadRequest()
		return false
	}
	previous, ok := self.currentGroupForm(request, previousGroupId)
	if !ok {
		return false
	}
	previousMove, err := sidecar.ParseGkmMovedLadder(previous.Body)
	if err != nil {
		request.Unavailable()
		return false
	}
	if previousMove == nil || previousMove.MigrationId != move.MigrationId || previousMove.SourceGenesis != move.SourceGenesis ||
		form.GetGeneration() < previous.Body.GetGeneration() {
		request.Forbidden()
		return false
	}
	return true
}

// The moved form that vouches for generation in this group, if the generation came from another authorization log.
func (self *GkmEngine) movedGenerationForm(request *GkmRequest, groupId sidecar.Id, generation uint64) (*protocol.GroupForm, bool) {
	form, ok := self.reformOf(request, groupId)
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
