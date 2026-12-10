package evsservice

import (
	"bytes"
	"context"
	"errors"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// An arrival first checks that it has boundaries and GKM. It then closes to replay by a repo/ CAS. Every replay
// capable of issuing a head CAS registered a head before that close, so sweeping and fencing those heads settles
// every replay that read the old repo/ state. After this pass the only way to open the repo is an exact boundary
// for every nonempty head (QD-1555).
func (self *EvsEngine) serveActivateMerge(request *EvsRequest, arrival *protocol.EvsRepoObject) {
	if !self.finishMergeWitnessUpdate(request, arrival) {
		return
	}
	floor, err := self.mergeGkmFloor(request, arrival)
	if !self.answerTransition(request, err) {
		return
	}
	if floor == 0 {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY)
		return
	}
	if arrival.GetState() == protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING {
		if !self.verifyMergeHeads(request, arrival, false) {
			return
		}
		arrival = self.advanceMergeArrival(request, arrival, protocol.EvsRepoState_EVS_REPO_MERGE_SEALED, 0)
		if arrival == nil {
			return
		}
		if arrival.GetState() == protocol.EvsRepoState_EVS_REPO_ACTIVE {
			request.Reply(nil)
			return
		}
	}
	if self.verifyMergeHeads(request, arrival, true) && self.advanceMergeArrival(request, arrival, protocol.EvsRepoState_EVS_REPO_ACTIVE, floor) != nil {
		request.Reply(nil)
	}
}

// Advances exactly this arrival. A concurrent successful activation has already performed the fenced check.
func (self *EvsEngine) advanceMergeArrival(request *EvsRequest, arrival *protocol.EvsRepoObject, to protocol.EvsRepoState, floor uint64) *protocol.EvsRepoObject {
	raw, err := sidecar.MarshalEvsRepoObject(arrival)
	if !self.answerTransition(request, err) {
		return nil
	}
	grant, ok := self.admitOne(request, WriteOperationOverwrite, int64(len(raw)))
	if !ok {
		return nil
	}
	defer grant.Close()
	read, err := transitionRepo(grant.Context(), request.Cluster, self.repos, request.RepoId, self.settings.RepoTransitionRetryCount,
		func(ctx context.Context, objectByteCount int) context.Context { return ctx }, func(read *EvsRepoRead) (*protocol.EvsRepoObject, error) {
			held := read.Object
			state := held.GetState()
			if state == protocol.EvsRepoState_EVS_REPO_ACTIVE {
				return nil, nil
			}
			if !sameMergeArrival(held, arrival) {
				return nil, repoStateRefusal(held)
			}
			if len(held.GetMigrationWitnessUpdate()) != 0 {
				return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE, "a cross-log witness replacement is pending")
			}
			if state == to {
				return nil, nil
			}
			next := cloneEvsRepoObject(held)
			next.State = to
			next.StateMs = request.Now().UnixMilli()
			if to == protocol.EvsRepoState_EVS_REPO_ACTIVE {
				next.MigrationId = nil
				next.MigrationSourceGenesis = nil
				next.MovedGkmFloor = floor
			}
			return next, nil
		})
	if !self.answerTransition(request, err) {
		return nil
	}
	return read.Object
}

// Authenticates the exact move's signed GKM form, then verifies every carried generation against its ladder digest
// before any ref becomes visible. Only one generation's bytes are held at a time.
func (self *EvsEngine) mergeGkmFloor(request *EvsRequest, arrival *protocol.EvsRepoObject) (uint64, error) {
	limit := self.settings.GenerationRecordMaxByteCount
	form, raw, err := evsNewestGroupForm(request.Ctx, request.Cluster, request.RepoId, self.settings.ShredListPageCount, limit)
	if err != nil || len(form.GetMoved()) == 0 {
		return 0, err
	}
	if self.deps.GateViews == nil {
		return 0, sidecar.ErrEvsNoConfig
	}
	view, answer := self.deps.GateViews.View(networkIdOf(request.Principal))
	if answer != EvsAuthAllowed || view == nil {
		return 0, sidecar.ErrEvsNoConfig
	}
	form, move, err := sidecar.GkmVerifyMovedGroupForm(view, request.RepoId, raw)
	if err != nil || !bytes.Equal(move.MigrationId.Bytes(), arrival.GetMigrationId()) ||
		!bytes.Equal(move.SourceGenesis[:], arrival.GetMigrationSourceGenesis()) {
		return 0, nil
	}
	return self.checkMovedGenerationLadder(request, form)
}

// Matches one historically authorized GroupForm to its unchanged, complete ladder.
func (self *EvsEngine) checkMovedGenerationLadder(request *EvsRequest, form *protocol.GroupForm) (uint64, error) {
	groupId := sidecar.Id(form.GetGroupId())
	fold := sidecar.NewGkmMovedLadderFold(request.RepoId)
	for generation := uint64(1); generation != 0 && generation <= form.GetGeneration(); generation++ {
		object, err := request.Cluster.Get(request.Ctx, sidecar.GkmGenerationPath(groupId, generation))
		if errors.Is(err, sidecar.ErrBlobNotFound) {
			return 0, nil
		}
		if err != nil {
			return 0, err
		}
		raw, err := readAllLimited(object, self.settings.GenerationRecordMaxByteCount)
		object.Body.Close()
		if err != nil {
			return 0, err
		}
		if err := fold.Add(raw); err != nil {
			return 0, nil
		}
	}
	if err := fold.CheckForm(form); err != nil {
		return 0, nil
	}
	return form.GetGeneration(), nil
}

// The scan includes placeholders: a first-version writer can still hold a prior head of version zero.
func (self *EvsEngine) verifyMergeHeads(request *EvsRequest, arrival *protocol.EvsRepoObject, fence bool) bool {
	if self.deps.GateViews == nil {
		request.Unavailable(nil)
		return false
	}
	view, answer := self.deps.GateViews.View(networkIdOf(request.Principal))
	if answer != EvsAuthAllowed || view == nil {
		request.Unavailable(nil)
		return false
	}
	prefix := HeadRepoPrefix(request.RepoId)
	for after := ""; ; {
		infos, more, err := request.Cluster.List(request.Ctx, prefix, after, self.settings.ObjectListPageCount)
		if err != nil {
			request.Unavailable(nil)
			return false
		}
		for _, info := range infos {
			refId, err := parseEvsHexId(strings.TrimPrefix(info.Key, prefix))
			if err != nil || !strings.HasPrefix(info.Key, prefix) || info.Key <= after {
				request.Unavailable(nil)
				return false
			}
			after = info.Key
			head, ok := self.mergeBoundaryHead(request, refId, fence)
			if !ok {
				return false
			}
			if head.Version() != 0 && !self.checkMergeBoundary(request, view, arrival, refId, head) {
				return false
			}
			if fence && head.Version() != 0 && !self.completeFencedMigrationPathMaps(request, view, arrival, refId, head) {
				return false
			}
		}
		if !more {
			return true
		}
		if len(infos) == 0 {
			request.Unavailable(nil)
			return false
		}
	}
}

// Returns the current head, or raises its fence and returns the exact head that CAS covered.
func (self *EvsEngine) mergeBoundaryHead(request *EvsRequest, refId sidecar.Id, fence bool) (*EvsStoredHead, bool) {
	if !fence {
		head, err := self.heads.ReadCluster(request.Ctx, request.Cluster, request.RepoId, refId)
		if err != nil || head.Absent() {
			request.Unavailable(nil)
			return nil, false
		}
		return head, true
	}
	grant, ok := self.admitOne(request, WriteOperationOverwrite, EvsHeadMaxByteCount)
	if !ok {
		return nil, false
	}
	defer grant.Close()
	head, err := self.heads.RaiseFence(grant.Context(), request.Cluster, request.RepoId, refId)
	if err != nil {
		request.Unavailable(nil)
		return nil, false
	}
	return head, true
}

// Checks that the boundary belongs to this move and covers the current head exactly.
func (self *EvsEngine) checkMergeBoundary(request *EvsRequest, view sidecar.GkmAuthView, arrival *protocol.EvsRepoObject, refId sidecar.Id, head *EvsStoredHead) bool {
	object, err := request.Cluster.Get(request.Ctx, ReseedKey(request.RepoId, refId))
	switch {
	case errors.Is(err, sidecar.ErrBlobNotFound):
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING)
		return false
	case err != nil:
		request.Unavailable(nil)
		return false
	}
	raw, err := readAllLimited(object, int64(self.settings.ReseedStatementMaxByteCount))
	object.Body.Close()
	if err != nil {
		request.Unavailable(nil)
		return false
	}
	boundary, err := sidecar.VerifyEvsMoved(view, raw, request.RepoId, refId)
	if err != nil || !bytes.Equal(boundary.MigrationId.Bytes(), arrival.GetMigrationId()) ||
		!bytes.Equal(boundary.SourceGenesisSha256, arrival.GetMigrationSourceGenesis()) ||
		boundary.Version != head.Version() || !bytes.Equal(boundary.Chain[:], head.Head.GetChain()) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
		return false
	}
	return true
}
