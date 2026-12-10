package evsservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

const (
	evsMergeActivateTemplate   = "POST /evs/v1/repos/{repo_id}/activate/migration"
	evsMergeActivationTemplate = "GET /evs/v1/repos/{repo_id}/activate/migration"
)

// Reads the mover's immutable expectation and the destination's fresh repo state.
func (self *EvsEngine) mergeActivationRequest(request *EvsRequest) (*protocol.EvsRepoObject, sidecar.Id, []byte) {
	query := request.Http.URL.Query()
	migration, err := parseEvsHexId(query.Get("migration"))
	expected, digestErr := hex.DecodeString(query.Get("expect"))
	if err != nil || migration == (sidecar.Id{}) || len(query["migration"]) != 1 ||
		digestErr != nil || len(expected) != sha256.Size || len(query["expect"]) != 1 {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return nil, sidecar.Id{}, nil
	}
	read, err := self.repos.ReadFresh(request.Ctx, request.Cluster, request.RepoId)
	if !self.answerTransition(request, err) {
		return nil, sidecar.Id{}, nil
	}
	return read.Object, migration, expected
}

// Reports whether the active destination carries the exact receipt, immediately before the mover frees its source.
func (self *EvsEngine) serveCheckMergeActivation(request *EvsRequest) {
	repo, migration, expected := self.mergeActivationRequest(request)
	if repo == nil {
		return
	}
	if !sameMergeActivation(repo, migration.Bytes(), expected) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
		return
	}
	request.Reply(nil)
}

// Matches a request to the receipt that was published by the same repo-state CAS.
func sameMergeActivation(repo *protocol.EvsRepoObject, migration []byte, expected []byte) bool {
	receipt := repo.GetMigrationActivationReceipt()
	return repo.GetState() == protocol.EvsRepoState_EVS_REPO_ACTIVE && len(receipt) == sidecar.EvsMergeActivationReceiptByteCount &&
		bytes.Equal(receipt[:len(sidecar.Id{})], migration) && bytes.Equal(receipt[len(sidecar.Id{}):], expected)
}

// An arrival first checks that it has boundaries and GKM. It then closes to replay by a repo/ CAS. Every replay
// capable of issuing a head CAS registered a head before that close, so sweeping and fencing those heads settles
// every replay that read the old repo/ state. The mover must expect the exact set of boundaries and carried group.
func (self *EvsEngine) serveActivateMerge(request *EvsRequest) {
	arrival, migration, expected := self.mergeActivationRequest(request)
	if arrival == nil {
		return
	}
	if sameMergeActivation(arrival, migration.Bytes(), expected) {
		request.Reply(nil)
		return
	}
	if !sidecar.EvsRepoMergeArrival(arrival.GetState()) || !bytes.Equal(arrival.GetMigrationId(), migration.Bytes()) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
		return
	}
	if !self.finishMergeWitnessUpdate(request, arrival) {
		return
	}
	if arrival.GetState() == protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING {
		if self.verifyMergeActivation(request, arrival, expected, false) == 0 {
			return
		}
		arrival = self.advanceMergeArrival(request, arrival, protocol.EvsRepoState_EVS_REPO_MERGE_SEALED, 0, expected)
		if arrival == nil {
			return
		}
		if arrival.GetState() == protocol.EvsRepoState_EVS_REPO_ACTIVE {
			request.Reply(nil)
			return
		}
	}
	floor := self.verifyMergeActivation(request, arrival, expected, true)
	if floor != 0 && self.advanceMergeArrival(request, arrival, protocol.EvsRepoState_EVS_REPO_ACTIVE, floor, expected) != nil {
		request.Reply(nil)
	}
}

// Advances exactly this arrival. A concurrent publication must carry the same receipt.
func (self *EvsEngine) advanceMergeArrival(request *EvsRequest, arrival *protocol.EvsRepoObject, to protocol.EvsRepoState, floor uint64, expected []byte) *protocol.EvsRepoObject {
	grant, ok := self.admitOne(request, WriteOperationOverwrite, sidecar.EvsRepoObjectMaxByteCount)
	if !ok {
		return nil
	}
	defer grant.Close()
	read, err := transitionRepo(grant.Context(), request.Cluster, self.repos, request.RepoId, self.settings.RepoTransitionRetryCount,
		func(ctx context.Context, objectByteCount int) context.Context { return ctx }, func(read *EvsRepoRead) (*protocol.EvsRepoObject, error) {
			held := read.Object
			state := held.GetState()
			if state == protocol.EvsRepoState_EVS_REPO_ACTIVE {
				if sameMergeActivation(held, arrival.GetMigrationId(), expected) {
					return nil, nil
				}
				return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED, "another repo activation already stands")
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
				next.MigrationActivationReceipt = append(bytes.Clone(held.GetMigrationId()), expected...)
			}
			return next, nil
		})
	if !self.answerTransition(request, err) {
		return nil
	}
	return read.Object
}

// Reconstructs the expectation from the verified group and the current full head inventory.
func (self *EvsEngine) verifyMergeActivation(request *EvsRequest, arrival *protocol.EvsRepoObject, expected []byte, fence bool) uint64 {
	floor, group, err := self.mergeGkmFloor(request, arrival)
	if !self.answerTransition(request, err) {
		return 0
	}
	if floor == 0 {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY)
		return 0
	}
	refs := sidecar.NewEvsMigrationRefsFold(request.RepoId)
	if !self.verifyMergeHeads(request, arrival, refs, fence) {
		return 0
	}
	digest := sidecar.EvsMergeActivationDigest(request.RepoId, sidecar.Id(arrival.GetMigrationId()),
		[sha256.Size]byte(arrival.GetMigrationSourceGenesis()), refs.Digest(), group)
	if !bytes.Equal(digest[:], expected) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
		return 0
	}
	return floor
}

// Authenticates the exact move's signed GKM form, then verifies every carried generation against its ladder digest
// before any ref becomes visible. Only one generation's bytes are held at a time.
func (self *EvsEngine) mergeGkmFloor(request *EvsRequest, arrival *protocol.EvsRepoObject) (uint64, [sha256.Size]byte, error) {
	limit := self.settings.GenerationRecordMaxByteCount
	form, raw, err := evsNewestGroupForm(request.Ctx, request.Cluster, request.RepoId, self.settings.ShredListPageCount, limit)
	if err != nil || len(form.GetMoved()) == 0 {
		return 0, [sha256.Size]byte{}, err
	}
	if self.deps.GateViews == nil {
		return 0, [sha256.Size]byte{}, sidecar.ErrEvsNoConfig
	}
	view, answer := self.deps.GateViews.View(networkIdOf(request.Principal))
	if answer != EvsAuthAllowed || view == nil {
		return 0, [sha256.Size]byte{}, sidecar.ErrEvsNoConfig
	}
	form, move, err := sidecar.GkmVerifyMovedGroupForm(view, request.RepoId, raw)
	if err != nil || !bytes.Equal(move.MigrationId.Bytes(), arrival.GetMigrationId()) ||
		!bytes.Equal(move.SourceGenesis[:], arrival.GetMigrationSourceGenesis()) {
		return 0, [sha256.Size]byte{}, nil
	}
	floor, err := self.checkMovedGenerationLadder(request, form)
	return floor, sha256.Sum256(raw), err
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
func (self *EvsEngine) verifyMergeHeads(request *EvsRequest, arrival *protocol.EvsRepoObject, refs *sidecar.EvsMigrationRefsFold, fence bool) bool {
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
			if head.Version() != 0 {
				refs.Add(refId, head.Version(), [sha256.Size]byte(head.Head.GetChain()))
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
