package evsservice

import (
	"bytes"
	"context"
	"encoding/hex"
	"strconv"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Binds the exact frozen source to a whole arrival. Ordinary arrivals have admitted legacy writers, so a healthy
// zero-floor continuation can check its floor here but a protected arrival must be reserved before any intake.
func (self *EvsEngine) serveOpenWholeMigration(request *EvsRequest, arrival *protocol.EvsRepoObject) {
	query := request.Http.URL.Query()
	floor, err := strconv.ParseUint(query.Get("source_gkm_floor"), 10, 64)
	noPrior := query.Has("no_prior")
	hasForms := query.Has("source_group_forms")
	forms, formErr := hex.DecodeString(query.Get("source_group_forms"))
	if err != nil || len(query["source_gkm_floor"]) != 1 ||
		(noPrior && (len(query["no_prior"]) != 1 || query.Get("no_prior") != "1" || floor != 0)) ||
		(hasForms && (formErr != nil || len(query["source_group_forms"]) != 1 || len(forms) != sidecar.GkmWholeFormsInventoryByteCount)) ||
		(!hasForms && (!noPrior || sidecar.EvsRepoWholeArrival(arrival.GetState()))) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	_, ok := self.changeWholeArrival(request, arrival, false, func(current *protocol.EvsRepoObject) (*protocol.EvsRepoObject, error) {
		switch {
		case current.GetState() == protocol.EvsRepoState_EVS_REPO_ARRIVING && noPrior:
			if current.GetMovedGkmFloor() != 0 {
				return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE, "the source generation floor fell")
			}
			return nil, nil
		case !sidecar.EvsRepoWholeArrival(current.GetState()):
			return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED, "the arrival did not reserve the whole-move placement")
		case sidecar.EvsRepoWholeSourceBound(current):
			if current.GetMovedGkmFloor() != floor || !bytes.Equal(current.GetMigrationGroupForms(), forms) {
				return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE, "the source group expectation differs")
			}
			return nil, nil
		default:
			next := cloneEvsRepoObject(current)
			next.MovedGkmFloor = floor
			next.MigrationGroupForms = forms
			return next, nil
		}
	})
	if ok {
		request.Reply(nil)
	}
}

// Alters only the still-standing arrival named by the request. Each transition also checks its own stage/revision.
func (self *EvsEngine) changeWholeArrival(request *EvsRequest, arrival *protocol.EvsRepoObject, allowActive bool, decide func(*protocol.EvsRepoObject) (*protocol.EvsRepoObject, error)) (*protocol.EvsRepoObject, bool) {
	grant, ok := self.admitOne(request, WriteOperationOverwrite, sidecar.EvsRepoObjectMaxByteCount)
	if !ok {
		return nil, false
	}
	defer grant.Close()
	read, err := transitionRepo(grant.Context(), request.Cluster, self.repos, request.RepoId, self.settings.RepoTransitionRetryCount,
		func(ctx context.Context, _ int) context.Context { return ctx }, func(read *EvsRepoRead) (*protocol.EvsRepoObject, error) {
			current := read.Object
			if allowActive && current.GetState() == protocol.EvsRepoState_EVS_REPO_ACTIVE {
				return nil, nil
			}
			if !bytes.Equal(current.GetMigrationId(), arrival.GetMigrationId()) {
				return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE, "the whole arrival changed")
			}
			return decide(current)
		})
	if !self.answerTransition(request, err) {
		return nil, false
	}
	return read.Object, true
}

// Closes one verified revision of the arrival. A registration racing the precheck leaves another revision
// open for copying; after sealing, only already registered witnesses may be verified and published.
func (self *EvsEngine) serveActivateWholeMigration(request *EvsRequest, arrival *protocol.EvsRepoObject) {
	if !sidecar.EvsRepoWholeSourceBound(arrival) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY)
		return
	}
	if arrival.GetState() == protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING {
		ready, ok := self.finishWholeWitnessRegistration(request, arrival)
		if !ok || !self.checkWholeGroupFloor(request, ready) || !self.checkPriorMigrationWitnesses(request, ready, false) {
			return
		}
		testHookBarrier(BarrierWholeWitnessBeforeSeal, barrierRepoKey(request.RepoId))
		closed, ok := self.changeWholeArrival(request, ready, true, func(current *protocol.EvsRepoObject) (*protocol.EvsRepoObject, error) {
			if !sidecar.EvsRepoWholeArrival(current.GetState()) || current.GetMovedGkmFloor() != ready.GetMovedGkmFloor() ||
				current.GetMigrationWitnessRevision() != ready.GetMigrationWitnessRevision() || len(current.GetMigrationWitnessUpdate()) != 0 {
				return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE, "the whole arrival registered another witness")
			}
			if current.GetState() == protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED {
				return nil, nil
			}
			next := cloneEvsRepoObject(current)
			next.State = protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED
			next.StateMs = request.Now().UnixMilli()
			return next, nil
		})
		if !ok {
			return
		}
		if closed.GetState() == protocol.EvsRepoState_EVS_REPO_ACTIVE {
			request.Reply(nil)
			return
		}
		arrival = closed
	}
	if !self.completeOrdinaryArrivalReplay(request, arrival) || !self.checkWholeGroupFloor(request, arrival) {
		return
	}
	_, ok := self.changeWholeArrival(request, arrival, true, func(current *protocol.EvsRepoObject) (*protocol.EvsRepoObject, error) {
		if current.GetState() != protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED ||
			current.GetMovedGkmFloor() != arrival.GetMovedGkmFloor() ||
			current.GetMigrationWitnessRevision() != arrival.GetMigrationWitnessRevision() {
			return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE, "the sealed whole arrival changed")
		}
		next := cloneEvsRepoObject(current)
		next.State = protocol.EvsRepoState_EVS_REPO_ACTIVE
		next.StateMs = request.Now().UnixMilli()
		next.MigrationId = nil
		next.MigrationWitnessRevision = 0
		next.MigrationGroupForms = nil
		return next, nil
	})
	if ok {
		request.Reply(nil)
	}
}

func (self *EvsEngine) checkWholeGroupFloor(request *EvsRequest, arrival *protocol.EvsRepoObject) bool {
	ready, err := evsRepoGroupReady(request.Ctx, request.Cluster, request.RepoId, self.settings.ShredListPageCount, self.settings.GenerationRecordMaxByteCount)
	if !self.answerTransition(request, err) {
		return false
	}
	if !ready {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY)
		return false
	}
	return self.answerTransition(request, self.checkWholeMigrationGkmFloor(request, arrival))
}
