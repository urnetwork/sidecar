// POST /evs/v1/repos/<id>/move (§11.12's Migration, its cut row; D-EVS-77; owner decision 816; storage-wire's
// EvsMoveRequest, QD-1714): the source's side of a migration's cut, admin, one If-Match on repo/ (repo_state.go's
// decideMove):
//
//	moving   the cut-over from active: pushes then answer 409 MOVING at 5c (push.go), which refuses nothing, so the
//	         device's write queue keeps them for the destination; reads are served as before
//	moved    the completion, once the destination answers the repo active, and to a store of the network's own only
//	         once its mover has proven that it holds every object (move_proof.go): moved{migration, moved_to}, every route
//	         then answering 409 MOVED naming the destination's mode, and the source's objects freed by the shred's
//	         phases 1 to 6 under the migration's id (shred.go), a hold stopping that as it stops a shred; repo/ stays
//	         moved as the store's tombstone in phase 7's place
//	active   an abort back from moving, under the same migration
//
// At the destination of a whole move, moved gives back an arrival its migration will not finish: the repo stays at its
// source, in the store of mode moved_to, and what was copied here is freed as a moved repo's is, after which another whole
// move can bring the repo (place.go). Until then the arrival answers every other route 409 REPO_KEYING with arriving, which
// says that the repo comes.
//
// A retry finds its own target state and answers 200 (transitionRepo's rule). moved_to is required for moved, the one
// way a hosted source learns the destination's mode, and refused on the others. The repo/ CAS is P0 of kind
// lifecycle, as DELETE's.

package evsservice

import (
	"bytes"
	"crypto/sha256"
	"net/http"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The route's template.
const (
	evsMoveRouteTemplate          = "POST /evs/v1/repos/{repo_id}/move"
	evsProtectedMoveRouteTemplate = "POST /evs/v1/repos/{repo_id}/move/migration"
)

// EvsMoveRequest's bound: two short fields.
const evsMoveRequestMaxByteCount = 256

// The cut route.
func (self *EvsEngine) moveRoutes() []*EvsRoute {
	return []*EvsRoute{
		{
			Method:  http.MethodPost,
			Pattern: evsRoutePrefix + "repos/{" + evsRepoIdPathValue + "}/move",
			Name:    evsMoveRouteTemplate,
			Rights:  sidecar.AclEvsAdmin,
			Write:   true,
			// the cut-over orders itself against pushes' head CASes by repo/'s If-Match, which 5c rereads
			NeedsSureClock: true,
			Placed:         true,
			Serve:          self.serveMove,
		},
		{
			Method: http.MethodPost, Pattern: evsRoutePrefix + "repos/{" + evsRepoIdPathValue + "}/move/migration",
			Name: evsProtectedMoveRouteTemplate, Rights: sidecar.AclEvsAdmin, Write: true, NeedsSureClock: true, Placed: true,
			Serve: self.serveProtectedMove,
		},
		{
			Method: http.MethodPost, Pattern: evsRoutePrefix + "repos/{" + evsRepoIdPathValue + "}/move/proof",
			Name: evsMoveProofRouteTemplate, Rights: sidecar.AclEvsAdmin, Write: true, NeedsSureClock: true, Placed: true,
			Serve: self.serveMoveProof,
		},
	}
}

// See the file header.
func (self *EvsEngine) serveMove(request *EvsRequest) {
	self.moveSource(request, false)
}

// The cross-log source's cut has a holder-issued identity for its eventual release.
func (self *EvsEngine) serveProtectedMove(request *EvsRequest) {
	self.moveSource(request, true)
}

// Handles the shared lifecycle validation, CAS and shred scheduling.
func (self *EvsEngine) moveSource(request *EvsRequest, protected bool) {
	body := &protocol.EvsMoveRequest{}
	if !request.ReadMessage(body, evsMoveRequestMaxByteCount) {
		return
	}
	migrationId, err := sidecar.IdFromBytes(body.GetMigrationId())
	if err != nil || migrationId == (sidecar.Id{}) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	movedTo := body.GetMovedTo()
	switch body.GetTo() {
	case protocol.EvsRepoState_EVS_REPO_MOVED:
		switch movedTo {
		case protocol.EvsStoreMode_EVS_STORE_HOSTED, protocol.EvsStoreMode_EVS_STORE_NETWORK, protocol.EvsStoreMode_EVS_STORE_ISLAND:
		default:
			request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
			return
		}
	case protocol.EvsRepoState_EVS_REPO_MOVING, protocol.EvsRepoState_EVS_REPO_ACTIVE:
		if movedTo != protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED {
			request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
			return
		}
	default:
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	var cut sidecar.Id
	if protected {
		query := request.Http.URL.Query()
		if query.Has("cut") {
			cut, err = sidecar.ParseId(query.Get("cut"))
			if err != nil || cut == (sidecar.Id{}) || len(query["cut"]) != 1 {
				request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
				return
			}
		}
		if cut == (sidecar.Id{}) && body.GetTo() != protocol.EvsRepoState_EVS_REPO_MOVING {
			request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
			return
		}
	}
	decide := decideMove(migrationId, body.GetTo(), movedTo, request.Now())
	read, err := transitionRepo(request.Ctx, request.Cluster, self.repos, request.RepoId, self.settings.RepoTransitionRetryCount,
		self.p0Class(request.Cluster, sidecar.WriteP0KindLifecycle), func(current *EvsRepoRead) (*protocol.EvsRepoObject, error) {
			if body.GetTo() == protocol.EvsRepoState_EVS_REPO_MOVED && sidecar.EvsRepoMergeArrival(current.Object.GetState()) {
				if err := self.mergeMayBeGivenUp(request, current.Object); err != nil {
					return nil, err
				}
			}
			if body.GetTo() == protocol.EvsRepoState_EVS_REPO_MOVED && !self.settings.LocalStoreRoutes &&
				current.Object.GetState() == protocol.EvsRepoState_EVS_REPO_MOVING {
				// a repo leaves the hosted store for one of the network's own, or by a merge's own cut, whatever moved_to says
				if err := evsMoveProven(current.Object, migrationId, protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED); err != nil {
					return nil, err
				}
			}
			return decideSourceCut(current, decide, body, migrationId, cut, protected)
		})
	if !self.answerTransition(request, err) {
		return
	}
	if read.Object.GetState() == protocol.EvsRepoState_EVS_REPO_MOVED {
		// the frees, once-keyed by repo and migration, so a retried completion queues nothing twice
		self.queueShred(request.Ctx, request.RepoId, read.Object)
	}
	if protected {
		request.Reply(read.Object)
	} else {
		request.Reply(nil)
	}
}

// Whether a merge's hidden copy may be given up, by the network's newest state: until the entry stands that gives its store
// over, ended or not. From then on that store never opens again, and the copy stays. Without a state to read it stays too.
func (self *EvsEngine) mergeMayBeGivenUp(request *EvsRequest, arrival *protocol.EvsRepoObject) error {
	busy := func() error {
		return newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_BUSY, "the network's log can't be read now")
	}
	if self.deps.GateViews == nil {
		return busy()
	}
	view, answer := self.deps.GateViews.View(networkIdOf(request.Principal))
	merged, ok := view.(evsHostedMergeView)
	sourceGenesis := arrival.GetMigrationSourceGenesis()
	if answer != EvsAuthAllowed || !ok || len(sourceGenesis) != sha256.Size {
		return busy()
	}
	if _, given := merged.HostedStoreMergeOf([sha256.Size]byte(sourceGenesis)); given {
		return newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED, "the store this copy came from was given over")
	}
	return nil
}

// A source cut changes on every new entry into MOVING, even when the migration ID is reused.
func decideSourceCut(current *EvsRepoRead, decide repoDecide, body *protocol.EvsMoveRequest, migrationId sidecar.Id, cut sidecar.Id, protected bool) (*protocol.EvsRepoObject, error) {
	held := current.Object
	heldCut := held.GetMigrationSourceCut()
	refused := func() (*protocol.EvsRepoObject, error) {
		return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED, "the source cut differs")
	}
	if !protected {
		if len(heldCut) != 0 {
			return refused()
		}
		return decide(current)
	}
	if cut != (sidecar.Id{}) {
		if body.GetTo() == protocol.EvsRepoState_EVS_REPO_ACTIVE && held.GetState() == protocol.EvsRepoState_EVS_REPO_ACTIVE {
			return nil, nil
		}
		if !bytes.Equal(heldCut, cut.Bytes()) || !bytes.Equal(held.GetMigrationId(), migrationId.Bytes()) {
			return refused()
		}
		if held.GetState() == protocol.EvsRepoState_EVS_REPO_MOVED && body.GetTo() == protocol.EvsRepoState_EVS_REPO_MOVED &&
			held.GetMovedTo() != body.GetMovedTo() {
			return refused()
		}
	} else if held.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE && len(heldCut) == 0 {
		return refused()
	}
	next, err := decide(current)
	if next != nil && body.GetTo() == protocol.EvsRepoState_EVS_REPO_MOVING {
		next.MigrationSourceCut = sidecar.NewId().Bytes()
	}
	return next, err
}
