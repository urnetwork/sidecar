// POST /evs/v1/repos/<id>/move (§11.12's Migration, its cut row; D-EVS-77; owner decision 816; storage-wire's
// EvsMoveRequest, QD-1714): the source's side of a migration's cut, admin, one If-Match on repo/ (repo_state.go's
// decideMove):
//
//	moving   the cut-over from active: pushes then answer 409 MOVING at 5c (push.go), which refuses nothing, so the
//	         device's write queue keeps them for the destination; reads are served as before
//	moved    the completion, once the destination answers the repo active: moved{migration, moved_to}, every route
//	         then answering 409 MOVED naming the destination's mode, and the source's objects freed by the shred's
//	         phases 1 to 6 under the migration's id (shred.go), a hold stopping that as it stops a shred; repo/ stays
//	         moved as the store's tombstone in phase 7's place
//	active   an abort back from moving, under the same migration
//
// A retry finds its own target state and answers 200 (transitionRepo's rule). moved_to is required for moved, the one
// way a hosted source learns the destination's mode, and refused on the others. The repo/ CAS is P0 of kind
// lifecycle, as DELETE's.

package evsservice

import (
	"net/http"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The route's template.
const evsMoveRouteTemplate = "POST /evs/v1/repos/{repo_id}/move"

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
	}
}

// See the file header.
func (self *EvsEngine) serveMove(request *EvsRequest) {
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
	read, err := transitionRepo(request.Ctx, request.Cluster, self.repos, request.RepoId, self.settings.RepoTransitionRetryCount,
		self.p0Class(request.Cluster, sidecar.WriteP0KindLifecycle), decideMove(migrationId, body.GetTo(), movedTo, request.Now()))
	if !self.answerTransition(request, err) {
		return
	}
	if read.Object.GetState() == protocol.EvsRepoState_EVS_REPO_MOVED {
		// the frees, once-keyed by repo and migration, so a retried completion queues nothing twice
		self.queueShred(request.Ctx, request.RepoId, read.Object)
	}
	request.Reply(nil)
}
