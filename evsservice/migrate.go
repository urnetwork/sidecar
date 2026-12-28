// POST /evs/v1/repos/<id>/migrate (§11.12's Migration, its take row; D-EVS-77; owner decision 816; storage-wire's
// EvsMigrateRequest, QD-1580 and QD-1714): the destination's side of a migration's copy (§11.13.1's copy row). A repo
// placed arriving under the migration (PUT /evs/v1/repos/<id>?migration=, place.go) takes its history one call at a
// time, as /reseed takes a recovery's (reseed.go): one push, one part of a push in parts, that push's seal, one slot,
// or one Signed EvsReseed the source kept at reseed/<repo>/<ref>, each its EvsMigrateRequest's fields 1 to 7 as
// EvsReseedRequest's, never re-signed. What differs from a recovery's re-seed:
//
//	gate     taken only while repo/ is arriving, never under sidecar.yml's reseed gate, which a migration does not
//	         open: a placed repo in any other state answers its own refusal (moved 409 MOVED naming its mode,
//	         deleted, shredding), an active one 404 NOT_FOUND, since the destination holds no arrival of it, and an
//	         unplaced one 404 from the guard; every other route refuses the arriving repo (engine.go's guard, push.go's
//	         5c, upload_segment.go's refused row), its admin's segment uploads aside
//	quota    the quota gate kept (owner decision 816): 5c's storage limit and the cluster's cohort limit judge each
//	         push as the push route's do (check_refs.go's checkStorageLimit), and its segments' uploads pass the
//	         limit as any upload does, where a recovery's pass at the limit (QD-084)
//	repo     no projection's RepoDelete is read: the arrival is placed only for a repo the destination's projection
//	         holds a RepoCreate of (in a merge, once the driver has filed it, §7.9's merge row), and a deleted repo's
//	         migration is the migration engine's, which places it arriving and deletes it again by its own row
//	import   field 10 carries, for a repo that arrives by an import, its driver's Signed EvsReseed over the whole repo and
//	         the refs it covers, and for one a whole move brings on, the one it came by earlier (migrate_imported.go)
//	moved    field 8 carries one repo admin's Signed EvsMoved (11.13.1's boundary row), filed over the arriving copy's
//	         current head for that migration
//	vouch    the one call an active repo takes: field 8 alone, another repo admin's Signed EvsMoved of the boundary
//	         reseed/<repo>/<ref> holds already (migrate_moved_again.go)
//
// The re-seed mode's structural checks, record and slot rules still apply (reseed.go). An ordinary arrival
// judges authorization in this log. A hidden cross-log arrival instead carries the source's statements
// unjudged and cannot become active until its signed boundaries cover the replay (migrate_activate.go).

package evsservice

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The route's template.
const evsMigrateRouteTemplate = "POST /evs/v1/repos/{repo_id}/migrate"

// The migrate route.
func (self *EvsEngine) migrateRoutes() []*EvsRoute {
	return []*EvsRoute{
		{
			Method:         http.MethodPost,
			Pattern:        evsRoutePrefix + "repos/{" + evsRepoIdPathValue + "}/migrate",
			Name:           evsMigrateRouteTemplate,
			Rights:         sidecar.AclEvsAdmin,
			Write:          true,
			NeedsSureClock: true,
			Placed:         true,
			// the route reads repo/ itself: arriving is the one state it takes
			Serve: self.serveMigrate,
		},
	}
}

// The re-seed request a migrate call's fields 1 to 7 and its proofs make.
func migrateReseedRequest(body *protocol.EvsMigrateRequest) *protocol.EvsReseedRequest {
	return &protocol.EvsReseedRequest{
		Statement:  body.GetStatement(),
		Payload:    body.GetPayload(),
		Parts:      body.GetParts(),
		SlotId:     body.GetSlotId(),
		Slot:       body.GetSlot(),
		PartNumber: body.GetPartNumber(),
		PartPlaces: body.GetPartPlaces(),
		Drops:      body.GetDrops(),
	}
}

// See the file header.
func (self *EvsEngine) serveMigrate(request *EvsRequest) {
	if request.Http.URL.Query().Has("map_part") {
		self.stageMigrationPathMapPart(request)
		return
	}
	body := &protocol.EvsMigrateRequest{}
	// every call carries at most one part, as a re-seed's does (QD-836)
	if !request.ReadMessage(body, self.settings.ReseedBodyMaxByteCount) {
		return
	}
	if len(body.GetMoved()) != 0 && len(request.Http.URL.RawQuery) == 0 && proto.Size(migrateReseedRequest(body)) == 0 &&
		self.serveMovedAgain(request, body.GetMoved()) {
		return
	}
	repo := self.migrateArriving(request)
	if repo == nil {
		return
	}
	merge := sidecar.EvsRepoMergeArrival(repo.GetState())
	query := request.Http.URL.Query()
	whole := sidecar.EvsRepoWholeArrival(repo.GetState())
	if (merge && len(body.GetMoved()) == 0) || whole || query.Has("migration") {
		values := query["migration"]
		migrationId, err := sidecar.IdFromBytes(repo.GetMigrationId())
		if err != nil || len(values) != 1 || values[0] != sidecar.EvsKeyId(migrationId) {
			request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
			return
		}
	}
	priorWitness := query["prior_witness"]
	if len(priorWitness) == 1 && priorWitness[0] == "open" && query.Has("migration") &&
		!query.Has("prior_version") && !query.Has("map_stage") && proto.Size(body) == 0 {
		self.serveOpenWholeMigration(request, repo)
		return
	}
	if whole && !sidecar.EvsRepoWholeSourceBound(repo) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY)
		return
	}
	if len(priorWitness) != 0 {
		marker := body.GetMoved()
		reseed := migrateReseedRequest(body)
		if len(marker) == 0 && sidecar.EvsSignedIsReseed(reseed.GetStatement()) {
			marker, reseed.Statement = reseed.Statement, nil
		}
		if len(priorWitness) != 1 || !query.Has("migration") || query.Has("prior_version") ||
			query.Has("map_stage") || proto.Size(reseed) != 0 {
			request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
			return
		}
		self.servePriorMigrationWitness(request, repo, marker, priorWitness[0])
		return
	}
	if body.GetImported() != nil {
		reseed := migrateReseedRequest(body)
		if !merge && !whole || len(body.GetMoved()) != 0 || proto.Size(reseed) != 0 {
			request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
			return
		}
		self.serveImported(request, repo, body.GetImported())
		return
	}
	if len(body.GetMoved()) != 0 {
		reseed := migrateReseedRequest(body)
		if whole || proto.Size(reseed) != 0 {
			request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
			return
		}
		self.serveMovedStatement(request, repo, body.GetMoved())
		return
	}
	if !sidecar.EvsRepoOpenArrival(repo) {
		request.RefuseRepo(repoStateRefusal(repo))
		return
	}
	reseedBody := migrateReseedRequest(body)
	partCall, sealCall := reseedCallForm(reseedBody)
	switch {
	case len(reseedBody.GetSlotId()) != 0 || len(reseedBody.GetSlot()) != 0:
		if len(reseedBody.GetPayload()) != 0 || partCall || sealCall {
			request.Refuse(newEvsCheckRefusal(EvsCheckReasonInvalid, "a slot and a push in one call").Reply(sidecar.Id{}))
			return
		}
		request.Note("migrate_slot")
		self.serveReseedSlot(request, reseedBody)
	case sidecar.EvsSignedIsReseed(reseedBody.GetStatement()):
		if len(reseedBody.GetPayload()) != 0 || partCall || sealCall {
			request.Refuse(newEvsCheckRefusal(EvsCheckReasonInvalid, "an EvsReseed with a payload").Reply(sidecar.Id{}))
			return
		}
		request.Note("migrate_statement")
		self.serveReseedStatement(request, reseedBody)
	default:
		attempt, ok := self.newReseedAttempt(request, reseedBody, nil, repo)
		if !ok {
			return
		}
		isMap := attempt.statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) != 0
		if query.Has("map_stage") && !isMap {
			attempt.cancel()
			request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
			return
		}
		if isMap {
			stage, valid := migrationPathMapStage(query)
			if query.Has("map_stage") && (!valid || !query.Has("migration")) {
				attempt.cancel()
				request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
				return
			}
			if !self.prepareMigrationPathMap(attempt, stage, attempt.gateView) {
				attempt.cancel()
				return
			}
		}
		if (merge || whole || isMap) && !self.registerMergeHead(request, attempt.refId) {
			attempt.cancel()
			return
		}
		if attempt.part != nil {
			attempt.answer(attempt.runReseedPart())
			return
		}
		outcome := attempt.run()
		if outcome.committed && isMap {
			if !self.completeCommittedMigrationPathMap(attempt, outcome) {
				return
			}
		}
		attempt.answer(outcome)
	}
}

// The take row's gate: repo/ read from the cluster, never the cache, arriving. Nil once it has answered: a placed
// repo in another state its own refusal, an active one 404 NOT_FOUND, and an arrival that names no migration, which
// the place row never writes, a store's fault, 503.
func (self *EvsEngine) migrateArriving(request *EvsRequest) *protocol.EvsRepoObject {
	read, err := self.repos.ReadFresh(request.Ctx, request.Cluster, request.RepoId)
	if !self.answerTransition(request, err) {
		return nil
	}
	switch read.Object.GetState() {
	case protocol.EvsRepoState_EVS_REPO_ARRIVING, protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING, protocol.EvsRepoState_EVS_REPO_MERGE_SEALED:
		if _, valid := arrivalMigrationId(read.Object); !valid {
			self.answerTransition(request, fmt.Errorf("%w: an arriving repo with no valid migration id", sidecar.ErrEvsRepoInvalid))
			return nil
		}
		return read.Object
	case protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING, protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED:
		return read.Object
	case protocol.EvsRepoState_EVS_REPO_ACTIVE:
		// the destination holds the repo, and no arrival of it: the same-id rule's (§11.12) moves only what the
		// destination lacks, by a write queue, never by this row
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		return nil
	}
	request.RefuseRepo(repoStateRefusal(read.Object))
	return nil
}

// The migration an arrival names, and whether it names one: 16 bytes, not all zero, as the place row writes it.
func arrivalMigrationId(repo *protocol.EvsRepoObject) (sidecar.Id, bool) {
	id, err := sidecar.IdFromBytes(repo.GetMigrationId())
	return id, err == nil && id != (sidecar.Id{})
}

// A cross-log replay or a same-log PATH_EPOCH registers its ref, including a version-zero placeholder. The replay
// checks its arrival again after this create, so any replay able to commit registered before activation closed it.
func (self *EvsEngine) registerMergeHead(request *EvsRequest, refId sidecar.Id) bool {
	head, err := self.heads.ReadCluster(request.Ctx, request.Cluster, request.RepoId, refId)
	if err != nil {
		request.Unavailable(nil)
		return false
	}
	if !head.Absent() {
		return true
	}
	placeholder := &protocol.EvsHead{WrittenMs: request.Now().UnixMilli()}
	grant, ok := self.admitOne(request, WriteOperationCreate, int64(proto.Size(placeholder)))
	if !ok {
		return false
	}
	defer grant.Close()
	_, err = self.heads.Commit(grant.Context(), request.Cluster, request.RepoId, refId, head, placeholder)
	if err == nil || errors.Is(err, sidecar.ErrBlobPrecondition) {
		return true
	}
	// An unknown outcome is retried by the copier, which rereads this head before attempting another create.
	request.Unavailable(nil)
	return false
}

// Verifies a signed boundary for this repo and migration before filing it over the arrived head.
func (self *EvsEngine) serveMovedStatement(request *EvsRequest, repo *protocol.EvsRepoObject, signed []byte) {
	if self.settings.ReseedStatementMaxByteCount < len(signed) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	if self.deps.GateViews == nil {
		request.Unavailable(nil)
		return
	}
	view, answer := self.deps.GateViews.View(networkIdOf(request.Principal))
	if answer != EvsAuthAllowed || view == nil {
		request.Unavailable(nil)
		return
	}
	boundary, err := sidecar.VerifyEvsMovedInRepo(view, signed, request.RepoId)
	if errors.Is(err, sidecar.ErrGkmAuthAhead) {
		// evs's own log is behind the signer's: the same bytes again shortly
		request.Unavailable(nil)
		return
	}
	if err != nil || !bytes.Equal(boundary.MigrationId.Bytes(), repo.GetMigrationId()) ||
		sidecar.EvsRepoMergeArrival(repo.GetState()) &&
			(boundary.Auth == nil || !bytes.Equal(boundary.SourceGenesisSha256, repo.GetMigrationSourceGenesis())) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	if boundary.Auth != nil && boundary.SignerId != request.SidecarId {
		// The historical pin authenticates the witness for subsequent reads. Filing needs that same signer's
		// current repo-admin request, so a revoked signer cannot introduce a new backdated witness.
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		return
	}
	request.Note("migrate_moved")
	request.NoteRefIds(boundary.RefId)
	var merge *mergeWitnessOffer
	if sidecar.EvsRepoMergeArrival(repo.GetState()) {
		if !self.finishMergeWitnessUpdate(request, repo) {
			return
		}
		own, known := self.mergeArrivalOwn(request, view, repo)
		if !known {
			return
		}
		merge = &mergeWitnessOffer{arrival: repo, view: view, ownDevice: own}
	}
	losses, ok := self.readReseedEnd(request, boundary.RefId, boundary.Version, boundary.Chain)
	if !ok {
		return
	}
	self.fileReseedStatement(request, boundary.RefId, boundary.Version, boundary.Chain, boundary.Signed, merge,
		&protocol.EvsPushReply{Version: boundary.Version, Losses: evsReseedLossesReply(losses)})
}
