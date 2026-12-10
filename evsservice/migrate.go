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
//	moved    field 8 carries one repo admin's Signed EvsMoved (11.13.1's boundary row), filed over the arriving copy's
//	         current head for that migration
//
// Everything else is the re-seed mode's, its checks and its records (reseed.go's file header): 5a, the fence, the
// signature at the statement's own auth pin, the refs table, the pins never falling below the head's, 5e to 5h, and
// slots last, stripped of every key an ERASE evs holds covers.

package evsservice

import (
	"bytes"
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

// The re-seed request a migrate call's fields 1 to 7 make.
func migrateReseedRequest(body *protocol.EvsMigrateRequest) *protocol.EvsReseedRequest {
	return &protocol.EvsReseedRequest{
		Statement:  body.GetStatement(),
		Payload:    body.GetPayload(),
		Parts:      body.GetParts(),
		SlotId:     body.GetSlotId(),
		Slot:       body.GetSlot(),
		PartNumber: body.GetPartNumber(),
		PartPlaces: body.GetPartPlaces(),
	}
}

// See the file header.
func (self *EvsEngine) serveMigrate(request *EvsRequest) {
	body := &protocol.EvsMigrateRequest{}
	// every call carries at most one part, as a re-seed's does (QD-836)
	if !request.ReadMessage(body, self.settings.ReseedBodyMaxByteCount) {
		return
	}
	repo := self.migrateArriving(request)
	if repo == nil {
		return
	}
	if len(body.GetMoved()) != 0 {
		reseed := migrateReseedRequest(body)
		if proto.Size(reseed) != 0 {
			request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
			return
		}
		self.serveMovedStatement(request, repo, body.GetMoved())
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
		attempt, ok := self.newReseedAttempt(request, reseedBody, nil)
		if !ok {
			return
		}
		attempt.reseed.migration = true
		if attempt.part != nil {
			attempt.answer(attempt.runReseedPart())
			return
		}
		attempt.answer(attempt.run())
	}
}

// The take row's gate: repo/ read from the cluster, never the cache, arriving. Nil once it has answered: a placed
// repo in another state its own refusal, an active one 404 NOT_FOUND.
func (self *EvsEngine) migrateArriving(request *EvsRequest) *protocol.EvsRepoObject {
	read, err := self.repos.ReadFresh(request.Ctx, request.Cluster, request.RepoId)
	if !self.answerTransition(request, err) {
		return nil
	}
	switch read.Object.GetState() {
	case protocol.EvsRepoState_EVS_REPO_ARRIVING:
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
	if err != nil || !bytes.Equal(boundary.MigrationId.Bytes(), repo.GetMigrationId()) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	request.Note("migrate_moved")
	request.NoteRefIds(boundary.RefId)
	self.fileReseedStatement(request, boundary.RefId, boundary.Version, boundary.Chain, boundary.Signed)
}
