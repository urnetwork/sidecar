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
//	moved    field 8, a merge's Signed EvsMoved for one ref (11.13.1's boundary row), answers 400 INVALID, refusing
//	         nothing: its codec and its verification are the merge's (storage-migrate-engine), not built here, so the
//	         call fails closed
//
// Everything else is the re-seed mode's, its checks and its records (reseed.go's file header): 5a, the fence, the
// signature at the statement's own auth pin, the refs table, the pins never falling below the head's, 5e to 5h, and
// slots last, stripped of every key an ERASE evs holds covers.

package evsservice

import (
	"fmt"
	"net/http"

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
	arrival := self.migrateArriving(request)
	if arrival == nil {
		return
	}
	if len(body.GetMoved()) != 0 {
		// the merge's EvsMoved: not built here, so the call fails closed, refusing nothing
		request.Refuse(newEvsCheckRefusal(EvsCheckReasonInvalid, "a merge's EvsMoved, which this build does not take").Reply(sidecar.Id{}))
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
		attempt.reseed.arrival = arrival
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
		if _, valid := arrivalMigrationId(read.Object); !valid {
			self.answerTransition(request, fmt.Errorf("%w: arriving repo has no valid migration id", sidecar.ErrEvsRepoInvalid))
			return nil
		}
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

// An arrival must name the nonzero migration id that placed it.
func arrivalMigrationId(repo *protocol.EvsRepoObject) (sidecar.Id, bool) {
	id, err := sidecar.IdFromBytes(repo.GetMigrationId())
	return id, err == nil && id != (sidecar.Id{})
}
