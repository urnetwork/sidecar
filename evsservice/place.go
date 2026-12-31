// PUT /evs/v1/repos/<id> (§11.8's placement row, §11.12's naming row, owner decision 145): places a repo, then
// writes its repo/ there. A sidecar files §8.8's RepoCreate first, becoming the repo's admin, so the route takes
// admin, and the projection gives repo/ its kind and owner. The one creator with no admin right is an agents' enclave,
// which places the agent repo its own RepoCreate made with its write right, its sponsor's devices administering the
// repo (EvsRoute.EnclaveCreator; DESIGN-COMPUTE §16.6).
//
//  1. place/<repo_id> on the first metadata cluster, If-None-Match, naming the cluster that takes new repos
//     (BlobStore.NewRepoClusterId, sidecar.yml's place_new) and this sidecar as creator. A place_new this process
//     cannot reach answers a new repo 503 before anything is written, so no place/ ever names it; a repo already
//     placed goes on to step 2's rule.
//  2. On 412, or an unknown outcome, it reads place/: the same creator continues on the cluster place/ names,
//     whatever place_new says now. For the config kind alone, whose id the Genesis fixes, so does any sidecar whose
//     config admin the guard honored (every config writer, QD-894), place/ keeping the cluster and creator it names
//     (QD-982, owner decision 567): so another config writer places a config repo whose creator is gone with its
//     repo/ unwritten, its create stopped between place/ and repo/ or a restore having brought back place/ alone.
//     The same goes for the listeners repo, and for a Team's directory and team record, whose ids the network's log
//     names and no other admin may replace with its own (§8.8): any of their admins continues them.
//     A move's place continues too, of a whole store or of one repo after the other, whichever device created the repo,
//     for the admin that runs the move: a storage coming back meets the placements it left, and repo/ takes it only
//     into its own tombstone. A store that merges brings repos of another log, which left no placement here.
//     Any other gets 409 REPO_PLACED and picks another id (owner decision 411), so of two racing creates exactly one
//     writes place/, and a retry never moves it. An unknown outcome whose read finds no place/ never landed and
//     never will (§19.6's settle rule), and the same bytes go once more.
//  3. Only then repo/<id> there, If-None-Match, `keying` until §10's KF1, of the instance's format, with the creating token's
//     network (plan-EVSB-repo-network). A 412 whose repo/ is this repo, network, kind and owner is a retry, or a
//     config writer meeting another's create of the config repo, and answers 200 as the first did, so racing config
//     writers converge on one repo/; any other is a fault that alarms, and answers 409 REPO_PLACED as well, since the
//     id holds a repo other than the one this create makes and only another id gets the creator on. The same repo, which
//     a migration finds open already or arriving under another one, gets that answer with no alarm: a second device of
//     the person's that brings it too asks for it as a matter of course (storage_own_part.go).
//
// In a recovery (§19.10's groups row, §11.13's re-seed row; QD-1062): while sidecar.yml's reseed is on, a repo whose
// projection ends in an unrestored, dated RepoDelete without now, inside ReseedRestoreWindow of its entry, is created
// with repo/ deleted{deletion_id, its entry's time, signer}, never keying, so access stays refused from the repo's
// first object while its history, group and slots return (reseed.go; §11.12's re-seed exception), a segment its
// admin's walk uploads before its first reseed call included (QD-977), and restore and the 7-day start resume: the
// start is queued as a transition to deleted queues it. Nothing activates such a repo, activate answering a deleted
// repo/ 409 REPO_DELETED; a RepoRestore brings it to active. One past restoring, its RepoDelete carrying now, undated
// or past the window, answers 409 SHREDDING before anything is written, place/ included, as the reseed route answers
// it; an unsure clock judges no window and answers 503; and a RepoDelete whose signer neither the projection's log
// nor its row names answers 409 STATEMENT_MISSING, no value guessed (decideDelete's rule). With reseed off every
// create is keying, as before. A retry answers by the repo/ that stands, whatever its state, as every create's does.
//
// Both writes are P1 for the creating network (plan-EVSB-write-classes). The projection's kind must be one of §11.12's
// nine, with an owner exactly for vault, mailbox and secret, else 400 INVALID with an alarm. The rest of the route's
// family, GET, DELETE, restore and activate, is repo.go's.

package evsservice

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The placement route.
func (self *EvsEngine) placeRoutes() []*EvsRoute {
	return []*EvsRoute{
		{
			Method:  http.MethodPut,
			Pattern: evsRoutePrefix + "repos/{" + evsRepoIdPathValue + "}",
			Name:    "PUT /evs/v1/repos/{repo_id}",
			Rights:  sidecar.AclEvsAdmin,
			Write:   true,
			Placed:  false,
			// an agents' enclave places the agent repo it created, which its sponsor's devices administer
			EnclaveCreator: true,
			Serve:          self.servePutRepo,
		},
	}
}

// PUT /evs/v1/repos/<id>.
func (self *EvsEngine) servePutRepo(request *EvsRequest) {
	facts, answer := self.deps.AuthState.Repo(request.Principal, request.RepoId)
	switch answer {
	case EvsAuthAllowed:
	case EvsAuthDenied:
		// the projection holds no RepoCreate for this id: the sidecar files it first (§11.12)
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING)
		return
	default:
		request.Unavailable(nil)
		return
	}
	if facts.NetworkId != networkIdOf(request.Principal) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		return
	}
	if !sidecar.EvsRepoKindKnown(facts.Kind) || !sidecar.AclRepoKindOwnerFits(facts.Kind, facts.OwnerMemberId != sidecar.Id{}) {
		// §11.12's kinds table: a kind this build does not know, an owner-bound kind with no owner, or an owner on a
		// kind that takes none (only a Team scope's own mailcfg names one beside them, QD-1093), is a projection this
		// build cannot keep, never a repo it creates
		self.alarm("repo_kind", "repo %s: the projection holds kind %d with owner %t", sidecar.EvsKeyId(request.RepoId), facts.Kind, facts.OwnerMemberId != sidecar.Id{})
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	migration, ok := placeMigration(request)
	if !ok || len(migration.sourceGenesis) != 0 && !self.placeMergeArrival(request, migration) {
		return
	}
	if migration.id != (sidecar.Id{}) && !request.RequireRights(sidecar.AclEvsAdmin) {
		// an arrival is an admin's: an enclave creator places its new repo and nothing else
		return
	}
	var deletion *EvsRepoDeletionFacts
	if migration.id == (sidecar.Id{}) {
		deletion, ok = self.placeDeletion(request, facts)
		if !ok {
			return
		}
	}
	place, ok := self.placeRepo(request, facts, migration)
	if !ok {
		return
	}
	cluster, err := self.blobs.Cluster(place.ClusterId)
	if err != nil {
		// placed on a cluster this process holds no credentials for: a retry on another process continues there
		self.log.Warningf("[evs] repo %s placed on cluster %s, which this process cannot reach", sidecar.EvsKeyId(request.RepoId), place.ClusterId)
		request.Unavailable(nil)
		return
	}
	created, ok := self.createRepoObject(request, cluster, facts, deletion, migration)
	if !ok {
		return
	}
	if created != nil {
		// created deleted: its 7-day start, once-keyed by repo and deletion, as a transition to deleted queues it
		self.queueShred(request.Ctx, request.RepoId, created)
	}
	request.Reply(nil)
}

// The unrestored RepoDelete a repo placed in a recovery is created deleted under (see the file header; QD-1062), nil
// for one created keying: every create while reseed is off, and a live or restored repo's while it is on. false once
// it has answered the refusal of a repo past restoring, a window an unsure clock cannot judge, or a RepoDelete with
// no signer named, each before anything is written.
func (self *EvsEngine) placeDeletion(request *EvsRequest, facts *EvsRepoFacts) (*EvsRepoDeletionFacts, bool) {
	if !self.host.GatesOrClosed().Reseed() {
		return nil, true
	}
	// a window is judged only for a dated RepoDelete without now, and only by a sure clock
	if deletion := facts.Deletion; deletion != nil && deletion.DeletionId != (sidecar.Id{}) && !deletion.Restored &&
		!deletion.Now && !deletion.Time.IsZero() && !self.clockSure() {
		request.Unavailable(nil)
		return nil, false
	}
	deletion, restorable := self.reseedDeletion(facts, request.Now())
	switch {
	case deletion == nil:
		return nil, true
	case !restorable:
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING)
		return nil, false
	case deletion.SignerSidecarId == (sidecar.Id{}):
		// repo/ deleted names its RepoDelete's signer: a projection that tells none writes no guessed value
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING)
		return nil, false
	}
	return deletion, true
}

// Steps 1 and 2 for the repo the projection's facts describe: the placement this create continues on. false once it
// has answered the refusal.
func (self *EvsEngine) placeRepo(request *EvsRequest, facts *EvsRepoFacts, migration evsMigrationPlacement) (*sidecar.EvsRepoPlace, bool) {
	repoId := request.RepoId
	newClusterId := self.blobs.NewRepoClusterId()
	if _, err := self.blobs.Cluster(newClusterId); err != nil {
		// a repo already placed continues where place/ names, and a new one waits, so no place/ names this cluster; a
		// write, so no 404 a reader's request cached here refuses a creator who placed it on another process
		if held, err := self.places.ResolveCurrent(request.Ctx, repoId); err == nil {
			return self.continuePlace(request, facts, migration, held)
		}
		self.log.Warningf("[evs] place_new names cluster %s, which this process cannot reach", newClusterId)
		request.Unavailable(nil)
		return nil, false
	}
	firstCluster, err := self.blobs.FirstCluster()
	if err != nil {
		request.Unavailable(nil)
		return nil, false
	}
	place := &sidecar.EvsRepoPlace{ClusterId: newClusterId, CreatorSidecarId: request.SidecarId}
	placeBytes, err := place.Marshal()
	if err != nil {
		request.Unavailable(nil)
		return nil, false
	}
	grant, ok := self.admitCreate(request, firstCluster.ClusterId(), len(placeBytes))
	if !ok {
		return nil, false
	}
	defer grant.Close()
	barrierKey := barrierRepoKey(repoId)
	// what place/ holds after a write that did not land as this one
	continueOn := func() (*sidecar.EvsRepoPlace, bool) {
		held, err := sidecar.ReadEvsRepoPlace(request.Ctx, firstCluster, repoId)
		switch {
		case err == nil:
			return self.continuePlace(request, facts, migration, held)
		case errors.Is(err, sidecar.ErrEvsRepoPlaceInvalid):
			self.alarm("place_invalid", "repo %s: place/ holds no placement", sidecar.EvsKeyId(repoId))
		}
		request.Unavailable(nil)
		return nil, false
	}
	for writeCount := 1; ; writeCount += 1 {
		testHookBarrier(BarrierPlacePutBefore, barrierKey)
		_, err := firstCluster.PutIfNoneMatch(grant.Context(), sidecar.EvsPlaceKey(repoId), placeBytes, nil)
		testHookBarrier(BarrierPlacePutAfter, barrierKey)
		var unknown *sidecar.BlobUnknownError
		switch {
		case err == nil:
			self.places.Remember(repoId, place)
			return place, true
		case errors.Is(err, sidecar.ErrBlobPrecondition):
			return continueOn()
		case errors.As(err, &unknown):
			held, readErr := sidecar.ReadEvsRepoPlace(request.Ctx, firstCluster, repoId)
			switch {
			case readErr == nil:
				return self.continuePlace(request, facts, migration, held)
			case errors.Is(readErr, sidecar.ErrEvsRepoNotPlaced) && writeCount < self.settings.CreateWriteCount:
				// it never landed, and by the settle rule it never will: the same bytes again
				continue
			case errors.Is(readErr, sidecar.ErrEvsRepoPlaceInvalid):
				self.alarm("place_invalid", "repo %s: place/ holds no placement", sidecar.EvsKeyId(repoId))
			}
			request.Unavailable(&protocol.EvsRefusalReply{Outcome: protocol.EvsPushOutcome_EVS_PUSH_OUTCOME_UNKNOWN})
			return nil, false
		}
		request.Unavailable(nil)
		return nil, false
	}
}

// A placement is resumed by its creator. Any admin can also resume the config, the listeners repo or a Team's directory
// or record, each the network's one at its signed id, and the admin that moves a storage back any repo's, which is the one
// that left under that id.
// The saved cluster and creator stay fixed, and If-None-Match leaves racing writers one repo object.
func (self *EvsEngine) continuePlace(request *EvsRequest, facts *EvsRepoFacts, migration evsMigrationPlacement, held *sidecar.EvsRepoPlace) (*sidecar.EvsRepoPlace, bool) {
	creator := held.CreatorSidecarId == request.SidecarId
	// the route takes admin, so the guard honored it; held to it here all the same, as the rule's own condition
	singleton := (facts.Kind == protocol.RepoKind_REPO_KIND_CONFIG || facts.Kind == protocol.RepoKind_REPO_KIND_LISTENERS ||
		sidecar.EvsRepoKindTeams(facts.Kind)) && request.Rights.Has(sidecar.AclEvsAdmin)
	// what stands there still decides: only the tombstone it left, or its own arrival, takes it (createRepoObject)
	merges := len(migration.sourceGenesis) != 0
	returns := (migration.whole || migration.id != (sidecar.Id{}) && !merges) && request.Rights.Has(sidecar.AclEvsAdmin)
	if !creator && !singleton && !returns {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
		return nil, false
	}
	self.places.Remember(request.RepoId, held)
	return held, true
}

// Step 3: repo/ on the placed cluster, keying, or with deletion deleted{its id, its entry's time, its signer} (see the
// file header). The answer is the repo/ this call's own write created deleted, which leaves its 7-day start due, nil
// for a keying create and for a retry that found repo/ standing; false once it has answered the refusal.
func (self *EvsEngine) createRepoObject(request *EvsRequest, cluster sidecar.BlobCluster, facts *EvsRepoFacts, deletion *EvsRepoDeletionFacts, migration evsMigrationPlacement) (*protocol.EvsRepoObject, bool) {
	repoId := request.RepoId
	object := &protocol.EvsRepoObject{
		RepoId:    repoId.Bytes(),
		Kind:      facts.Kind,
		State:     protocol.EvsRepoState_EVS_REPO_KEYING,
		StateMs:   request.Now().UnixMilli(),
		Format:    self.settings.InstanceFormat,
		NetworkId: facts.NetworkId.Bytes(),
	}
	if facts.OwnerMemberId != (sidecar.Id{}) {
		object.OwnerMemberId = facts.OwnerMemberId.Bytes()
	}
	isMigration := migration.id != (sidecar.Id{})
	if isMigration {
		// placed arriving under the migration (§11.12's Migration's place row): every route but the migration's
		// refused until the activate row turns it active
		object.State = protocol.EvsRepoState_EVS_REPO_ARRIVING
		object.MigrationId = migration.id.Bytes()
	}
	switch {
	case migration.whole:
		// Reserve the protected state before any ordinary arrival writer can be admitted.
		object.State = protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING
	case len(migration.sourceGenesis) != 0:
		object.State = protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING
		object.MigrationSourceGenesis = migration.sourceGenesis
	}
	var created *protocol.EvsRepoObject
	if deletion != nil {
		// as DELETE writes an active repo's deleted state (decideDelete): the entry's time, which the 7-day start
		// counts from, so every retry sends the same bytes
		object.State = protocol.EvsRepoState_EVS_REPO_DELETED
		object.StateMs = deletion.Time.UnixMilli()
		object.DeletionId = deletion.DeletionId.Bytes()
		object.StateSigner = deletion.SignerSidecarId.Bytes()
		created = object
	}
	// held to repo/'s shape, a deleted one's deletion id and signer among it
	objectBytes, err := sidecar.MarshalEvsRepoObject(object)
	if err != nil {
		request.Unavailable(nil)
		return nil, false
	}
	grant, ok := self.admitCreate(request, cluster.ClusterId(), len(objectBytes))
	if !ok {
		return nil, false
	}
	defer grant.Close()
	barrierKey := barrierRepoKey(repoId)
	// refuses the create for the repo/ that stands, another repo's or one no arrival of this migration
	anotherRepo := false
	refusePlaced := func() {
		if anotherRepo {
			self.alarm("repo_mismatch", "repo %s: repo/ holds another kind, owner or network than the projection's", sidecar.EvsKeyId(repoId))
		}
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
	}
	// whether the repo/ that stands is this create's repo, so a retry answers as the first did
	sameRepo := func() (same bool, found bool, err error) {
		read, err := self.repos.ReadFresh(request.Ctx, cluster, repoId)
		switch {
		case errors.Is(err, sidecar.ErrEvsRepoNotFound):
			return false, false, nil
		case err != nil:
			return false, false, err
		}
		held := read.Object
		same = held.GetKind() == object.GetKind() && bytes.Equal(held.GetOwnerMemberId(), object.GetOwnerMemberId()) &&
			(len(held.GetNetworkId()) == 0 || bytes.Equal(held.GetNetworkId(), object.GetNetworkId()))
		anotherRepo = !same
		switch {
		case !same:
			return false, true, nil
		case len(migration.sourceGenesis) != 0:
			same, err = self.mergeArrives(request, cluster, read, migration)
			return same, true, err
		case !migration.whole && sidecar.EvsRepoWholeArrival(held.GetState()):
			return false, true, nil
		}
		// a retry of a whole one may find its own arrival already sealed
		isArrival := evsRepoArrives(held.GetState(), migration.whole)
		mayLand := false
		if isMigration && (!isArrival || !bytes.Equal(held.GetMigrationId(), object.GetMigrationId())) {
			// the same repo, but not this migration's arrival: a moved tombstone a move back up turns arriving
			// again (QD-1559), and any other state a repo the destination already holds, which the same-id rule
			// leaves to the migration engine (§11.12's same-id row), never this place row
			held, mayLand, err = self.arriveAgain(request, cluster, read, decideArriveAgain(migration.id, migration.whole, request.Now()))
			if err != nil {
				return false, true, err
			}
			same = evsRepoArrives(held.GetState(), migration.whole)
		}
		if isMigration && same {
			if err := self.awaitRemovedCopy(request, cluster, held, mayLand); err != nil {
				return false, true, err
			}
		}
		return same, true, nil
	}
	settle := func() bool {
		same, found, err := sameRepo()
		var refusal *EvsRepoRefusal
		switch {
		case errors.As(err, &refusal):
			request.RefuseRepo(refusal)
			return false
		case err != nil && errors.Is(err, sidecar.ErrEvsRepoInvalid):
			self.alarm("repo_invalid", "repo %s: repo/ breaks its shape", sidecar.EvsKeyId(repoId))
		case err != nil:
		case same:
			return true
		case found:
			refusePlaced()
			return false
		}
		request.Unavailable(nil)
		return false
	}
	for writeCount := 1; ; writeCount += 1 {
		testHookBarrier(BarrierRepoPutBefore, barrierKey)
		_, err := cluster.PutIfNoneMatch(grant.Context(), RepoKey(repoId), objectBytes, nil)
		testHookBarrier(BarrierRepoPutAfter, barrierKey)
		var unknown *sidecar.BlobUnknownError
		switch {
		case err == nil:
			self.repos.Forget(repoId)
			return created, true
		case errors.Is(err, sidecar.ErrBlobPrecondition):
			return nil, settle()
		case errors.As(err, &unknown):
			same, found, readErr := sameRepo()
			switch {
			case readErr == nil && same:
				// this write's or another create's: the reconciler queues a deleted repo's start either way
				return nil, true
			case readErr == nil && !found && writeCount < self.settings.CreateWriteCount:
				continue
			case readErr == nil && found:
				refusePlaced()
				return nil, false
			}
			request.Unavailable(&protocol.EvsRefusalReply{Outcome: protocol.EvsPushOutcome_EVS_PUSH_OUTCOME_UNKNOWN})
			return nil, false
		}
		request.Unavailable(nil)
		return nil, false
	}
}

// Turns the tombstone that read holds arriving by decide: repo/ after it, and whether a delete of the copy that moved
// away may still land then (evsRemovalMayLand), by the tombstone that the write replaced.
func (self *EvsEngine) arriveAgain(request *EvsRequest, cluster sidecar.BlobCluster, read *EvsRepoRead, decide repoDecide) (*protocol.EvsRepoObject, bool, error) {
	tombstone := read
	arrived, err := transitionRepo(request.Ctx, cluster, self.repos, request.RepoId, self.settings.RepoTransitionRetryCount,
		self.p0Class(cluster, sidecar.WriteP0KindLifecycle), func(read *EvsRepoRead) (*protocol.EvsRepoObject, error) {
			next, err := decide(read)
			if next != nil {
				tombstone = read
			}
			return next, err
		})
	if err != nil {
		return nil, false, err
	}
	return arrived.Object, evsRemovalMayLand(tombstone, request.Now()), nil
}

// Whether a delete of a repo that moved away may still land at now, after its tombstone turned arriving. The removal's
// first delete comes evsShredSettleWait after the move at the earliest. Its last one is sent before the tombstone says
// done, so none is on its way once that was written evsShredSettleWait ago: the time a delete takes to land, and as
// much again for a store's clock that is behind this one. A move that lies in the future was dated by a clock that was set
// back since, and tells nothing.
func evsRemovalMayLand(tombstone *EvsRepoRead, now time.Time) bool {
	if tombstone.Object.GetMovedFrees() == protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE && !tombstone.WrittenAt.IsZero() &&
		evsShredSettleWait <= now.Sub(tombstone.WrittenAt) {
		return false
	}
	return evsRemovalDeleteWait <= now.Sub(time.UnixMilli(tombstone.Object.GetStateMs())).Abs()
}

// Whether an arrival may take what stands of the repo as its own: nil, or BUSY with the wait. While a removal takes the
// history apart the repo does not turn arriving at all (decideArriveAgain), so what stands here is all of it, its keys
// gone or not, or nothing. A removal of the copy that moved away reads repo/ before each delete, so once repo/ is
// arriving it sends none, but one it sent before may land until evsRemovalDeleteWait after its read (shred.go). So
// until evsShredSettleWait after the arrival's start, the call that turned the tombstone arriving answers 429 where
// mayLand says that one may be on its way, and the driver, which rides out a 429, copies nothing before that; and so does
// a call that still finds an object older than the arrival. A copy whose removal ended long ago and a repo that is new
// here hold none and wait for nothing: a storage brings its repos one after another, and each wait would add to its move.
func (self *EvsEngine) awaitRemovedCopy(request *EvsRequest, cluster sidecar.BlobCluster, object *protocol.EvsRepoObject, mayLand bool) error {
	arrivedAt := time.UnixMilli(object.GetStateMs())
	wait := arrivedAt.Add(evsShredSettleWait).Sub(request.Now())
	if wait <= 0 {
		return nil
	}
	if !mayLand {
		// the store dates its objects by its own clock, and in whole seconds in some answers
		older := arrivedAt.Add(-evsShredSettleWait / 4)
		left, err := evsRepoLeft(request.Ctx, self.blobs, cluster, request.RepoId, func(info *sidecar.BlobInfo) bool {
			return info.LastModified.Before(older)
		})
		if err != nil || !left {
			return err
		}
	}
	refusal := newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_BUSY, "the copy that moved away is still being removed")
	refusal.RetryAfter = wait
	return refusal
}

// The P1 admission for one small create on clusterId, for the token's network. false once it has answered the
// budget's refusal: 429 RESOURCE_EXHAUSTED with retry_after_ms, which refuses nothing.
func (self *EvsEngine) admitCreate(request *EvsRequest, clusterId string, objectByteCount int) (sidecar.WriteGrant, bool) {
	cost, err := self.createCost(objectByteCount)
	if err != nil {
		request.Unavailable(nil)
		return nil, false
	}
	grant, err := self.budget.AdmitP1(request.Ctx, clusterId, request.Principal.NetworkId, cost)
	var refusal *sidecar.WriteRefusal
	switch {
	case err == nil:
		return grant, true
	case errors.As(err, &refusal):
		request.Refuse(&protocol.EvsRefusalReply{
			Code:         protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED,
			RetryAfterMs: refusal.RetryAfterMs(),
		})
		return nil, false
	}
	request.Unavailable(nil)
	return nil, false
}

// A fault the design says alarms: logged as an error and counted by kind, opaque ids only.
func (self *EvsEngine) alarm(kind string, format string, args ...any) {
	self.metrics.alarms.Add(1, kind)
	self.log.Errorf("[evs] alarm "+kind+": "+format, args...)
}

// The arrival state and authority bound by the destination's first placement.
type evsMigrationPlacement struct {
	id            sidecar.Id
	sourceGenesis []byte
	whole         bool
}

// What a network's newest state says of the devices whose storage is on its way to this store (sidecar.ConfigState).
type evsHostedStorageView interface {
	HostedStorageSources() []sidecar.ConfigIndexer
}

// Whether sidecarId may bring a repo of the log sourceGenesis begins here, by this network's state: only a device whose
// hosted designation stands, which an Owner signs once the person agreed to move that device's storage (owner decisions
// 1347 and 1348). A repo's admin alone may not: what arrives was judged by a log that nobody here knows.
func mergeArrivalDesignated(view sidecar.GkmAuthView, sidecarId sidecar.Id, sourceGenesis []byte, migrationId sidecar.Id) bool {
	hosted, ok := view.(evsHostedStorageView)
	return ok && len(sourceGenesis) == sha256.Size && migrationId != (sidecar.Id{}) &&
		slices.ContainsFunc(hosted.HostedStorageSources(), func(source sidecar.ConfigIndexer) bool { return source.SidecarId == sidecarId })
}

// What a network's newest state says of a device that kept a store of its own (sidecar.ConfigState).
type evsOwnStoreView interface {
	BringsOwnStore(sidecarId sidecar.Id, at time.Time) bool
}

// Whether the request's device may bring a repo of the log sourceGenesis begins here. Our store takes one by the network's
// word alone (mergeArrivalDesignated). A store that a device holds takes it from each device of the network's own that may
// administer the repo here, which the route asks (owner decision 1593): the log of a store at home has no designation and
// no entry for it. What an entry once gave over to our store goes by that entry for good, also after the log came home.
func (self *EvsEngine) mergeArrivalFrom(request *EvsRequest, view sidecar.GkmAuthView, sourceGenesis []byte, migrationId sidecar.Id) bool {
	return mergeArrivalDesignated(view, request.SidecarId, sourceGenesis, migrationId) ||
		self.mergeArrivalAtHome(request, view, sourceGenesis, migrationId)
}

// The half of mergeArrivalFrom that no entry is asked for.
func (self *EvsEngine) mergeArrivalAtHome(request *EvsRequest, view sidecar.GkmAuthView, sourceGenesis []byte, migrationId sidecar.Id) bool {
	if !self.deps.HeldByDevice || len(sourceGenesis) != sha256.Size || migrationId == (sidecar.Id{}) {
		return false
	}
	merged, ok := view.(evsHostedMergeView)
	if !ok {
		return false
	}
	if _, entered := merged.HostedStoreMergeOf([sha256.Size]byte(sourceGenesis)); entered {
		return false
	}
	devices, ok := view.(evsOwnStoreView)
	return ok && devices.BringsOwnStore(request.SidecarId, request.Now())
}

// What a network's newest state says of the stores that were given over to this one (sidecar.ConfigState).
type evsHostedMergeView interface {
	HostedStoreMergeOf(sourceGenesisSha256 [sha256.Size]byte) (sidecar.ConfigHostedMerge, bool)
}

// Whether what came to repoId under migrationId from the log sourceGenesis begins may open here as expected, by this
// network's state: only while the entry stands that gives that very store over in this very move (owner decision 1347), and
// only what the entry names (decision 1439), since readers go by it later. Until then the store at home takes writes, and
// two would. Once the entry's designation ended, what was left there is never merged. given tells the two apart: without a
// standing entry the asker waits for one, while an entry never changes what it names, so waiting for that never ends.
func mergeArrivalGivenOver(view sidecar.GkmAuthView, repoId sidecar.Id, sourceGenesis []byte, migrationId sidecar.Id, expected []byte) (given bool, named bool) {
	merged, ok := view.(evsHostedMergeView)
	if !ok || len(sourceGenesis) != sha256.Size || migrationId == (sidecar.Id{}) {
		return false, false
	}
	entry, stands := merged.HostedStoreMergeOf([sha256.Size]byte(sourceGenesis))
	if !stands || entry.EndedAt != 0 || !entry.Brings(migrationId) {
		return false, false
	}
	brought, named := entry.Repo(repoId)
	digest := sidecar.EvsMergeActivationDigest(repoId, migrationId, entry.SourceGenesisSha256, brought.RefsSha256, brought.GroupFormSha256)
	return true, named && bytes.Equal(digest[:], expected)
}

// Whether what stands of a repo is this merge's hidden copy, or turned into it: the tombstone of the copy before it, once
// nothing of that one is left.
func (self *EvsEngine) mergeArrives(request *EvsRequest, cluster sidecar.BlobCluster, read *EvsRepoRead, migration evsMigrationPlacement) (bool, error) {
	held, mayLand := read.Object, false
	if held.GetState() == protocol.EvsRepoState_EVS_REPO_MOVED {
		var err error
		held, mayLand, err = self.arriveAgain(request, cluster, read, decideMergeArriveAgain(migration, request.Now()))
		if err != nil {
			return false, err
		}
	}
	if !evsMergeArrivesUnder(held, migration) {
		return false, nil
	}
	if held.GetState() != protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING {
		return true, nil
	}
	return true, self.awaitRemovedCopy(request, cluster, held, mayLand)
}

// Holds a merge arrival's placement to mergeArrivalFrom; false once it has answered the refusal.
func (self *EvsEngine) placeMergeArrival(request *EvsRequest, migration evsMigrationPlacement) bool {
	return self.mergeArrivalStated(request, func(view sidecar.GkmAuthView) bool {
		return self.mergeArrivalFrom(request, view, migration.sourceGenesis, migration.id)
	})
}

// Whether the request comes from the device whose store the hidden copy is of: the one that placed it, while it may still
// bring it (mergeArrivalFrom). known is false once it has answered that the placement can't be read.
func (self *EvsEngine) mergeArrivalOwn(request *EvsRequest, view sidecar.GkmAuthView, arrival *protocol.EvsRepoObject) (own bool, known bool) {
	migrationId, valid := arrivalMigrationId(arrival)
	if !valid || !self.mergeArrivalFrom(request, view, arrival.GetMigrationSourceGenesis(), migrationId) {
		return false, true
	}
	place, err := self.places.ResolveCurrent(request.Ctx, request.RepoId)
	if err != nil {
		request.Unavailable(nil)
		return false, false
	}
	return place.CreatorSidecarId == request.SidecarId, true
}

// What a network's newest state says of its Owners' devices (sidecar.ConfigState).
type evsOwnersDeviceView interface {
	OwnersOwnDevice(sidecarId sidecar.Id, at time.Time) bool
}

// Whether the network's newest state says of a merge arrival what stated asks; false once it has answered the refusal.
func (self *EvsEngine) mergeArrivalStated(request *EvsRequest, stated func(view sidecar.GkmAuthView) bool) bool {
	if self.deps.GateViews == nil {
		request.Unavailable(nil)
		return false
	}
	view, answer := self.deps.GateViews.View(networkIdOf(request.Principal))
	if answer != EvsAuthAllowed || view == nil {
		request.Unavailable(nil)
		return false
	}
	if !stated(view) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING)
		return false
	}
	return true
}

// Ordinary placement takes a hex id. Hidden arrivals use merge-<id> or whole-<id>, which earlier servers refuse
// before placing anything. Only a cross-log placement names a source Genesis.
func placeMigration(request *EvsRequest) (evsMigrationPlacement, bool) {
	query := request.Http.URL.Query()
	values, present := query["migration"]
	genesis, hasGenesis := query["source_genesis"]
	if !present && !hasGenesis {
		return evsMigrationPlacement{}, true
	}
	refuse := func() (evsMigrationPlacement, bool) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return evsMigrationPlacement{}, false
	}
	if len(values) != 1 {
		return refuse()
	}
	idText, merge := strings.CutPrefix(values[0], "merge-")
	idText, whole := strings.CutPrefix(idText, "whole-")
	id, err := sidecar.ParseId(idText)
	if err != nil || id == (sidecar.Id{}) || merge != hasGenesis || merge && (whole || len(genesis) != 1) {
		return refuse()
	}
	placement := evsMigrationPlacement{id: id, whole: whole}
	if merge {
		placement.sourceGenesis, err = hex.DecodeString(genesis[0])
		if err != nil || len(placement.sourceGenesis) != sha256.Size {
			return refuse()
		}
	}
	return placement, true
}
