package evsservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"net/http"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

const (
	evsMergeExpectTemplate     = "PUT /evs/v1/repos/{repo_id}/activate/migration"
	evsMergeActivateTemplate   = "POST /evs/v1/repos/{repo_id}/activate/migration"
	evsMergeActivationTemplate = "GET /evs/v1/repos/{repo_id}/activate/migration"
)

// Reads the mover's immutable expectation and the destination's fresh repo state.
func (self *EvsEngine) mergeActivationRequest(request *EvsRequest) (*protocol.EvsRepoObject, sidecar.Id, []byte) {
	query := request.Http.URL.Query()
	migration, err := parseEvsHexId(query.Get("migration"))
	if request.Http.Method == http.MethodPost && query.Get("expect") == sidecar.EvsMergeActivationHeld && len(query["expect"]) == 1 {
		if err != nil || migration == (sidecar.Id{}) || len(query["migration"]) != 1 {
			request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
			return nil, sidecar.Id{}, nil
		}
		return self.heldMergeActivation(request, migration)
	}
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

// The arrival that the merge moveId brought, and the expectation held for it: what an Owner's device opens by that made no
// copy itself, or has lost its record. Nil once it has answered a refusal, BASE_STALE for a copy that nobody vouched for as
// whole.
func (self *EvsEngine) heldMergeActivation(request *EvsRequest, moveId sidecar.Id) (*protocol.EvsRepoObject, sidecar.Id, []byte) {
	if !self.mergeArrivalStated(request, func(view sidecar.GkmAuthView) bool { return true }) {
		return nil, sidecar.Id{}, nil
	}
	view, _ := self.deps.GateViews.View(networkIdOf(request.Principal))
	if owners, ok := view.(evsOwnersDeviceView); !ok || !owners.OwnersOwnDevice(request.SidecarId, request.Now()) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		return nil, sidecar.Id{}, nil
	}
	read, err := self.repos.ReadFresh(request.Ctx, request.Cluster, request.RepoId)
	if !self.answerTransition(request, err) {
		return nil, sidecar.Id{}, nil
	}
	repo := read.Object
	arrivalId, expected, held := sidecar.EvsMergeExpectationOf(repo)
	if !held && sidecar.EvsRepoMergeArrival(repo.GetState()) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
		return nil, sidecar.Id{}, nil
	}
	if !held || !(sidecar.ConfigHostedMerge{MigrationId: moveId}).Brings(arrivalId) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
		return nil, sidecar.Id{}, nil
	}
	return repo, arrivalId, expected
}

// PUT: takes from the copy's own device the digest of what it closed at home, and holds it. evs checks the copy against
// it here first, so that nothing is given over that wouldn't open. No entry is asked for: this comes before it.
func (self *EvsEngine) serveExpectMergeActivation(request *EvsRequest) {
	arrival, migration, expected := self.mergeActivationRequest(request)
	if arrival == nil {
		return
	}
	if arrival.GetState() == protocol.EvsRepoState_EVS_REPO_ACTIVE {
		self.replyActiveMerge(request, arrival, migration, expected)
		return
	}
	if !sidecar.EvsRepoMergeArrival(arrival.GetState()) || !bytes.Equal(arrival.GetMigrationId(), migration.Bytes()) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
		return
	}
	own, known := false, true
	if !self.mergeArrivalStated(request, func(view sidecar.GkmAuthView) bool {
		own, known = self.mergeArrivalOwn(request, view, arrival)
		return true
	}) || !known {
		return
	}
	if !own {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		return
	}
	if !self.finishMergeWitnessUpdate(request, arrival) || self.verifyMergeActivation(request, arrival, expected, false) == nil {
		return
	}
	grant, ok := self.admitOne(request, WriteOperationOverwrite, sidecar.EvsRepoObjectMaxByteCount)
	if !ok {
		return
	}
	defer grant.Close()
	expectation := append(migration.Bytes(), expected...)
	_, err := transitionRepo(grant.Context(), request.Cluster, self.repos, request.RepoId, self.settings.RepoTransitionRetryCount,
		func(ctx context.Context, objectByteCount int) context.Context { return ctx }, func(read *EvsRepoRead) (*protocol.EvsRepoObject, error) {
			held := read.Object
			switch {
			case !sameMergeArrival(held, arrival):
				return nil, repoStateRefusal(held)
			case bytes.Equal(held.GetMigrationActivationReceipt(), expectation):
				return nil, nil
			case held.GetState() != protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING:
				return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE, "the copy is being opened by another expectation")
			}
			next := cloneEvsRepoObject(held)
			next.MigrationActivationReceipt = expectation
			return next, nil
		})
	if self.answerTransition(request, err) {
		request.Reply(nil)
	}
}

// Whether expected is the digest that the copy's own device filed. Another one is of a copy that isn't whole, or of one
// that was filed anew since.
func heldMergeExpectation(arrival *protocol.EvsRepoObject, expected []byte) bool {
	_, held, ok := sidecar.EvsMergeExpectationOf(arrival)
	return ok && bytes.Equal(held, expected)
}

// Reports whether the active destination carries the exact receipt, immediately before the mover frees its source.
func (self *EvsEngine) serveCheckMergeActivation(request *EvsRequest) {
	repo, migration, expected := self.mergeActivationRequest(request)
	if repo != nil {
		self.replyActiveMerge(request, repo, migration, expected)
	}
}

// Matches a request to the receipt that was published by the same repo-state CAS.
func sameMergeActivation(repo *protocol.EvsRepoObject, migration []byte, expected []byte) bool {
	receipt := repo.GetMigrationActivationReceipt()
	return repo.GetState() == protocol.EvsRepoState_EVS_REPO_ACTIVE && len(receipt) == sidecar.EvsMergeActivationReceiptByteCount &&
		bytes.Equal(receipt[:len(sidecar.Id{})], migration) && bytes.Equal(receipt[len(sidecar.Id{}):len(sidecar.Id{})+sha256.Size], expected)
}

// An arrival first checks that it has boundaries and GKM. It then closes to replay by a repo/ CAS. Every replay
// capable of issuing a head CAS registered a head before that close, so sweeping and fencing those heads settles
// every replay that read the old repo/ state. The mover must expect the exact set of boundaries and carried group. None of
// it begins before the network's log says that the other log's store was given over (mergeArrivalGivenOver), and the copy
// opens only as what its own device filed before that, whoever asks. A copy that the standing entry names otherwise, or not
// at all, is BASE_STALE as one that isn't whole: STATEMENT_MISSING would have its asker wait for an entry that stands.
// No entry ever gives a store over to one that a device holds for its own network (section 7.9's merge row). There the
// device that brought the copy opens it, and nobody else: it closed the repo where it came from before it asked.
func (self *EvsEngine) serveActivateMerge(request *EvsRequest) {
	arrival, migration, expected := self.mergeActivationRequest(request)
	if arrival == nil {
		return
	}
	if arrival.GetState() == protocol.EvsRepoState_EVS_REPO_ACTIVE {
		self.replyActiveMerge(request, arrival, migration, expected)
		return
	}
	if !sidecar.EvsRepoMergeArrival(arrival.GetState()) || !bytes.Equal(arrival.GetMigrationId(), migration.Bytes()) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
		return
	}
	named, own, known := false, true, true
	if !self.mergeArrivalStated(request, func(view sidecar.GkmAuthView) (given bool) {
		if self.settings.LocalStoreRoutes && request.Http.URL.Query().Get("expect") != sidecar.EvsMergeActivationHeld {
			own, known = self.mergeArrivalOwn(request, view, arrival)
			named = own
			return true
		}
		given, named = mergeArrivalGivenOver(view, request.RepoId, arrival.GetMigrationSourceGenesis(), migration, expected)
		return given
	}) || !known {
		return
	}
	if !own {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		return
	}
	if !named || !heldMergeExpectation(arrival, expected) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
		return
	}
	if !self.finishMergeWitnessUpdate(request, arrival) {
		return
	}
	if arrival.GetState() == protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING {
		if self.verifyMergeActivation(request, arrival, expected, false) == nil {
			return
		}
		arrival = self.advanceMergeArrival(request, arrival, expected, nil)
		if arrival == nil {
			return
		}
		if arrival.GetState() == protocol.EvsRepoState_EVS_REPO_ACTIVE {
			self.replyActiveMerge(request, arrival, migration, expected)
			return
		}
	}
	proof := self.verifyMergeActivation(request, arrival, expected, true)
	if proof != nil {
		active := self.advanceMergeArrival(request, arrival, expected, proof)
		if active != nil {
			self.replyActiveMerge(request, active, migration, expected)
		}
	}
}

// The retained proof that can be checked again while the destination remains active.
type mergeActivationProof struct {
	floor     uint64
	groupForm [sha256.Size]byte
	witnesses [sha256.Size]byte
}

// Advances exactly this arrival. A concurrent publication must carry the same receipt.
func (self *EvsEngine) advanceMergeArrival(request *EvsRequest, arrival *protocol.EvsRepoObject, expected []byte, proof *mergeActivationProof) *protocol.EvsRepoObject {
	to := protocol.EvsRepoState_EVS_REPO_MERGE_SEALED
	if proof != nil {
		to = protocol.EvsRepoState_EVS_REPO_ACTIVE
	}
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
			if !heldMergeExpectation(held, expected) {
				return nil, newEvsRepoRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE, "the copy's expectation was filed anew")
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
			if proof != nil {
				next.MigrationId = nil
				next.MigrationSourceGenesis = nil
				next.MovedGkmFloor = proof.floor
				receipt := append(bytes.Clone(held.GetMigrationId()), expected...)
				receipt = append(receipt, held.GetMigrationSourceGenesis()...)
				receipt = append(receipt, proof.groupForm[:]...)
				next.MigrationActivationReceipt = append(receipt, proof.witnesses[:]...)
			}
			return next, nil
		})
	if !self.answerTransition(request, err) {
		return nil
	}
	return read.Object
}

// Reconstructs the expectation from the verified group and the current full head inventory.
func (self *EvsEngine) verifyMergeActivation(request *EvsRequest, arrival *protocol.EvsRepoObject, expected []byte, fence bool) *mergeActivationProof {
	floor, group, err := self.mergeGkmFloor(request, arrival)
	if !self.answerTransition(request, err) {
		return nil
	}
	if floor == 0 {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY)
		return nil
	}
	heads := &mergeHeadsFold{refs: sidecar.NewEvsMigrationRefsFold(request.RepoId), witnesses: newMergeWitnessFold(request.RepoId)}
	if !self.verifyMergeHeads(request, arrival, heads, fence) {
		return nil
	}
	refs := heads.refs.Digest()
	digest := sidecar.EvsMergeActivationDigest(request.RepoId, sidecar.Id(arrival.GetMigrationId()),
		[sha256.Size]byte(arrival.GetMigrationSourceGenesis()), refs, group)
	if !bytes.Equal(digest[:], expected) || !heads.proven(refs) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
		return nil
	}
	return &mergeActivationProof{floor: floor, groupForm: group, witnesses: [sha256.Size]byte(heads.witnesses.Sum(nil))}
}

// What verifyMergeHeads reads of a copy: its refs, their signed boundaries, and the roots that the boundaries' proofs reach.
type mergeHeadsFold struct {
	refs      *sidecar.EvsMigrationRefsFold
	witnesses hash.Hash
	// the first boundary's root, and whether another's differs or one has no proof
	root     [sha256.Size]byte
	count    int
	unproven bool
}

func (self *mergeHeadsFold) add(refId sidecar.Id, boundary *sidecar.EvsMovedBoundary) {
	root, err := boundary.RefsRoot()
	if self.count == 0 {
		self.root = root
	}
	self.count += 1
	self.unproven = self.unproven || err != nil || root != self.root
	self.refs.Add(refId, boundary.Version, boundary.Chain)
	addMergeWitness(self.witnesses, refId, boundary.Signed)
}

// Whether every boundary proves itself one of the refs. A copy with one that doesn't would open, and be unreadable once the
// log no longer keeps the move's pins or its device is gone.
func (self *mergeHeadsFold) proven(refs [sha256.Size]byte) bool {
	return self.count == 0 || !self.unproven && self.root == refs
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
	if errors.Is(err, sidecar.ErrGkmAuthAhead) {
		// evs's own log is behind the signer's: asked again shortly
		return 0, [sha256.Size]byte{}, err
	}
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
func (self *EvsEngine) verifyMergeHeads(request *EvsRequest, arrival *protocol.EvsRepoObject, heads *mergeHeadsFold, fence bool) bool {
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
			if head.Version() == 0 {
				continue
			}
			boundary := self.checkMergeBoundary(request, view, arrival, refId, head)
			if boundary == nil || fence && !self.completeFencedMigrationPathMaps(request, view, arrival, refId, head) {
				return false
			}
			heads.add(refId, boundary)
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

// Checks that the boundary belongs to this move and covers the current head exactly. Nil once it has answered a refusal.
func (self *EvsEngine) checkMergeBoundary(request *EvsRequest, view sidecar.GkmAuthView, arrival *protocol.EvsRepoObject, refId sidecar.Id, head *EvsStoredHead) *sidecar.EvsMovedBoundary {
	object, err := request.Cluster.Get(request.Ctx, ReseedKey(request.RepoId, refId))
	switch {
	case errors.Is(err, sidecar.ErrBlobNotFound):
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING)
		return nil
	case err != nil:
		request.Unavailable(nil)
		return nil
	}
	raw, err := readAllLimited(object, int64(self.settings.ReseedStatementMaxByteCount))
	object.Body.Close()
	if err != nil {
		request.Unavailable(nil)
		return nil
	}
	boundary, err := sidecar.VerifyEvsMoved(view, raw, request.RepoId, refId)
	if errors.Is(err, sidecar.ErrGkmAuthAhead) {
		// a block that stands behind the one that took it: asked again shortly
		request.Unavailable(nil)
		return nil
	}
	if err != nil || !bytes.Equal(boundary.MigrationId.Bytes(), arrival.GetMigrationId()) ||
		!bytes.Equal(boundary.SourceGenesisSha256, arrival.GetMigrationSourceGenesis()) ||
		boundary.Version != head.Version() || !bytes.Equal(boundary.Chain[:], head.Head.GetChain()) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
		return nil
	}
	return boundary
}
