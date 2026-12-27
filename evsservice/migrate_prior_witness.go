package evsservice

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A ref's former signed marker, carried unchanged by a whole move. Only EvsMoved waives source authorization pins.
type migrationPriorWitness struct {
	refId   sidecar.Id
	version uint64
	chain   [32]byte
	signed  []byte
	moved   bool
}

func priorMigrationWitnessPrefix(repoId sidecar.Id, arrival *protocol.EvsRepoObject) string {
	return migrationPathMapRoot(repoId, arrival) + "witness/"
}

// A moved witness must verify at its own destination pin on the continuing log, and once a base has passed that pin by
// the signer's standing now or by the log's merge entry, as every reader takes it. Legacy reseed markers lack that pin
// and retain the ordinary recovery verifier's current-authority checks.
func (self *EvsEngine) migrationPriorWitness(view sidecar.GkmAuthView, repoId sidecar.Id, arrival *protocol.EvsRepoObject, raw []byte) (*migrationPriorWitness, error) {
	if sidecar.EvsSignedIsMoved(raw) {
		boundary, err := sidecar.VerifyEvsMovedInRepo(view, raw, repoId)
		if err != nil {
			return nil, err
		}
		if boundary.Auth == nil || bytes.Equal(boundary.MigrationId.Bytes(), arrival.GetMigrationId()) {
			return nil, sidecar.ErrEvsStatementRefused
		}
		return &migrationPriorWitness{
			refId: boundary.RefId, version: boundary.Version, chain: boundary.Chain, signed: raw, moved: true,
		}, nil
	}
	statement, err := sidecar.ParseEvsReseedStatement(raw, self.settings.ReseedStatementMaxByteCount)
	if err != nil {
		return nil, err
	}
	if statement.RepoId != repoId || !sidecar.EvsRepoAdminOnce(view, repoId, statement.SignerSidecarId) {
		return nil, sidecar.ErrEvsStatementRefused
	}
	if err := statement.Verify(view.IdentityKey(statement.SignerSidecarId)); err != nil {
		return nil, err
	}
	return &migrationPriorWitness{
		refId: statement.RefId, version: statement.Version, chain: statement.Chain, signed: raw,
	}, nil
}

// Records a witness privately before copying its history, or counts it as arrived after its original chain verifies.
func (self *EvsEngine) servePriorMigrationWitness(request *EvsRequest, arrival *protocol.EvsRepoObject, raw []byte, phase string) {
	if !sidecar.EvsRepoWholeArrival(arrival.GetState()) ||
		(phase != "stage" && phase != "verify") || len(raw) == 0 || self.settings.ReseedStatementMaxByteCount < len(raw) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	view, ok := self.priorWitnessView(request)
	if !ok {
		return
	}
	witness, err := self.migrationPriorWitness(view, request.RepoId, arrival, raw)
	if errors.Is(err, sidecar.ErrGkmAuthAhead) {
		// the log that came along is not all here yet: a refusal would end the whole move
		request.Unavailable(nil)
		return
	}
	if err != nil {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	request.Note("migrate_prior_witness")
	request.NoteRefIds(witness.refId)
	arrival, ok = self.finishWholeWitnessRegistration(request, arrival)
	if !ok {
		return
	}
	staged, err := self.readPriorMigrationWitness(request, view, arrival, witness.refId)
	if !self.answerTransition(request, err) {
		return
	}
	if staged != nil && !bytes.Equal(staged.signed, witness.signed) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
		return
	}
	if phase == "stage" && staged == nil {
		if !self.registerWholeWitness(request, arrival, witness) {
			return
		}
	}
	if phase == "verify" {
		if staged == nil {
			request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING)
			return
		}
		head, ok := self.mergeBoundaryHead(request, witness.refId, false)
		if !ok || !self.completePriorMigrationWitness(request, head, witness, true) {
			return
		}
	}
	request.Reply(&protocol.EvsPushReply{Version: witness.version})
}

// The candidate stays private until the repo CAS registers its exact ref and bytes. A late upload that loses
// that CAS cannot introduce a witness into the sealed intake.
func (self *EvsEngine) registerWholeWitness(request *EvsRequest, arrival *protocol.EvsRepoObject, witness *migrationPriorWitness) bool {
	if arrival.GetState() != protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING {
		request.RefuseRepo(repoStateRefusal(arrival))
		return false
	}
	if !self.registerMergeHead(request, witness.refId) {
		return false
	}
	sum := sha256.Sum256(witness.signed)
	update := append(witness.refId.Bytes(), sum[:]...)
	key := migrationPathMapRoot(request.RepoId, arrival) + "offered/" + hex.EncodeToString(update)
	if err := self.recordVerifiedMigrationPathMap(request, request.Cluster, key, witness.signed); err != nil {
		return migrationPathMapWriteFailed(request, err)
	}
	registered, ok := self.changeWholeArrival(request, arrival, false, func(current *protocol.EvsRepoObject) (*protocol.EvsRepoObject, error) {
		if current.GetState() != protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING {
			return nil, repoStateRefusal(current)
		}
		if len(current.GetMigrationWitnessUpdate()) != 0 {
			return nil, ErrEvsRepoBusy
		}
		next := cloneEvsRepoObject(current)
		next.MigrationWitnessRevision++
		next.MigrationWitnessUpdate = update
		return next, nil
	})
	if !ok {
		return false
	}
	testHookBarrier(BarrierWholeWitnessRegistered, barrierRepoKey(request.RepoId))
	_, ok = self.finishWholeWitnessRegistration(request, registered)
	return ok
}

// Finishes the registered immutable write, including after the mover or an earlier helper stopped. A delayed
// helper can only offer the same bytes to the same key and cannot settle a later registration.
func (self *EvsEngine) finishWholeWitnessRegistration(request *EvsRequest, arrival *protocol.EvsRepoObject) (*protocol.EvsRepoObject, bool) {
	update := arrival.GetMigrationWitnessUpdate()
	if len(update) == 0 {
		return arrival, true
	}
	refId := sidecar.Id(update[:len(sidecar.Id{})])
	key := migrationPathMapRoot(request.RepoId, arrival) + "offered/" + hex.EncodeToString(update)
	object, err := request.Cluster.Get(request.Ctx, key)
	if !self.answerTransition(request, err) {
		return nil, false
	}
	raw, err := readAllLimited(object, int64(self.settings.ReseedStatementMaxByteCount))
	object.Body.Close()
	if err != nil {
		request.Unavailable(nil)
		return nil, false
	}
	sum := sha256.Sum256(raw)
	if !bytes.Equal(sum[:], update[len(sidecar.Id{}):]) {
		request.Unavailable(nil)
		return nil, false
	}
	key = priorMigrationWitnessPrefix(request.RepoId, arrival) + sidecar.EvsKeyId(refId)
	err = self.recordVerifiedMigrationPathMap(request, request.Cluster, key, raw)
	if err != nil && !errors.Is(err, sidecar.ErrBlobImmutableMismatch) {
		return nil, migrationPathMapWriteFailed(request, err)
	}
	settled, ok := self.changeWholeArrival(request, arrival, false, func(current *protocol.EvsRepoObject) (*protocol.EvsRepoObject, error) {
		if current.GetMigrationWitnessRevision() != arrival.GetMigrationWitnessRevision() ||
			!bytes.Equal(current.GetMigrationWitnessUpdate(), update) {
			return nil, nil
		}
		next := cloneEvsRepoObject(current)
		next.MigrationWitnessUpdate = nil
		return next, nil
	})
	if ok && err != nil {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
		return nil, false
	}
	return settled, ok
}

func (self *EvsEngine) priorWitnessView(request *EvsRequest) (sidecar.GkmAuthView, bool) {
	if self.deps.GateViews != nil {
		view, answer := self.deps.GateViews.View(networkIdOf(request.Principal))
		if answer == EvsAuthAllowed && view != nil {
			return view, true
		}
	}
	request.Unavailable(nil)
	return nil, false
}

func (self *EvsEngine) readPriorMigrationWitness(request *EvsRequest, view sidecar.GkmAuthView, arrival *protocol.EvsRepoObject, refId sidecar.Id) (*migrationPriorWitness, error) {
	key := priorMigrationWitnessPrefix(request.RepoId, arrival) + sidecar.EvsKeyId(refId)
	object, err := request.Cluster.Get(request.Ctx, key)
	if errors.Is(err, sidecar.ErrBlobNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer object.Body.Close()
	raw, err := readAllLimited(object, int64(self.settings.ReseedStatementMaxByteCount))
	if err != nil {
		return nil, err
	}
	witness, err := self.migrationPriorWitness(view, request.RepoId, arrival, raw)
	if errors.Is(err, sidecar.ErrGkmAuthAhead) {
		// a block that stands behind the one that staged it: a wait, and no damaged object to raise an alarm for
		return nil, err
	}
	if err != nil || witness.refId != refId {
		return nil, fmt.Errorf("%w: invalid prior migration witness", sidecar.ErrEvsRepoInvalid)
	}
	return witness, nil
}

// A replay positions itself on the previously witnessed ref. The commit path checks this position at its fresh
// head, including after a CAS retry, so permission for a copied source statement cannot reach the new tail.
func (self *EvsEngine) priorMigrationReplay(request *EvsRequest, view sidecar.GkmAuthView, arrival *protocol.EvsRepoObject, refId sidecar.Id) (*migrationPriorWitness, uint64, bool) {
	query := request.Http.URL.Query()
	values := query["prior_version"]
	if len(values) == 0 {
		return nil, 0, true
	}
	version, err := strconv.ParseUint(query.Get("prior_version"), 10, 64)
	if err != nil || len(values) != 1 || version == 0 || arrival.GetState() != protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING ||
		!query.Has("migration") {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return nil, 0, false
	}
	witness, err := self.readPriorMigrationWitness(request, view, arrival, refId)
	if !self.answerTransition(request, err) {
		return nil, 0, false
	}
	if witness == nil || !witness.moved {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING)
		return nil, 0, false
	}
	return witness, version, true
}

// Verifies each witness before closing the intake, and again after fencing its head. The canonical marker is
// installed only over an established matching history. It remains the original signer's exact bytes.
func (self *EvsEngine) checkPriorMigrationWitnesses(request *EvsRequest, arrival *protocol.EvsRepoObject, fence bool) bool {
	prefix := priorMigrationWitnessPrefix(request.RepoId, arrival)
	for after := ""; ; {
		infos, more, err := request.Cluster.List(request.Ctx, prefix, after, self.settings.ObjectListPageCount)
		if err != nil || (more && len(infos) == 0) {
			request.Unavailable(nil)
			return false
		}
		if len(infos) == 0 {
			return true
		}
		view, ok := self.priorWitnessView(request)
		if !ok {
			return false
		}
		for _, info := range infos {
			refId, err := parseEvsHexId(strings.TrimPrefix(info.Key, prefix))
			if err != nil || !strings.HasPrefix(info.Key, prefix) || info.Key <= after {
				request.Unavailable(nil)
				return false
			}
			after = info.Key
			witness, err := self.readPriorMigrationWitness(request, view, arrival, refId)
			if !self.answerTransition(request, err) {
				return false
			}
			if witness == nil {
				request.Unavailable(nil)
				return false
			}
			head, ok := self.mergeBoundaryHead(request, refId, fence)
			if !ok || !self.completePriorMigrationWitness(request, head, witness, fence) {
				return false
			}
		}
		if !more {
			return true
		}
	}
}

func (self *EvsEngine) completePriorMigrationWitness(request *EvsRequest, head *EvsStoredHead, witness *migrationPriorWitness, publish bool) bool {
	chain, err := self.migrationWitnessChain(request, head, witness.refId, witness.version)
	if !self.answerTransition(request, err) {
		return false
	}
	if chain == nil || *chain != witness.chain {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
		return false
	}
	if publish {
		err := self.recordVerifiedMigrationPathMap(request, request.Cluster, ReseedKey(request.RepoId, witness.refId), witness.signed)
		if errors.Is(err, sidecar.ErrBlobImmutableMismatch) {
			request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
			return false
		}
		if err != nil {
			return migrationPathMapWriteFailed(request, err)
		}
	}
	return true
}

// The chain at the prior boundary, even when later same-log commits have moved it below the head window.
func (self *EvsEngine) migrationWitnessChain(request *EvsRequest, head *EvsStoredHead, refId sidecar.Id, version uint64) (*[32]byte, error) {
	if head.Version() < version {
		return nil, nil
	}
	if version == 0 {
		start := sidecar.EvsChainStart(request.RepoId, refId)
		return &start, nil
	}
	if head.Version() == version {
		chain, err := sidecar.EvsChainFromBytes(head.Head.GetChain())
		return &chain, err
	}
	windowFirst := EvsHeadWindowFirstVersion(head.Head)
	if windowFirst <= version+1 {
		settings := *self.settings
		settings.RecordCacheByteCount, settings.ChangedPathsCacheByteCount = 0, 0
		cache := NewRecordCache(&settings)
		chain, err := sidecar.EvsChainFromBytes(head.Head.GetWindowBaseChain())
		if err != nil {
			return nil, err
		}
		window, err := EvsHeadWindow(head.Head)
		if err != nil {
			return nil, err
		}
		for v := windowFirst; v <= version; v++ {
			entry := window[v-windowFirst]
			record, err := ReadRecordLocated(request.Ctx, cache, self.locator, request.Cluster, request.RepoId, refId, entry.Place)
			if err != nil {
				return nil, err
			}
			statement, err := EvsBatchRecordStatement(record)
			if err != nil || !entry.Names(sidecar.Id(statement.Push.GetPushId()), statement.Sha256) {
				return nil, ErrEvsStatementMismatch
			}
			chain = sidecar.EvsChainNext(chain, entry.PushId, statement.Sha256)
		}
		return &chain, nil
	}
	cache := NewLogPageCache(&EvsSettings{})
	readPage := func(page uint64) (*LogPage, error) {
		parsed, err := ReadLogPage(request.Ctx, cache, request.Cluster, request.RepoId, refId, page)
		if !errors.Is(err, ErrEvsRecordEvacuated) {
			return parsed, err
		}
		raw, err := self.locator.ReadLogPage(request.Ctx, request.Cluster, request.RepoId, refId, page)
		if err != nil {
			return nil, err
		}
		return ParseLogPage(request.RepoId, refId, page, raw)
	}
	page, err := readPage(EvsLogPageOf(version))
	if err != nil {
		return nil, err
	}
	chain := page.FirstChain
	first, _ := EvsLogPageVersions(page.Page)
	for v := first; v <= version; v++ {
		entry, statement, ok := page.At(v)
		if !ok {
			return nil, ErrEvsLogPageInvalid
		}
		chain = sidecar.EvsChainNext(chain, entry.PushId, sha256.Sum256(statement))
	}
	// A complete page is individually well formed even if it came from another ref history. Connect the
	// page containing the witness to the current head's window before trusting the historical C_v.
	through := page.LastChain
	for number := page.Page + 1; number < EvsLogPageOf(windowFirst); number++ {
		next, err := readPage(number)
		if err != nil {
			return nil, err
		}
		if next.FirstChain != through {
			return nil, ErrEvsLogPageInvalid
		}
		through = next.LastChain
	}
	if !bytes.Equal(through[:], head.Head.GetWindowBaseChain()) {
		return nil, ErrEvsLogPageInvalid
	}
	return &chain, nil
}
