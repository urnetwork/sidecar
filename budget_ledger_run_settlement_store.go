//go:build !ios_extension && !sidecar_http && !js

// A private settlement store for an independently anchored fixture authority. It keeps an exact V2
// admission snapshot and ordered verified settlement evidence in the same sealed ledger file.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sync"
)

// The private replay format. Present V3 files refuse under earlier ledger owners.
const budgetLedgerSettlementVersion = 3

// The authority, history, or current published snapshot does not match this operation.
var errBudgetRunSettlementFrontier = errors.New("compute budget settlement frontier does not match")

// The fixture owner's independent format, generation, V2 bytes and original bindings.
type budgetRunSettlementFloor struct {
	owner        budgetLedgerRunOwner
	genesisId    Id
	baselineHash string
	bindingsHash string
}

// Stable batch identity and its full chained content commitment.
type budgetRunSettlementHead struct {
	id       Id
	sequence uint64
	hash     string
}

// Only explicit fixture proof bytes. The opener must verify again against the independent authority.
type budgetRunSettlementEnvelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// The original receipt and its complete independently pinned operation binding.
type budgetRunSettlementStoredBinding struct {
	AuthorityId Id                     `json:"authority_id"`
	OperationId Id                     `json:"operation_id"`
	Receipt     budgetLedgerRunReceipt `json:"receipt"`
}

// One admitted observation step. The material and grouping are immutable after issuance.
type budgetRunSettlementBatch struct {
	Id       Id                            `json:"id"`
	Sequence uint64                        `json:"sequence"`
	Previous string                        `json:"previous"`
	Evidence []budgetRunSettlementEnvelope `json:"evidence"`
}

// V3 keeps exact V2 writer bytes and verified ordered history. Derived rows are reconstructed.
type budgetRunSettlementFile struct {
	Version   int                                `json:"version"`
	GenesisId Id                                 `json:"genesis_id"`
	Baseline  json.RawMessage                    `json:"baseline_v2"`
	Bindings  []budgetRunSettlementStoredBinding `json:"bindings"`
	Batches   []budgetRunSettlementBatch         `json:"batches"`
}

// An independently issued identity and its original request commitment for exact retries.
type budgetRunSettlementIssue struct {
	head        budgetRunSettlementHead
	previous    budgetRunSettlementHead
	requestHash string
}

// The exact independent authority view used across a read or commit. Pending holds the immutable
// canonical batch encoding until acknowledgment, and must match the issued head.
type budgetRunSettlementFrontier struct {
	floor        budgetRunSettlementFloor
	active       bool
	issued       budgetRunSettlementHead
	acknowledged budgetRunSettlementHead
	pending      string
}

// The retained synthetic authority. Tests pin its floor and proof verifier. The writer lock owns
// the installed ledger and precedes both predecessor and authority state locks. The state lock
// guards the independently advancing frontier and is never held across storage or verification.
type budgetRunSettlementAuthority struct {
	writerLock sync.Mutex
	writer     *budgetRunSettlementStore

	stateLock sync.Mutex
	budgetRunSettlementFrontier
	verify          func(budgetRunSettlementEnvelope) (budgetRunSettlementVerifiedFact, error)
	boundSubjects   map[budgetRunSettlementKey]budgetRunSettlementSubject
	issues          map[Id]budgetRunSettlementIssue
	observed        map[budgetRunSettlementVerifiedFact]bool
	pendingObserved map[budgetRunSettlementVerifiedFact]bool
}

// The current monotone authority state. Issued batch bytes are privately owned and immutable.
func (self *budgetRunSettlementAuthority) frontier() budgetRunSettlementFrontier {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.budgetRunSettlementFrontier
}

// Decodes an independently owned copy of the exact issued batch.
func (self budgetRunSettlementFrontier) pendingBatch() (budgetRunSettlementBatch, error) {
	var batch budgetRunSettlementBatch
	if self.pending == "" || json.Unmarshal([]byte(self.pending), &batch) != nil {
		return batch, errBudgetRunSettlementFrontier
	}
	return batch, nil
}

// Hashes immutable bytes or canonical Go encoding for this private format.
func budgetRunSettlementBytesHash(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

// Marshals a checked successor and identifies it by its complete canonical encoding.
func (self budgetRunSettlementBatch) encode() (budgetRunSettlementHead, []byte, error) {
	data, err := json.Marshal(self)
	if err != nil {
		return budgetRunSettlementHead{}, nil, err
	}
	return budgetRunSettlementHead{id: self.Id, sequence: self.Sequence, hash: budgetRunSettlementBytesHash(data)}, data, nil
}

// Constructs the exact genesis commitment from the frozen V2 bytes and binding table.
func (self budgetRunSettlementFile) genesis() (budgetRunSettlementHead, error) {
	self.Batches = []budgetRunSettlementBatch{}
	data, err := json.Marshal(self)
	if err != nil {
		return budgetRunSettlementHead{}, err
	}
	return budgetRunSettlementHead{id: self.GenesisId, hash: budgetRunSettlementBytesHash(data)}, nil
}

// Issues one synthetic batch. Novel facts are checked against the frozen bindings before issuance.
// An issued ID accepts only its exact request. Semantic duplicates can refer to a pending batch.
func (self *budgetRunSettlementAuthority) issue(id Id, previous budgetRunSettlementHead, evidence []budgetRunSettlementEnvelope) (budgetRunSettlementHead, error) {
	empty := budgetRunSettlementHead{}
	if id == (Id{}) || len(evidence) == 0 || self.verify == nil {
		return empty, errBudgetRunSettlementFrontier
	}
	request, err := json.Marshal(budgetRunSettlementBatch{Id: id, Sequence: previous.sequence + 1, Previous: previous.hash, Evidence: evidence})
	if err != nil || previous.sequence == ^uint64(0) {
		return empty, errBudgetRunSettlementFrontier
	}
	requestHash := budgetRunSettlementBytesHash(request)
	facts := make([]budgetRunSettlementVerifiedFact, len(evidence))
	for index, envelope := range evidence {
		fact, err := self.verify(envelope)
		if err != nil {
			return empty, err
		}
		facts[index] = fact
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.active || id == self.floor.genesisId {
		return empty, errBudgetRunSettlementFrontier
	}
	format := defaultBudgetRunSettlementFormatSettings()
	for _, fact := range facts {
		subject, ok := self.boundSubjects[fact.key]
		if !ok || fact.subject != subject || !fact.outcome.valid(format) {
			return empty, errBudgetRunSettlementEvidence
		}
	}
	if prior, ok := self.issues[id]; ok {
		if prior.previous != previous || prior.requestHash != requestHash {
			return empty, errBudgetRunSettlementFrontier
		}
		return prior.head, nil
	}
	if self.acknowledged.hash == "" || self.acknowledged != previous {
		return empty, errBudgetRunSettlementFrontier
	}
	if self.issued != previous {
		for _, fact := range facts {
			if !self.observed[fact] && !self.pendingObserved[fact] {
				return empty, errBudgetRunSettlementFrontier
			}
		}
		return self.issued, nil
	}
	novel := make(map[budgetRunSettlementVerifiedFact]bool, len(facts))
	batch := budgetRunSettlementBatch{Id: id, Sequence: previous.sequence + 1, Previous: previous.hash, Evidence: []budgetRunSettlementEnvelope{}}
	for index, fact := range facts {
		if !self.observed[fact] && !novel[fact] {
			novel[fact] = true
			envelope := evidence[index]
			batch.Evidence = append(batch.Evidence, budgetRunSettlementEnvelope{
				Payload: bytes.Clone(envelope.Payload), Signature: bytes.Clone(envelope.Signature),
			})
		}
	}
	if len(batch.Evidence) == 0 {
		return previous, nil
	}
	head, encoded, err := batch.encode()
	if err != nil {
		return empty, err
	}
	self.issues[id] = budgetRunSettlementIssue{head: head, previous: previous, requestHash: requestHash}
	self.issued, self.pending = head, string(encoded)
	self.pendingObserved = novel
	return head, nil
}

// The privately published projection names the exact checkpoint at which it was current.
type budgetRunSettlementPublication struct {
	owner  budgetLedgerRunOwner
	head   budgetRunSettlementHead
	result budgetRunSettlementResult
}

// A replayed file keeps the checked head and seen facts until publication. No derived tally is stored.
type budgetRunSettlementReplay struct {
	file     budgetRunSettlementFile
	head     budgetRunSettlementHead
	result   budgetRunSettlementResult
	observed map[budgetRunSettlementVerifiedFact]bool
}

// The exchanged fixture writer capability and its most recent positively published result.
// Its authority's writer lock guards this handle at each entry point.
type budgetRunSettlementStore struct {
	store       SidecarStore
	settings    *BudgetSettings
	authority   *budgetRunSettlementAuthority
	floor       budgetRunSettlementFloor
	publication budgetRunSettlementPublication
}

// Verifies the full binding table and the unchanged qualified V2 data, then seeds pending memberships.
func (self *budgetRunSettlementStore) baseline(file budgetRunSettlementFile) (*budgetLedgerState, budgetRunSettlementState, error) {
	state := budgetRunSettlementState{owner: self.floor.owner}
	bindings, err := json.Marshal(file.Bindings)
	if err != nil || file.Version != budgetLedgerSettlementVersion || file.GenesisId != self.floor.genesisId ||
		file.GenesisId == (Id{}) || file.Bindings == nil || file.Batches == nil ||
		budgetRunSettlementBytesHash(bindings) != self.floor.bindingsHash || budgetRunSettlementBytesHash(file.Baseline) != self.floor.baselineHash {
		return nil, state, ErrBudgetLedgerUnreadable
	}
	decoder := BudgetLedger{settings: self.settings, runBudgetOwner: &self.floor.owner}
	baseline, err := decoder.decodeRunBudgetState(file.Baseline)
	if err != nil {
		return nil, state, err
	}
	for _, tally := range baseline.runBudget.Tallies {
		state.scopes = append(state.scopes, budgetRunSettlementScope{tally: tally, priorSettledNanoUsd: tally.SettledNanoUsd})
	}
	for _, receipt := range baseline.runBudget.Receipts {
		holds := make([]budgetRunSettlementHold, len(receipt.RunIds))
		for index, runId := range receipt.RunIds {
			holds[index] = budgetRunSettlementHold{runId: runId, amountNanoUsd: receipt.Attempt.AmountNanoUsd}
		}
		state.attempts = append(state.attempts, budgetRunSettlementAttempt{receipt: receipt, holds: holds})
	}
	for _, binding := range file.Bindings {
		state.bindings = append(state.bindings, budgetRunSettlementBinding{
			key: budgetRunSettlementKey{authorityId: binding.AuthorityId, operationId: binding.OperationId}, receipt: binding.Receipt,
		})
	}
	return baseline, state, nil
}

// Re-authenticates each full chronological batch and derives its result from the verified baseline.
func (self *budgetRunSettlementStore) replay(file budgetRunSettlementFile) (budgetRunSettlementReplay, error) {
	replay := budgetRunSettlementReplay{file: file, observed: map[budgetRunSettlementVerifiedFact]bool{}}
	baseline, state, err := self.baseline(file)
	if err != nil {
		return replay, err
	}
	head, err := file.genesis()
	if err != nil {
		return replay, err
	}
	rows := len(baseline.Holds) + len(baseline.runBudget.Receipts) + len(file.Batches)
	if self.settings.LedgerHoldMaxCount < rows {
		return replay, ErrBudgetLedgerFull
	}
	format := defaultBudgetRunSettlementFormatSettings()
	reduced, err := reduceBudgetRunSettlement(format, state, nil)
	if err != nil {
		return replay, err
	}
	ids := map[Id]bool{head.id: true}
	for _, batch := range file.Batches {
		if batch.Id == (Id{}) || ids[batch.Id] || batch.Sequence != head.sequence+1 ||
			batch.Previous != head.hash || len(batch.Evidence) == 0 {
			return replay, ErrBudgetLedgerUnreadable
		}
		ids[batch.Id] = true
		if self.settings.LedgerHoldMaxCount-rows < len(batch.Evidence) {
			return replay, ErrBudgetLedgerFull
		}
		rows += len(batch.Evidence)
		facts := make([]budgetRunSettlementVerifiedFact, len(batch.Evidence))
		for index, proof := range batch.Evidence {
			fact, err := self.authority.verify(proof)
			if err != nil || replay.observed[fact] {
				return replay, ErrBudgetLedgerUnreadable
			}
			replay.observed[fact] = true
			facts[index] = fact
		}
		reduced, err = reduceBudgetRunSettlement(format, reduced.state, facts)
		if err != nil {
			return replay, err
		}
		head, _, err = batch.encode()
		if err != nil {
			return replay, err
		}
	}
	replay.head, replay.result = head, reduced
	return replay, nil
}

// Loads canonical V3 and accepts only the independently authorized issued or acknowledged head.
func (self *budgetRunSettlementStore) read(frontier budgetRunSettlementFrontier) (budgetRunSettlementReplay, error) {
	empty := budgetRunSettlementReplay{}
	if !frontier.active || frontier.floor != self.floor {
		return empty, errBudgetRunSettlementFrontier
	}
	data, err := readBudgetLedgerState(self.store, self.settings)
	if err != nil {
		return empty, err
	}
	var file budgetRunSettlementFile
	if err := json.Unmarshal(data, &file); err != nil {
		return empty, ErrBudgetLedgerUnreadable
	}
	if err := requireBudgetLedgerEncoding(data, file); err != nil {
		return empty, err
	}
	replay, err := self.replay(file)
	if err != nil {
		return empty, err
	}
	if replay.head != frontier.acknowledged && replay.head != frontier.issued {
		return empty, errBudgetRunSettlementFrontier
	}
	return replay, nil
}

// Authenticates a matching existing V3 file and installs the sole writer. A busy writer must drain
// before replacement. The new owner cannot publish room or an ack until positive confirmation.
func openBudgetRunSettlementStore(args *BudgetLedgerArgs, authority *budgetRunSettlementAuthority) (*budgetRunSettlementStore, error) {
	ledger, err := newBudgetLedgerForStore(args)
	if err != nil {
		return nil, err
	}
	if authority == nil || authority.verify == nil || !authority.writerLock.TryLock() {
		return nil, errBudgetRunSettlementFrontier
	}
	defer authority.writerLock.Unlock()
	frontier := authority.frontier()
	store := &budgetRunSettlementStore{store: ledger.store, settings: ledger.settings, authority: authority, floor: frontier.floor}
	if _, err := store.read(frontier); err != nil {
		return nil, err
	}
	authority.writer = store
	return store, nil
}

// Verifies and bounds the proposed genesis without retiring a handle or advancing the floor.
func (self *budgetRunSettlementStore) prepareGenesis(baseline []byte, bindings []budgetRunSettlementStoredBinding) (budgetRunSettlementReplay, error) {
	file := budgetRunSettlementFile{
		Version: budgetLedgerSettlementVersion, GenesisId: self.floor.genesisId,
		Baseline: bytes.Clone(baseline), Bindings: slices.Clone(bindings), Batches: []budgetRunSettlementBatch{},
	}
	for index := range file.Bindings {
		receipt := &file.Bindings[index].Receipt
		receipt.RunIds = slices.Clone(receipt.RunIds)
	}
	data, err := json.Marshal(file)
	if err != nil {
		return budgetRunSettlementReplay{}, err
	}
	if self.settings.LedgerMaxByteCount < len(data) {
		return budgetRunSettlementReplay{}, ErrBudgetLedgerFull
	}
	return self.replay(file)
}

// With the writer lock held, verifies the V2 predecessor then publishes its irrevocable retirement
// and the issued genesis together under predecessor-before-authority lock order.
func consumeBudgetRunSettlementPredecessor(predecessor *BudgetLedger, authority *budgetRunSettlementAuthority, bindings []budgetRunSettlementStoredBinding) (*budgetRunSettlementStore, budgetRunSettlementReplay, budgetRunSettlementFrontier, error) {
	empty := budgetRunSettlementReplay{}
	if predecessor == nil || authority.verify == nil {
		return nil, empty, budgetRunSettlementFrontier{}, errBudgetRunSettlementFrontier
	}
	predecessor.stateLock.Lock()
	defer predecessor.stateLock.Unlock()
	frontier := authority.frontier()
	if frontier.active || predecessor.runBudgetRetired || predecessor.runBudgetOwner == nil ||
		*predecessor.runBudgetOwner != frontier.floor.owner {
		return nil, empty, frontier, errBudgetRunSettlementFrontier
	}
	if err := predecessor.confirmRunBudgetState(); err != nil {
		return nil, empty, frontier, err
	}
	baseline, err := predecessor.readState()
	if err != nil {
		return nil, empty, frontier, err
	}
	cached := budgetLedgerRunFile{budgetLedgerState: predecessor.state, RunBudget: predecessor.state.runBudget}
	if err := requireBudgetLedgerEncoding(baseline, cached); err != nil {
		return nil, empty, frontier, err
	}
	store := &budgetRunSettlementStore{
		store: predecessor.store, settings: predecessor.settings, authority: authority, floor: frontier.floor,
	}
	replay, err := store.prepareGenesis(baseline, bindings)
	if err != nil {
		return nil, empty, frontier, err
	}

	bindingsByOperation := make(map[budgetRunSettlementKey]budgetRunSettlementSubject, len(replay.result.state.bindings))
	for _, binding := range replay.result.state.bindings {
		bindingsByOperation[binding.key] = budgetRunSettlementSubjectOf(binding.receipt)
	}

	authority.stateLock.Lock()
	defer authority.stateLock.Unlock()
	if authority.budgetRunSettlementFrontier != frontier {
		return nil, empty, frontier, errBudgetRunSettlementFrontier
	}
	predecessor.runBudgetRetired, predecessor.store = true, nil
	authority.active, authority.issued = true, replay.head
	authority.boundSubjects = bindingsByOperation
	authority.issues = map[Id]budgetRunSettlementIssue{}
	return store, replay, authority.budgetRunSettlementFrontier, nil
}

// The only conversion entry. If the first commit is uncertain the old handle stays retired.
func migrateBudgetRunSettlementStore(predecessor *BudgetLedger, authority *budgetRunSettlementAuthority, bindings []budgetRunSettlementStoredBinding) (*budgetRunSettlementStore, error) {
	if authority == nil {
		return nil, errBudgetRunSettlementFrontier
	}
	authority.writerLock.Lock()
	defer authority.writerLock.Unlock()
	store, replay, frontier, err := consumeBudgetRunSettlementPredecessor(predecessor, authority, bindings)
	if err != nil {
		return nil, err
	}
	if _, err := store.commit(replay, frontier); err != nil {
		return nil, err
	}
	authority.writer = store
	return store, nil
}

// Recover a lost first rename only against the exact issued genesis and its V2 bytes. No V2 owner
// is reconstructed. Ordinary V3 reopen has no fallback to this path.
func recoverBudgetRunSettlementGenesis(args *BudgetLedgerArgs, authority *budgetRunSettlementAuthority, bindings []budgetRunSettlementStoredBinding) (*budgetRunSettlementStore, error) {
	ledger, err := newBudgetLedgerForStore(args)
	if err != nil {
		return nil, err
	}
	if authority == nil || authority.verify == nil {
		return nil, errBudgetRunSettlementFrontier
	}
	authority.writerLock.Lock()
	defer authority.writerLock.Unlock()
	frontier := authority.frontier()
	if !frontier.active || frontier.acknowledged.hash != "" || frontier.issued.sequence != 0 || frontier.pending != "" {
		return nil, errBudgetRunSettlementFrontier
	}
	store := &budgetRunSettlementStore{store: ledger.store, settings: ledger.settings, authority: authority, floor: frontier.floor}
	data, err := readBudgetLedgerState(store.store, store.settings)
	if err != nil {
		return nil, err
	}
	replay, err := store.prepareGenesis(data, bindings)
	if err != nil {
		return nil, err
	}
	if replay.head != frontier.issued {
		return nil, errBudgetRunSettlementFrontier
	}
	if _, err := store.commit(replay, frontier); err != nil {
		return nil, err
	}
	authority.writer = store
	return store, nil
}

// Confirms a kept rename or appends exactly one independently retained batch to the acknowledged
// predecessor. Uncertain and cold owners never return cached room.
func (self *budgetRunSettlementStore) confirm() (budgetRunSettlementPublication, error) {
	self.authority.writerLock.Lock()
	defer self.authority.writerLock.Unlock()
	if self.authority.writer != self {
		return budgetRunSettlementPublication{}, errBudgetRunSettlementFrontier
	}
	self.publication = budgetRunSettlementPublication{}
	frontier := self.authority.frontier()
	replay, err := self.read(frontier)
	if err != nil {
		return budgetRunSettlementPublication{}, err
	}
	if replay.head == frontier.acknowledged && replay.head != frontier.issued {
		pending, err := frontier.pendingBatch()
		if err != nil {
			return budgetRunSettlementPublication{}, err
		}
		replay.file.Batches = append(replay.file.Batches, pending)
		replay, err = self.replay(replay.file)
		if err != nil {
			return budgetRunSettlementPublication{}, err
		}
	}
	return self.commit(replay, frontier)
}

// After a positive full commit, compare and publish under the authority lock. A stale synced
// file never acknowledges or exposes current room. The caller holds the shared writer lock.
func (self *budgetRunSettlementStore) commit(replay budgetRunSettlementReplay, frontier budgetRunSettlementFrontier) (budgetRunSettlementPublication, error) {
	empty := budgetRunSettlementPublication{}
	if !frontier.active || frontier.floor != self.floor || replay.head != frontier.issued {
		return empty, errBudgetRunSettlementFrontier
	}
	data, err := json.Marshal(replay.file)
	if err != nil {
		return empty, err
	}
	if _, err := writeBudgetLedgerState(self.store, self.settings, data, true); err != nil {
		return empty, err
	}
	publication := budgetRunSettlementPublication{owner: self.floor.owner, head: replay.head, result: replay.result}
	returned := publication.copy()
	authority := self.authority
	authority.stateLock.Lock()
	defer authority.stateLock.Unlock()
	if authority.budgetRunSettlementFrontier != frontier {
		return empty, errBudgetRunSettlementFrontier
	}
	authority.acknowledged, authority.pending = replay.head, ""
	authority.observed = replay.observed
	authority.pendingObserved = nil
	self.publication = publication
	return returned, nil
}

// Makes projections independent of other readers and from the cached owner.
func (self budgetRunSettlementPublication) copy() budgetRunSettlementPublication {
	self.result.state = self.result.state.copy()
	self.result.rooms = slices.Clone(self.result.rooms)
	return self
}

// A room view is available only at its exact positively synced current checkpoint. Publication
// and any authority advance are serialized against the same lock.
func (self *budgetRunSettlementStore) current() (budgetRunSettlementPublication, error) {
	self.authority.writerLock.Lock()
	defer self.authority.writerLock.Unlock()
	if self.authority.writer != self {
		return budgetRunSettlementPublication{}, errBudgetRunSettlementFrontier
	}
	current := self.publication.copy()
	self.authority.stateLock.Lock()
	defer self.authority.stateLock.Unlock()
	frontier := self.authority.budgetRunSettlementFrontier
	if !frontier.active || self.floor != frontier.floor || current.head.hash == "" ||
		current.head != frontier.acknowledged || current.head != frontier.issued {
		return budgetRunSettlementPublication{}, errBudgetRunSettlementFrontier
	}
	return current, nil
}
