//go:build !ios_extension && !sidecar_http && !js

// A native ledger's private run reservation format and transaction. It opens an already initialized
// accounting generation under one exclusive owner. It provides no production initialization or dispatch.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// The first ledger format that can hold a run reservation receipt.
const budgetLedgerRunVersion = 2

var (
	// A reservation or its supplied scope does not come from the expected owner.
	errBudgetRunReservationRefused = errors.New("compute budget run reservation refused")
	// An attempt already has a receipt with a different binding.
	errBudgetRunReservationConflict = errors.New("compute budget run reservation conflict")
)

// The verified accounting owner, supplied independently of the file. The private opener requires V2.
type budgetLedgerRunOwner struct {
	NetworkId    Id `json:"network_id"`
	SidecarId    Id `json:"sidecar_id"`
	GenerationId Id `json:"generation_id"`
}

// Whether all parts of the owner identity are known.
func (self budgetLedgerRunOwner) valid() bool {
	return self.NetworkId != (Id{}) && self.SidecarId != (Id{}) && self.GenerationId != (Id{})
}

// One canonical run within an owner's generation. A zero parent is the explicit terminal marker.
type budgetLedgerRunScope struct {
	RunId       Id     `json:"run_id"`
	AgentId     Id     `json:"agent_id"`
	BudgetId    Id     `json:"budget_id"`
	ParentRunId Id     `json:"parent_run_id"`
	CapNanoUsd  uint64 `json:"cap_nano_usd"`
}

// Requires an explicit parent even when the run has no capped ancestor.
func (self *budgetLedgerRunScope) UnmarshalJSON(data []byte) error {
	var fields struct {
		RunId       Id     `json:"run_id"`
		AgentId     Id     `json:"agent_id"`
		BudgetId    Id     `json:"budget_id"`
		ParentRunId *Id    `json:"parent_run_id"`
		CapNanoUsd  uint64 `json:"cap_nano_usd"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if fields.ParentRunId == nil {
		return fmt.Errorf("%w: missing run parent", ErrBudgetLedgerUnreadable)
	}
	*self = budgetLedgerRunScope{
		RunId: fields.RunId, AgentId: fields.AgentId, BudgetId: fields.BudgetId,
		ParentRunId: *fields.ParentRunId, CapNanoUsd: fields.CapNanoUsd,
	}
	return nil
}

// Verified balances attached to the canonical run descriptor.
type budgetLedgerRunTally struct {
	Scope          budgetLedgerRunScope `json:"scope"`
	HeldNanoUsd    uint64               `json:"held_nano_usd"`
	SettledNanoUsd uint64               `json:"settled_nano_usd"`
}

// Missing or null counters are unknown. An explicit zero is valid.
func (self *budgetLedgerRunTally) UnmarshalJSON(data []byte) error {
	var fields struct {
		Scope          budgetLedgerRunScope `json:"scope"`
		HeldNanoUsd    *uint64              `json:"held_nano_usd"`
		SettledNanoUsd *uint64              `json:"settled_nano_usd"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if fields.HeldNanoUsd == nil || fields.SettledNanoUsd == nil {
		return fmt.Errorf("%w: missing run counters", ErrBudgetLedgerUnreadable)
	}
	*self = budgetLedgerRunTally{Scope: fields.Scope, HeldNanoUsd: *fields.HeldNanoUsd, SettledNanoUsd: *fields.SettledNanoUsd}
	return nil
}

// The most this tally can hold given its settled spend. A historical overrun leaves zero.
func (self budgetLedgerRunTally) roomBeforeHolds() uint64 {
	return self.Scope.CapNanoUsd - min(self.Scope.CapNanoUsd, self.SettledNanoUsd)
}

// The immutable binding supplied by the admitted local owner. The two SHA-256 digests identify the
// exact admission and request without storing their contents.
type budgetLedgerRunAttempt struct {
	AttemptId       Id                     `json:"attempt_id"`
	RunId           Id                     `json:"run_id"`
	AgentId         Id                     `json:"agent_id"`
	Operation       ComputeRemoteOperation `json:"operation"`
	AdmissionSha256 string                 `json:"admission_sha256"`
	RequestSha256   string                 `json:"request_sha256"`
	AmountNanoUsd   uint64                 `json:"amount_nano_usd"`
}

// Requires a priced attempt with a supported accounting operation and exact canonical digests.
func (self budgetLedgerRunAttempt) valid() bool {
	switch self.Operation {
	case ComputeRemoteModelCallDirect, ComputeRemoteModelCallTee, ComputeRemoteSearch:
	default:
		return false
	}
	return self.AttemptId != (Id{}) && self.RunId != (Id{}) && self.AgentId != (Id{}) &&
		0 < self.AmountNanoUsd && validBudgetLedgerRunHash(self.AdmissionSha256) && validBudgetLedgerRunHash(self.RequestSha256)
}

// Whether a digest is exactly one lowercase hexadecimal SHA-256 value.
func validBudgetLedgerRunHash(hash string) bool {
	if len(hash) != 2*sha256.Size {
		return false
	}
	for _, digit := range hash {
		if !('0' <= digit && digit <= '9' || 'a' <= digit && digit <= 'f') {
			return false
		}
	}
	return true
}

// A local acknowledgment of the immutable attempt and each run it holds against, from leaf to root.
type budgetLedgerRunReceipt struct {
	Owner       budgetLedgerRunOwner   `json:"owner"`
	Attempt     budgetLedgerRunAttempt `json:"attempt"`
	RunIds      []Id                   `json:"run_ids"`
	ScopeSha256 string                 `json:"scope_sha256"`
}

// Commits to the complete ordered, immutable run descriptors under the receipt's owner.
func budgetLedgerRunScopeHash(scopes []budgetLedgerRunScope) (string, error) {
	data, err := json.Marshal(scopes)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:]), nil
}

// An isolated run section. Parent tallies precede their children. Legacy rows and pruning never use it.
type budgetLedgerRunState struct {
	Owner    budgetLedgerRunOwner     `json:"owner"`
	Tallies  []budgetLedgerRunTally   `json:"tallies"`
	Receipts []budgetLedgerRunReceipt `json:"receipts"`
}

// The V2 encoding keeps the V1 fields and adds the run section. The V1 writer does not use this type.
type budgetLedgerRunFile struct {
	*budgetLedgerState
	RunBudget *budgetLedgerRunState `json:"run_budget"`
}

// Opens the expected format and generation. Returning an existing receipt or mutating the ledger needs
// a positive durability barrier even if this initial read could see the previous owner's rename.
func openBudgetLedgerForRun(args *BudgetLedgerArgs, owner budgetLedgerRunOwner) (*BudgetLedger, error) {
	if !owner.valid() {
		return nil, errBudgetRunReservationRefused
	}
	ledger, err := newBudgetLedgerForStore(args)
	if err != nil {
		return nil, err
	}
	ledger.runBudgetOwner = &owner
	state, err := ledger.loadRunBudgetState()
	if err != nil {
		return nil, err
	}
	ledger.state = state
	ledger.runBudgetNeedsCommit = true
	return ledger, nil
}

// Reads only a complete matching V2 file. Absence or a restored V1 file cannot lower the owner's floor.
func (self *BudgetLedger) loadRunBudgetState() (*budgetLedgerState, error) {
	data, err := self.readState()
	if err != nil {
		return nil, fmt.Errorf("%w: run accounting: %w", ErrBudgetLedgerUnreadable, err)
	}
	return self.decodeRunBudgetState(data)
}

// Checks exact V2 bytes against the independent owner, including the original held-fit rule.
func (self *BudgetLedger) decodeRunBudgetState(data []byte) (*budgetLedgerState, error) {
	file := budgetLedgerRunFile{budgetLedgerState: &budgetLedgerState{}}
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("%w: run accounting: %w", ErrBudgetLedgerUnreadable, err)
	}
	if err := requireBudgetLedgerEncoding(data, file); err != nil {
		return nil, err
	}
	state := file.budgetLedgerState
	state.runBudget = file.RunBudget
	if err := self.validateRunBudgetState(state); err != nil {
		return nil, err
	}
	return state, nil
}

// Reloads exact sealed bytes before confirming them durably on a cold open or after an uncertain save.
// The sealed writer can rename successfully and then fail its directory sync. Under stateLock.
func (self *BudgetLedger) confirmRunBudgetState() error {
	if self.runBudgetRetired {
		return ErrBudgetLedgerUnreadable
	}
	if !self.runBudgetNeedsCommit {
		return nil
	}
	state, err := self.loadRunBudgetState()
	if err != nil {
		return err
	}
	return self.save(state)
}

// The private V2 reader takes the writer's full encoding. Comparing exact bytes rejects duplicate,
// aliased, missing or unknown members before a durability barrier can erase them.
func requireBudgetLedgerEncoding(data []byte, file any) error {
	canonical, err := json.Marshal(file)
	if err != nil || !bytes.Equal(data, canonical) {
		return fmt.Errorf("%w: unsupported ledger encoding", ErrBudgetLedgerUnreadable)
	}
	return nil
}

// The legacy format allows JSON member order and spacing to vary. The private migration requires
// each known legacy field once and with a value, so counters cannot default or disappear.
func requireBudgetLedgerLegacyFields(data []byte) error {
	fileFields, err := readBudgetLedgerLegacyObject(data, "version", "tallies", "holds")
	if err != nil {
		return err
	}
	var tallyRows []json.RawMessage
	if err := json.Unmarshal(fileFields["tallies"], &tallyRows); err != nil {
		return fmt.Errorf("%w: invalid legacy tallies", ErrBudgetLedgerUnreadable)
	}
	for _, row := range tallyRows {
		if _, err := readBudgetLedgerLegacyObject(row, "budget", "window", "held_nano_usd", "settled_nano_usd", "ends_ms", "changed_ms"); err != nil {
			return err
		}
	}
	var holdRows []json.RawMessage
	if err := json.Unmarshal(fileFields["holds"], &holdRows); err != nil {
		return fmt.Errorf("%w: invalid legacy holds", ErrBudgetLedgerUnreadable)
	}
	for _, row := range holdRows {
		if _, err := readBudgetLedgerLegacyObject(row, "call", "tallies", "amount_nano_usd", "held_ms"); err != nil {
			return err
		}
	}
	return nil
}

// Takes the exact set of required members in an object already parsed by the typed V1 decoder.
func readBudgetLedgerLegacyObject(data []byte, names ...string) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
		return nil, fmt.Errorf("%w: missing legacy object", ErrBudgetLedgerUnreadable)
	}
	fields := make(map[string]json.RawMessage, len(names))
	for decoder.More() {
		field, err := decoder.Token()
		name, ok := field.(string)
		if err != nil || !ok || !slices.Contains(names, name) || fields[name] != nil {
			return nil, fmt.Errorf("%w: unknown or duplicate legacy field", ErrBudgetLedgerUnreadable)
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return nil, fmt.Errorf("%w: unreadable legacy field", ErrBudgetLedgerUnreadable)
		}
		fields[name] = value
	}
	if len(fields) != len(names) {
		return nil, fmt.Errorf("%w: incomplete legacy object", ErrBudgetLedgerUnreadable)
	}
	return fields, nil
}

// Rejects unusable legacy rows before migration and verifies their holds in any V2 snapshot.
func validateBudgetLedgerLegacy(state *budgetLedgerState) error {
	tallyKeyTallies := make(map[string]*budgetLedgerTally, len(state.Tallies))
	for _, tally := range state.Tallies {
		if tally == nil || tally.Budget == "" || tally.Window == "" {
			return fmt.Errorf("%w: invalid legacy tally", ErrBudgetLedgerUnreadable)
		}
		key := budgetLedgerTallyKey(tally.Budget, tally.Window)
		if tallyKeyTallies[key] != nil {
			return fmt.Errorf("%w: repeated legacy tally", ErrBudgetLedgerUnreadable)
		}
		tallyKeyTallies[key] = tally
	}
	calls := make(map[string]bool, len(state.Holds))
	tallyKeyHeldAmounts := make(map[string]uint64, len(state.Tallies))
	for _, hold := range state.Holds {
		if hold == nil || hold.Call == "" || hold.Tallies == nil || calls[hold.Call] {
			return fmt.Errorf("%w: invalid legacy hold", ErrBudgetLedgerUnreadable)
		}
		calls[hold.Call] = true
		for _, key := range hold.Tallies {
			held := tallyKeyHeldAmounts[key]
			if tallyKeyTallies[key] == nil || ^uint64(0)-held < hold.AmountNanoUsd {
				return fmt.Errorf("%w: invalid legacy held amount", ErrBudgetLedgerUnreadable)
			}
			tallyKeyHeldAmounts[key] = held + hold.AmountNanoUsd
		}
	}
	for key, tally := range tallyKeyTallies {
		if tallyKeyHeldAmounts[key] != tally.HeldNanoUsd {
			return fmt.Errorf("%w: mismatched legacy held amount", ErrBudgetLedgerUnreadable)
		}
	}
	return nil
}

// Validates the independent floor, record bounds and every persisted receipt's exact tally coverage.
func (self *BudgetLedger) validateRunBudgetState(state *budgetLedgerState) error {
	runBudget := state.runBudget
	if state.Version != budgetLedgerRunVersion || runBudget == nil || runBudget.Owner != *self.runBudgetOwner ||
		state.Tallies == nil || state.Holds == nil || len(runBudget.Tallies) == 0 || runBudget.Receipts == nil {
		return fmt.Errorf("%w: missing the expected run accounting generation", ErrBudgetLedgerUnreadable)
	}
	if self.settings.LedgerTallyMaxCount < len(state.Tallies)+len(runBudget.Tallies) ||
		self.settings.LedgerHoldMaxCount < len(state.Holds)+len(runBudget.Receipts) {
		return ErrBudgetLedgerFull
	}
	if err := validateBudgetLedgerLegacy(state); err != nil {
		return err
	}
	runIdTallies := make(map[Id]budgetLedgerRunTally, len(runBudget.Tallies))
	for _, tally := range runBudget.Tallies {
		scope := tally.Scope
		if scope.RunId == (Id{}) || scope.AgentId == (Id{}) || scope.BudgetId == (Id{}) || scope.CapNanoUsd == 0 ||
			runIdTallies[scope.RunId].Scope.RunId != (Id{}) ||
			scope.ParentRunId != (Id{}) && runIdTallies[scope.ParentRunId].Scope.RunId == (Id{}) {
			return fmt.Errorf("%w: invalid or repeated run scope", ErrBudgetLedgerUnreadable)
		}
		runIdTallies[scope.RunId] = tally
	}
	return runBudget.validateReceipts(runIdTallies)
}

// Checks that each receipt follows its one canonical lineage and all held balances equal the receipts.
func (self *budgetLedgerRunState) validateReceipts(runIdTallies map[Id]budgetLedgerRunTally) error {
	attemptIds := make(map[Id]bool, len(self.Receipts))
	runIdHeldAmounts := make(map[Id]uint64, len(self.Tallies))
	for _, receipt := range self.Receipts {
		attempt := receipt.Attempt
		if receipt.Owner != self.Owner || !attempt.valid() || attemptIds[attempt.AttemptId] || len(receipt.RunIds) == 0 ||
			len(runIdTallies) < len(receipt.RunIds) || runIdTallies[attempt.RunId].Scope.AgentId != attempt.AgentId {
			return fmt.Errorf("%w: invalid or repeated run attempt", ErrBudgetLedgerUnreadable)
		}
		attemptIds[attempt.AttemptId] = true
		nextRunId := attempt.RunId
		scopes := make([]budgetLedgerRunScope, 0, len(receipt.RunIds))
		for _, runId := range receipt.RunIds {
			tally, ok := runIdTallies[runId]
			held := runIdHeldAmounts[runId]
			if !ok || runId != nextRunId || ^uint64(0)-held < attempt.AmountNanoUsd {
				return fmt.Errorf("%w: invalid receipt lineage or held amount", ErrBudgetLedgerUnreadable)
			}
			runIdHeldAmounts[runId] = held + attempt.AmountNanoUsd
			scopes = append(scopes, tally.Scope)
			nextRunId = tally.Scope.ParentRunId
		}
		if nextRunId != (Id{}) {
			return fmt.Errorf("%w: incomplete receipt lineage", ErrBudgetLedgerUnreadable)
		}
		hash, err := budgetLedgerRunScopeHash(scopes)
		if err != nil || hash != receipt.ScopeSha256 {
			return fmt.Errorf("%w: receipt scope commitment does not match", ErrBudgetLedgerUnreadable)
		}
	}
	for runId, tally := range runIdTallies {
		if runIdHeldAmounts[runId] != tally.HeldNanoUsd || tally.roomBeforeHolds() < tally.HeldNanoUsd {
			return fmt.Errorf("%w: invalid run held amount", ErrBudgetLedgerUnreadable)
		}
	}
	return nil
}

// Matches the leaf caller and its complete externally verified chain to initialized scopes. Ancestors
// retain their own agents, including when the child and its parent share a budget id.
func (self *budgetLedgerRunState) scopeIndexes(attempt budgetLedgerRunAttempt, scopes []budgetLedgerRunScope) ([]int, error) {
	if len(scopes) == 0 || len(self.Tallies) < len(scopes) || scopes[0].AgentId != attempt.AgentId {
		return nil, errBudgetRunReservationRefused
	}
	runIdIndexes := make(map[Id]int, len(self.Tallies))
	for index, tally := range self.Tallies {
		runIdIndexes[tally.Scope.RunId] = index
	}
	indexes := make([]int, 0, len(scopes))
	nextRunId := attempt.RunId
	for _, scope := range scopes {
		index, ok := runIdIndexes[scope.RunId]
		if !ok || scope.RunId != nextRunId || self.Tallies[index].Scope != scope {
			return nil, errBudgetRunReservationRefused
		}
		indexes = append(indexes, index)
		nextRunId = scope.ParentRunId
	}
	if nextRunId != (Id{}) {
		return nil, errBudgetRunReservationRefused
	}
	return indexes, nil
}

// Holds one verified attempt in every capped scope in one sealed commit. An identical replay has no
// new hold. Creation and replay acknowledge local durability only.
func (self *BudgetLedger) reserveRunBudget(owner budgetLedgerRunOwner, attempt budgetLedgerRunAttempt, scopes []budgetLedgerRunScope) (budgetLedgerRunReceipt, bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	empty := budgetLedgerRunReceipt{}
	if self.runBudgetOwner == nil || owner != *self.runBudgetOwner || !attempt.valid() {
		return empty, false, errBudgetRunReservationRefused
	}
	if err := self.confirmRunBudgetState(); err != nil {
		return empty, false, err
	}
	runBudget := self.state.runBudget
	indexes, err := runBudget.scopeIndexes(attempt, scopes)
	if err != nil {
		return empty, false, err
	}
	runIds := make([]Id, len(scopes))
	for i, scope := range scopes {
		runIds[i] = scope.RunId
	}
	scopeHash, err := budgetLedgerRunScopeHash(scopes)
	if err != nil {
		return empty, false, err
	}
	for _, receipt := range runBudget.Receipts {
		if receipt.Attempt.AttemptId == attempt.AttemptId {
			if receipt.Attempt != attempt || receipt.ScopeSha256 != scopeHash || !slices.Equal(receipt.RunIds, runIds) {
				return empty, false, errBudgetRunReservationConflict
			}
			receipt.RunIds = slices.Clone(receipt.RunIds)
			return receipt, false, nil
		}
	}
	room := ^uint64(0)
	for _, index := range indexes {
		tally := runBudget.Tallies[index]
		room = min(room, tally.roomBeforeHolds()-tally.HeldNanoUsd)
	}
	if room < attempt.AmountNanoUsd {
		return empty, false, &ComputeBudgetExceededError{Budget: ComputeBudgetNameRun, Period: ComputeBudgetPeriodRun, RoomNanoUsd: room}
	}
	state := self.copyState()
	for _, index := range indexes {
		// The checked room implies this addition fits both the cap and uint64.
		state.runBudget.Tallies[index].HeldNanoUsd += attempt.AmountNanoUsd
	}
	receipt := budgetLedgerRunReceipt{Owner: owner, Attempt: attempt, RunIds: runIds, ScopeSha256: scopeHash}
	state.runBudget.Receipts = append(state.runBudget.Receipts, receipt)
	if err := self.save(state); err != nil {
		return empty, false, err
	}
	receipt.RunIds = slices.Clone(receipt.RunIds)
	return receipt, true, nil
}
