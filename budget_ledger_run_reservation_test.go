//go:build !ios_extension && !sidecar_http && !js

// Synthetic native run reservations over the ordinary sealed store, including its directory-sync failures.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"
)

// Two independent child agents share a parent's budget and canonical run scope.
type budgetLedgerTestRunFamily struct {
	owner  budgetLedgerRunOwner
	parent budgetLedgerRunScope
	first  budgetLedgerRunScope
	second budgetLedgerRunScope
}

// Builds distinct synthetic run and agent ids for one established accounting generation.
func newBudgetLedgerTestRunFamily() budgetLedgerTestRunFamily {
	parent := budgetLedgerRunScope{RunId: NewId(), AgentId: NewId(), BudgetId: NewId(), CapNanoUsd: 3}
	return budgetLedgerTestRunFamily{
		owner:  budgetLedgerRunOwner{NetworkId: testNetworkId, SidecarId: NewId(), GenerationId: NewId()},
		parent: parent,
		first:  budgetLedgerRunScope{RunId: NewId(), AgentId: NewId(), BudgetId: parent.BudgetId, ParentRunId: parent.RunId, CapNanoUsd: 4},
		second: budgetLedgerRunScope{RunId: NewId(), AgentId: NewId(), BudgetId: parent.BudgetId, ParentRunId: parent.RunId, CapNanoUsd: 4},
	}
}

// Synthetic binding for one request through the private fixture and its requested amount.
func testBudgetLedgerRunAttempt(scope budgetLedgerRunScope, amount uint64) budgetLedgerRunAttempt {
	attemptId := NewId()
	return budgetLedgerRunAttempt{
		AttemptId: attemptId, RunId: scope.RunId, AgentId: scope.AgentId,
		Operation:       ComputeRemoteModelCallDirect,
		AdmissionSha256: fmt.Sprintf("%x", sha256.Sum256([]byte("verified synthetic catalog entry"))),
		RequestSha256:   fmt.Sprintf("%x", sha256.Sum256(attemptId.Bytes())),
		AmountNanoUsd:   amount,
	}
}

// Initializes V2 only in the fixture, with an independent owner floor. Live V1 rows pass through unchanged.
func (self budgetLedgerTestRunFamily) initialize(ledger *BudgetLedger) error {
	ledger.stateLock.Lock()
	defer ledger.stateLock.Unlock()
	if ledger.state.Version != budgetLedgerVersion {
		return ErrBudgetLedgerUnreadable
	}
	state := ledger.state
	data, err := ledger.readState()
	switch {
	case errors.Is(err, ErrSidecarStoreAbsent):
		if len(state.Tallies) != 0 || len(state.Holds) != 0 {
			return ErrBudgetLedgerUnreadable
		}
		state = ledger.copyState()
	case err != nil:
		return err
	default:
		state, err = decodeBudgetLedgerLegacy(data)
		if err != nil {
			return err
		}
		if err := requireBudgetLedgerLegacyFields(data); err != nil {
			return err
		}
	}
	if err := validateBudgetLedgerLegacy(state); err != nil {
		return err
	}
	state.Version = budgetLedgerRunVersion
	state.runBudget = &budgetLedgerRunState{
		Owner:    self.owner,
		Tallies:  []budgetLedgerRunTally{{Scope: self.parent}, {Scope: self.first}, {Scope: self.second}},
		Receipts: []budgetLedgerRunReceipt{},
	}
	ledger.runBudgetOwner = &self.owner
	ledger.runBudgetNeedsCommit = true
	return ledger.save(state)
}

// Refuses fixture setup if its V2 file was not written durably.
func (self budgetLedgerTestRunFamily) initializeForTest(t *testing.T, ledger *BudgetLedger) {
	t.Helper()
	if err := self.initialize(ledger); err != nil {
		t.Fatal(err)
	}
}

// Loads the genuine enrolled network's ledger over the supplied instance.
func testBudgetLedgerRunArgs(t *testing.T, instance *SidecarInstance) *BudgetLedgerArgs {
	t.Helper()
	store := storeOf(t, instance, testNetworkId, budgetComponentName)
	return &BudgetLedgerArgs{Store: store, Clock: &recordTestClock{at: time.Date(2026, time.November, 27, 23, 0, 0, 0, time.UTC)}}
}

// Starts the legacy ledger through its ordinary opener.
func requireBudgetLedgerLegacyOpen(t *testing.T, args *BudgetLedgerArgs) *BudgetLedger {
	t.Helper()
	ledger, err := NewBudgetLedger(args)
	if err != nil {
		t.Fatal(err)
	}
	return ledger
}

// Reopens the V2 file under the independently expected accounting identity.
func (self budgetLedgerTestRunFamily) open(t *testing.T, args *BudgetLedgerArgs) *BudgetLedger {
	t.Helper()
	ledger, err := openBudgetLedgerForRun(args, self.owner)
	if err != nil {
		t.Fatal(err)
	}
	return ledger
}

// Expects the exact receipt path and whether it charged the room in this operation.
func (self budgetLedgerTestRunFamily) reserve(t *testing.T, ledger *BudgetLedger, attempt budgetLedgerRunAttempt, created bool, scopes ...budgetLedgerRunScope) budgetLedgerRunReceipt {
	t.Helper()
	receipt, gotCreated, err := ledger.reserveRunBudget(self.owner, attempt, scopes)
	hash, hashErr := budgetLedgerRunScopeHash(scopes)
	if err != nil || hashErr != nil || gotCreated != created || receipt.Owner != self.owner ||
		receipt.Attempt != attempt || receipt.ScopeSha256 != hash || len(receipt.RunIds) != len(scopes) {
		t.Fatalf("reservation receipt or creation mismatch: created %v, error %v", gotCreated, err)
	}
	for i, scope := range scopes {
		if receipt.RunIds[i] != scope.RunId {
			t.Fatalf("receipt scope %d did not match", i)
		}
	}
	return receipt
}

// Requires no success receipt, even when the exact binding was once visible.
func requireBudgetRunRefusal(t *testing.T, ledger *BudgetLedger, owner budgetLedgerRunOwner, attempt budgetLedgerRunAttempt, want error, scopes ...budgetLedgerRunScope) {
	t.Helper()
	receipt, created, err := ledger.reserveRunBudget(owner, attempt, scopes)
	if created || receipt.Owner != (budgetLedgerRunOwner{}) || receipt.Attempt != (budgetLedgerRunAttempt{}) || receipt.ScopeSha256 != "" || len(receipt.RunIds) != 0 || !errors.Is(err, want) {
		t.Fatalf("want refusal %v and no receipt, got creation %v and error %v", want, created, err)
	}
}

// Checks the three canonical balances and their separately verified agents.
func (self budgetLedgerTestRunFamily) requireHeld(t *testing.T, ledger *BudgetLedger, parent, first, second uint64) {
	t.Helper()
	ledger.stateLock.Lock()
	defer ledger.stateLock.Unlock()
	want := []budgetLedgerRunTally{
		{Scope: self.parent, HeldNanoUsd: parent}, {Scope: self.first, HeldNanoUsd: first}, {Scope: self.second, HeldNanoUsd: second},
	}
	if got := ledger.state.runBudget.Tallies; !slices.Equal(got, want) {
		t.Fatalf("run tallies differ: got %v, want %v", got, want)
	}
}

// Reads the fixture's exact sealed content for unchanged-state assertions.
func requireBudgetLedgerBytes(t *testing.T, store SidecarStore) []byte {
	t.Helper()
	data, err := readStoreFile(store, budgetLedgerFileName)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Each child holds against itself and the same parent, whose owning agent is distinct.
func TestBudgetLedgerRunReservationUsesExactScope(t *testing.T) {
	ledger, _, _ := newTestBudgetLedger(t)
	family := newBudgetLedgerTestRunFamily()
	family.initializeForTest(t, ledger)
	first := testBudgetLedgerRunAttempt(family.first, 1)
	second := testBudgetLedgerRunAttempt(family.second, 1)
	family.reserve(t, ledger, first, true, family.first, family.parent)
	family.reserve(t, ledger, second, true, family.second, family.parent)

	alteredParent := family.parent
	alteredParent.AgentId = family.first.AgentId
	fresh := testBudgetLedgerRunAttempt(family.first, 1)
	requireBudgetRunRefusal(t, ledger, family.owner, fresh, errBudgetRunReservationRefused, family.first, alteredParent)
	requireBudgetRunRefusal(t, ledger, family.owner, fresh, errBudgetRunReservationRefused, family.first)
	requireBudgetRunRefusal(t, ledger, family.owner, fresh, errBudgetRunReservationRefused, family.first, family.parent, family.parent)
	alteredParent = family.parent
	alteredParent.CapNanoUsd++
	requireBudgetRunRefusal(t, ledger, family.owner, fresh, errBudgetRunReservationRefused, family.first, alteredParent)
	otherNetwork := family.owner
	otherNetwork.NetworkId = NewId()
	requireBudgetRunRefusal(t, ledger, otherNetwork, fresh, errBudgetRunReservationRefused, family.first, family.parent)
	otherGeneration := family.owner
	otherGeneration.GenerationId = NewId()
	requireBudgetRunRefusal(t, ledger, otherGeneration, fresh, errBudgetRunReservationRefused, family.first, family.parent)
	otherAgent := fresh
	otherAgent.AgentId = family.second.AgentId
	requireBudgetRunRefusal(t, ledger, family.owner, otherAgent, errBudgetRunReservationRefused, family.first, family.parent)
	family.requireHeld(t, ledger, 2, 1, 1)
}

// Competing sibling and parent requests cannot all observe the same last unit in their shared tally.
func TestBudgetLedgerRunReservationSerializesSiblings(t *testing.T) {
	ledger, _, _ := newTestBudgetLedger(t)
	family := newBudgetLedgerTestRunFamily()
	family.initializeForTest(t, ledger)
	family.reserve(t, ledger, testBudgetLedgerRunAttempt(family.first, 1), true, family.first, family.parent)
	family.reserve(t, ledger, testBudgetLedgerRunAttempt(family.second, 1), true, family.second, family.parent)

	chains := [][]budgetLedgerRunScope{{family.first, family.parent}, {family.second, family.parent}, {family.parent}}
	type result struct {
		attempt budgetLedgerRunAttempt
		receipt budgetLedgerRunReceipt
		created bool
		err     error
	}
	start := make(chan struct{})
	results := make(chan result, len(chains))
	for _, chain := range chains {
		go func() {
			attempt := testBudgetLedgerRunAttempt(chain[0], 1)
			<-start
			receipt, created, err := ledger.reserveRunBudget(family.owner, attempt, chain)
			results <- result{attempt: attempt, receipt: receipt, created: created, err: err}
		}()
	}
	close(start)
	var winningRunId Id
	for range chains {
		got := <-results
		switch {
		case got.err == nil && got.created && got.receipt.Attempt == got.attempt:
			if winningRunId != (Id{}) {
				t.Fatal("separate attempts reused the parent's room")
			}
			winningRunId = got.attempt.RunId
		case errors.Is(got.err, ErrBudgetExceeded) && !got.created && len(got.receipt.RunIds) == 0:
		default:
			t.Fatalf("unexpected concurrent reservation: %+v", got)
		}
	}
	first, second := uint64(1), uint64(1)
	switch winningRunId {
	case family.first.RunId:
		first++
	case family.second.RunId:
		second++
	case family.parent.RunId:
	default:
		t.Fatal("no authorized attempt used the parent's room")
	}
	family.requireHeld(t, ledger, 3, first, second)
}

// Exact replay outlives the owner and precedes the room check. The returned path is independently owned.
func TestBudgetLedgerRunReservationSurvivesRestart(t *testing.T) {
	ledger, store, clock := newTestBudgetLedger(t)
	family := newBudgetLedgerTestRunFamily()
	family.initializeForTest(t, ledger)
	attempt := testBudgetLedgerRunAttempt(family.first, 3)
	receipt := family.reserve(t, ledger, attempt, true, family.first, family.parent)
	receipt.RunIds[0] = NewId()

	opened := family.open(t, &BudgetLedgerArgs{Store: store, Clock: clock})
	replayed := family.reserve(t, opened, attempt, false, family.first, family.parent)
	replayed.RunIds[1] = NewId()
	family.reserve(t, opened, attempt, false, family.first, family.parent)
	family.requireHeld(t, opened, 3, 3, 0)

	changed := attempt
	changed.Operation = ComputeRemoteSearch
	requireBudgetRunRefusal(t, opened, family.owner, changed, errBudgetRunReservationConflict, family.first, family.parent)
	changed = attempt
	changed.AdmissionSha256 = fmt.Sprintf("%x", sha256.Sum256([]byte("new verified catalog entry")))
	requireBudgetRunRefusal(t, opened, family.owner, changed, errBudgetRunReservationConflict, family.first, family.parent)
	changed = attempt
	changed.RequestSha256 = fmt.Sprintf("%x", sha256.Sum256([]byte("another synthetic request")))
	requireBudgetRunRefusal(t, opened, family.owner, changed, errBudgetRunReservationConflict, family.first, family.parent)
	changed = attempt
	changed.AmountNanoUsd--
	requireBudgetRunRefusal(t, opened, family.owner, changed, errBudgetRunReservationConflict, family.first, family.parent)
	changed = attempt
	changed.AgentId, changed.RunId = family.second.AgentId, family.second.RunId
	requireBudgetRunRefusal(t, opened, family.owner, changed, errBudgetRunReservationConflict, family.second, family.parent)
	requireBudgetRunRefusal(t, opened, family.owner, testBudgetLedgerRunAttempt(family.second, 1), ErrBudgetExceeded, family.second, family.parent)
	family.requireHeld(t, opened, 3, 3, 0)
}

// Arms the real file's directory sync after its file sync and rename, and checks the exact fault trace.
func requireBudgetRunDirectoryFault(t *testing.T, world *crashWorld, operation func() error) {
	t.Helper()
	world.stateLock.Lock()
	traceStart := len(world.trace)
	world.faultAt = world.steps + 3
	world.stateLock.Unlock()

	err := operation()
	filePath := networkFilePath(testNetworkId, budgetComponentName+"/"+budgetLedgerFileName)
	want := []string{"fsync a temp file", "rename to " + filePath, "sync directory of " + filePath}
	world.stateLock.Lock()
	got := slices.Clone(world.trace[traceStart:])
	world.stateLock.Unlock()
	if !errors.Is(err, errMediumFault) || !slices.Equal(got, want) {
		t.Fatalf("directory sync failure: error %v, trace %q, want %q", err, got, want)
	}
}

// Verifies an acknowledged receipt on both sides of an actual unsynced rename and replays the second.
func testBudgetLedgerRunRenameRecovery(t *testing.T, loseRename bool) {
	t.Helper()
	world := enrolledCrashWorld(t)
	instance := restartOpen(t, world, nil)
	t.Cleanup(instance.Close)
	args := testBudgetLedgerRunArgs(t, instance)
	ledger := requireBudgetLedgerLegacyOpen(t, args)
	family := newBudgetLedgerTestRunFamily()
	family.initializeForTest(t, ledger)
	earlier := testBudgetLedgerRunAttempt(family.first, 1)
	family.reserve(t, ledger, earlier, true, family.first, family.parent)
	later := testBudgetLedgerRunAttempt(family.second, 2)

	requireBudgetRunDirectoryFault(t, world, func() error {
		receipt, created, err := ledger.reserveRunBudget(family.owner, later, []budgetLedgerRunScope{family.second, family.parent})
		if created || receipt.Attempt.AttemptId != (Id{}) || len(receipt.RunIds) != 0 {
			t.Fatal("an uncertain write acknowledged the second receipt")
		}
		return err
	})
	instance.Close()
	world.reboot(loseRename)
	restarted := restartOpen(t, world, nil)
	t.Cleanup(restarted.Close)
	recovered := family.open(t, testBudgetLedgerRunArgs(t, restarted))
	if loseRename {
		family.requireHeld(t, recovered, 1, 1, 0)
	} else {
		family.requireHeld(t, recovered, 3, 1, 2)
	}
	family.reserve(t, recovered, earlier, false, family.first, family.parent)
	family.reserve(t, recovered, later, loseRename, family.second, family.parent)
	family.reserve(t, recovered, later, false, family.second, family.parent)
	family.requireHeld(t, recovered, 3, 1, 2)
}

// A lost rename preserves the earlier acknowledged hold and lets the unacknowledged attempt reserve once.
func TestBudgetLedgerRunReservationRecoversLostDirectoryRename(t *testing.T) {
	testBudgetLedgerRunRenameRecovery(t, true)
}

// A retained rename recovers the second receipt without a second hold.
func TestBudgetLedgerRunReservationRecoversRetainedDirectoryRename(t *testing.T) {
	testBudgetLedgerRunRenameRecovery(t, false)
}

// The restarted owner needs its own successful directory sync even when it can read the previous rename.
func TestBudgetLedgerRunReservationRequiresColdDurability(t *testing.T) {
	world := enrolledCrashWorld(t)
	backend := &syncFaultBackend{SidecarStoreBackend: &crashBackend{world: world}}
	instance := newInstanceOn(t, backend, world.keyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	ledger := requireBudgetLedgerLegacyOpen(t, testBudgetLedgerRunArgs(t, instance))
	family := newBudgetLedgerTestRunFamily()
	family.initializeForTest(t, ledger)
	earlier := testBudgetLedgerRunAttempt(family.first, 1)
	family.reserve(t, ledger, earlier, true, family.first, family.parent)
	later := testBudgetLedgerRunAttempt(family.second, 2)
	filePath := networkFilePath(testNetworkId, budgetComponentName+"/"+budgetLedgerFileName)
	backend.failNextSync(filePath)
	requireBudgetRunRefusal(t, ledger, family.owner, later, errMediumFault, family.second, family.parent)
	liveStore := testBudgetLedgerRunArgs(t, instance).Store
	visibleOnLiveOwner := requireBudgetLedgerBytes(t, liveStore)
	backend.failNextSync(filePath)
	requireBudgetRunRefusal(t, ledger, family.owner, earlier, errMediumFault, family.first, family.parent)
	backend.failNextSync(filePath)
	requireError(t, ledger.Release(NewId()), errMediumFault)
	requireStoreFile(t, liveStore, budgetLedgerFileName, visibleOnLiveOwner)
	instance.Close()

	restarted := newInstanceOn(t, backend, world.keyStore())
	if err := restarted.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	args := testBudgetLedgerRunArgs(t, restarted)
	recovered := family.open(t, args)
	visible := requireBudgetLedgerBytes(t, args.Store)
	family.requireHeld(t, recovered, 3, 1, 2)
	backend.failNextSync(filePath)
	requireBudgetRunRefusal(t, recovered, family.owner, later, errMediumFault, family.second, family.parent)
	requireStoreFile(t, args.Store, budgetLedgerFileName, visible)

	// Neither a new legacy hold nor a legacy no-op end can skip the uncertain snapshot.
	backend.failNextSync(filePath)
	budgets := testBudgetAgentCall(family.owner.SidecarId, family.first.AgentId, args.Clock.Now())
	requireError(t, recovered.Hold(NewId(), budgets, 1), errMediumFault)
	backend.failNextSync(filePath)
	requireError(t, recovered.Release(NewId()), errMediumFault)
	requireStoreFile(t, args.Store, budgetLedgerFileName, visible)
	family.reserve(t, recovered, earlier, false, family.first, family.parent)
	family.reserve(t, recovered, later, false, family.second, family.parent)
	family.requireHeld(t, recovered, 3, 1, 2)
}

// Attempts a legacy operation through the private opener whose owner already expects V2.
func testBudgetLedgerLegacyFirst(args *BudgetLedgerArgs, owner budgetLedgerRunOwner, mutate func(*BudgetLedger) error) error {
	ledger, err := openBudgetLedgerForRun(args, owner)
	if err != nil {
		return err
	}
	return mutate(ledger)
}

// Neither a missing file, a restored V1 file nor a different V2 generation can reopen the write path.
func TestBudgetLedgerRunReservationRejectsMissingV2BeforeLegacyMutation(t *testing.T) {
	for _, hadLegacyFile := range []bool{false, true} {
		world := enrolledCrashWorld(t)
		instance := restartOpen(t, world, nil)
		t.Cleanup(instance.Close)
		args := testBudgetLedgerRunArgs(t, instance)
		family := newBudgetLedgerTestRunFamily()
		legacy := requireBudgetLedgerLegacyOpen(t, args)
		budgets := testBudgetAgentCall(family.owner.SidecarId, family.first.AgentId, args.Clock.Now())
		legacyId := NewId()
		var original []byte
		if hadLegacyFile {
			if err := legacy.Hold(legacyId, budgets, 1); err != nil {
				t.Fatal(err)
			}
			original = requireBudgetLedgerBytes(t, args.Store)
		}
		requireBudgetRunDirectoryFault(t, world, func() error { return family.initialize(legacy) })
		// Even the live first migration owner cannot use its old V1 memory when the V2 write is uncertain.
		visible := requireBudgetLedgerBytes(t, args.Store)
		requireBudgetRunDirectoryFault(t, world, func() error { return legacy.Settle(legacyId, 1) })
		requireStoreFile(t, args.Store, budgetLedgerFileName, visible)
		instance.Close()
		world.reboot(true)

		restarted := restartOpen(t, world, nil)
		t.Cleanup(restarted.Close)
		args = testBudgetLedgerRunArgs(t, restarted)
		for _, mutate := range []func(*BudgetLedger) error{
			func(ledger *BudgetLedger) error { return ledger.Hold(NewId(), budgets, 1) },
			func(ledger *BudgetLedger) error { return ledger.Settle(legacyId, 1) },
			func(ledger *BudgetLedger) error { return ledger.Release(NewId()) },
		} {
			requireError(t, testBudgetLedgerLegacyFirst(args, family.owner, mutate), ErrBudgetLedgerUnreadable)
		}
		_, err := readStoreFile(args.Store, budgetLedgerFileName)
		if hadLegacyFile {
			requireStoreFile(t, args.Store, budgetLedgerFileName, original)
		} else {
			requireError(t, err, ErrSidecarStoreAbsent)
		}
		// The synthetic owner can also prove that a structurally valid other-generation file is insufficient.
		other := newBudgetLedgerTestRunFamily()
		validLegacy := requireBudgetLedgerLegacyOpen(t, args)
		other.initializeForTest(t, validLegacy)
		otherFile := requireBudgetLedgerBytes(t, args.Store)
		requireError(t, testBudgetLedgerLegacyFirst(args, family.owner, func(ledger *BudgetLedger) error {
			return ledger.Release(NewId())
		}), ErrBudgetLedgerUnreadable)
		requireStoreFile(t, args.Store, budgetLedgerFileName, otherFile)
	}
}

// Open legacy holds and settled amounts survive V2 migration, restart, and legacy writes.
func TestBudgetLedgerRunReservationMigratesLiveLegacyRows(t *testing.T) {
	legacy, store, clock := newTestBudgetLedger(t)
	family := newBudgetLedgerTestRunFamily()
	budgets := testBudgetAgentCall(family.owner.SidecarId, family.first.AgentId, clock.Now())
	open, settled := NewId(), NewId()
	if err := legacy.Hold(open, budgets, 2); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Hold(settled, budgets, 3); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Settle(settled, 1); err != nil {
		t.Fatal(err)
	}
	clock.advance(time.Minute)
	args := &BudgetLedgerArgs{Store: store, Clock: clock}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(requireBudgetLedgerBytes(t, store), &fields); err != nil {
		t.Fatal(err)
	}
	reordered := fmt.Sprintf("{\n  \"holds\": %s, \"version\": %s, \"tallies\": %s\n}", fields["holds"], fields["version"], fields["tallies"])
	writeStoreFile(t, store, budgetLedgerFileName, []byte(reordered))
	legacy = requireBudgetLedgerLegacyOpen(t, args)
	legacy.stateLock.Lock()
	original := legacy.copyState()
	legacy.stateLock.Unlock()
	family.initializeForTest(t, legacy)
	attempt := testBudgetLedgerRunAttempt(family.first, 2)
	family.reserve(t, legacy, attempt, true, family.first, family.parent)
	if outdated, err := NewBudgetLedger(args); outdated != nil || !errors.Is(err, ErrBudgetLedgerUnreadable) {
		t.Fatalf("legacy format accepted V2: %v", err)
	}
	recovered := family.open(t, args)
	if !reflect.DeepEqual(original.Holds, recovered.state.Holds) || !reflect.DeepEqual(original.Tallies, recovered.state.Tallies) {
		t.Fatal("migration changed the legacy rows")
	}
	later := NewId()
	if err := recovered.Hold(later, budgets, 4); err != nil {
		t.Fatal(err)
	}
	if err := recovered.Settle(later, 3); err != nil {
		t.Fatal(err)
	}
	if err := recovered.Release(open); err != nil {
		t.Fatal(err)
	}
	// The legacy id namespace cannot remove the run receipt.
	if err := recovered.Release(attempt.AttemptId); err != nil {
		t.Fatal(err)
	}
	if len(recovered.state.Holds) != 0 {
		t.Fatal("legacy holds did not end")
	}
	for index, tally := range recovered.state.Tallies {
		old := original.Tallies[index]
		if tally.Budget != old.Budget || tally.Window != old.Window || tally.EndsMs != old.EndsMs ||
			tally.HeldNanoUsd != 0 || tally.SettledNanoUsd != 4 {
			t.Errorf("legacy tally %d was not carried through its original window", index)
		}
	}
	reopened := family.open(t, args)
	family.reserve(t, reopened, attempt, false, family.first, family.parent)
	family.requireHeld(t, reopened, 2, 2, 0)
}

// A sealed V1 snapshot with null rows, missing references or an inconsistent sum cannot be migrated.
func TestBudgetLedgerRunReservationRejectsInvalidLegacyRows(t *testing.T) {
	for _, planted := range []string{
		`{"version":1,"tallies":[null],"holds":[]}`,
		`{"version":1,"tallies":[],"holds":[null]}`,
		`{"version":1,"tallies":[],"holds":[{"call":"hold","tallies":["missing"],"amount_nano_usd":1,"held_ms":0}]}`,
		`{"version":1,"tallies":[{"budget":"agent","window":"day","held_nano_usd":1,"settled_nano_usd":0,"ends_ms":0,"changed_ms":0}],"holds":[]}`,
	} {
		_, store, clock := newTestBudgetLedger(t)
		writeStoreFile(t, store, budgetLedgerFileName, []byte(planted))
		legacy := requireBudgetLedgerLegacyOpen(t, &BudgetLedgerArgs{Store: store, Clock: clock})
		family := newBudgetLedgerTestRunFamily()
		requireError(t, family.initialize(legacy), ErrBudgetLedgerUnreadable)
		requireStoreFile(t, store, budgetLedgerFileName, []byte(planted))
	}
}

// Missing amounts and parents are unknown. The sealed input must have one exact descriptor per run.
func TestBudgetLedgerRunReservationRejectsIncompleteV2(t *testing.T) {
	ledger, store, clock := newTestBudgetLedger(t)
	family := newBudgetLedgerTestRunFamily()
	family.initializeForTest(t, ledger)
	args := &BudgetLedgerArgs{Store: store, Clock: clock}
	family.open(t, args)
	original := requireBudgetLedgerBytes(t, store)
	parentField := fmt.Sprintf(`"parent_run_id":%q,`, (Id{}).String())
	for _, field := range []struct{ original, null string }{
		{original: parentField, null: `"parent_run_id":null,`},
		{original: `"held_nano_usd":0,`, null: `"held_nano_usd":null,`},
		{original: `,"settled_nano_usd":0`, null: `,"settled_nano_usd":null`},
	} {
		if !bytes.Contains(original, []byte(field.original)) {
			t.Fatalf("missing fixture field %s", field.original)
		}
		for _, replacement := range []string{"", field.null} {
			planted := bytes.Replace(original, []byte(field.original), []byte(replacement), 1)
			writeStoreFile(t, store, budgetLedgerFileName, planted)
			opened, err := openBudgetLedgerForRun(args, family.owner)
			if opened != nil || !errors.Is(err, ErrBudgetLedgerUnreadable) {
				t.Fatalf("accepted incomplete V2 field %s: %v", field.original, err)
			}
			requireStoreFile(t, store, budgetLedgerFileName, planted)
		}
	}
	for _, clone := range []budgetLedgerRunScope{
		{RunId: family.parent.RunId, AgentId: family.parent.AgentId, BudgetId: family.parent.BudgetId, CapNanoUsd: 4},
		{RunId: family.parent.RunId, AgentId: family.first.AgentId, BudgetId: family.parent.BudgetId, CapNanoUsd: 3},
	} {
		file := budgetLedgerRunFile{budgetLedgerState: &budgetLedgerState{}}
		if err := json.Unmarshal(original, &file); err != nil {
			t.Fatal(err)
		}
		file.RunBudget.Tallies = append(file.RunBudget.Tallies, budgetLedgerRunTally{Scope: clone})
		planted, err := json.Marshal(file)
		if err != nil {
			t.Fatal(err)
		}
		writeStoreFile(t, store, budgetLedgerFileName, planted)
		opened, err := openBudgetLedgerForRun(args, family.owner)
		if opened != nil || !errors.Is(err, ErrBudgetLedgerUnreadable) {
			t.Fatalf("accepted two descriptors for one run: %v", err)
		}
		requireStoreFile(t, store, budgetLedgerFileName, planted)
	}
	file := budgetLedgerRunFile{budgetLedgerState: &budgetLedgerState{}}
	if err := json.Unmarshal(original, &file); err != nil {
		t.Fatal(err)
	}
	// A wrapped sum would match the explicit zero held balance in the corrupted snapshot.
	hash, err := budgetLedgerRunScopeHash([]budgetLedgerRunScope{family.parent})
	if err != nil {
		t.Fatal(err)
	}
	file.RunBudget.Receipts = []budgetLedgerRunReceipt{
		{Owner: family.owner, Attempt: testBudgetLedgerRunAttempt(family.parent, ^uint64(0)), RunIds: []Id{family.parent.RunId}, ScopeSha256: hash},
		{Owner: family.owner, Attempt: testBudgetLedgerRunAttempt(family.parent, 1), RunIds: []Id{family.parent.RunId}, ScopeSha256: hash},
	}
	planted, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	writeStoreFile(t, store, budgetLedgerFileName, planted)
	opened, err := openBudgetLedgerForRun(args, family.owner)
	if opened != nil || !errors.Is(err, ErrBudgetLedgerUnreadable) {
		t.Fatalf("accepted an overflowing held sum: %v", err)
	}
	requireStoreFile(t, store, budgetLedgerFileName, planted)
}

// Exact receipt replay remains bounded and survives ordinary legacy retention and writes.
func TestBudgetLedgerRunReservationPreservesReceiptsAtBounds(t *testing.T) {
	ledger, store, clock := newTestBudgetLedger(t)
	family := newBudgetLedgerTestRunFamily()
	ledger.settings.LedgerHoldMaxCount = 2
	family.initializeForTest(t, ledger)
	first := testBudgetLedgerRunAttempt(family.first, 1)
	second := testBudgetLedgerRunAttempt(family.second, 1)
	family.reserve(t, ledger, first, true, family.first, family.parent)
	family.reserve(t, ledger, second, true, family.second, family.parent)
	before := requireBudgetLedgerBytes(t, store)
	requireBudgetRunRefusal(t, ledger, family.owner, testBudgetLedgerRunAttempt(family.parent, 1), ErrBudgetLedgerFull, family.parent)
	requireStoreFile(t, store, budgetLedgerFileName, before)
	family.reserve(t, ledger, first, false, family.first, family.parent)

	// Exercise unrelated legacy writes after their old retention cutoff, with room for those rows.
	clock.advance(ledger.settings.LedgerRetention + time.Hour)
	ledger.settings.LedgerHoldMaxCount++
	legacyId := NewId()
	budgets := testBudgetAgentCall(family.owner.SidecarId, family.first.AgentId, clock.Now())
	if err := ledger.Hold(legacyId, budgets, 1); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Release(legacyId); err != nil {
		t.Fatal(err)
	}
	family.reserve(t, ledger, second, false, family.second, family.parent)
	family.requireHeld(t, ledger, 2, 1, 1)

	// Reuse the measured byte length as the exact cutoff. One more receipt cannot fit.
	before = requireBudgetLedgerBytes(t, store)
	ledger.settings.LedgerMaxByteCount = len(before)
	requireBudgetRunRefusal(t, ledger, family.owner, testBudgetLedgerRunAttempt(family.parent, 1), ErrBudgetLedgerFull, family.parent)
	requireStoreFile(t, store, budgetLedgerFileName, before)
	family.requireHeld(t, ledger, 2, 1, 1)
}

// The intact legacy writer used explicit amounts; the private paths must never supply missing ones.
func TestBudgetLedgerRunReservationRejectsSparseLegacyCounters(t *testing.T) {
	legacy, store, clock := newTestBudgetLedger(t)
	family := newBudgetLedgerTestRunFamily()
	budgets := testBudgetAgentCall(family.owner.SidecarId, family.first.AgentId, clock.Now())
	settled := NewId()
	if err := legacy.Hold(settled, budgets, 1); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Settle(settled, 1); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Hold(NewId(), budgets, 1); err != nil {
		t.Fatal(err)
	}
	originalV1 := requireBudgetLedgerBytes(t, store)
	args := &BudgetLedgerArgs{Store: store, Clock: clock}
	for _, name := range []string{"held_nano_usd", "settled_nano_usd"} {
		for _, replacement := range []string{"", fmt.Sprintf("\"%s\":null,", name)} {
			planted := plantBudgetLedgerField(t, originalV1, fmt.Sprintf("\"%s\":1,", name), replacement)
			writeStoreFile(t, store, budgetLedgerFileName, planted)
			decoded := requireBudgetLedgerLegacyOpen(t, args)
			requireError(t, family.initialize(decoded), ErrBudgetLedgerUnreadable)
			requireStoreFile(t, store, budgetLedgerFileName, planted)
		}
	}
	writeStoreFile(t, store, budgetLedgerFileName, originalV1)
	restored := requireBudgetLedgerLegacyOpen(t, args)
	family.initializeForTest(t, restored)
	originalV2 := requireBudgetLedgerBytes(t, store)
	for _, name := range []string{"held_nano_usd", "settled_nano_usd"} {
		for _, replacement := range []string{"", fmt.Sprintf("\"%s\":null,", name)} {
			planted := plantBudgetLedgerField(t, originalV2, fmt.Sprintf("\"%s\":1,", name), replacement)
			requireBudgetLedgerRejectsV2(t, args, family.owner, planted)
		}
	}
}

// Refuses a storage change if a fixture's field did not exist in the real writer encoding.
func plantBudgetLedgerField(t *testing.T, original []byte, old, replacement string) []byte {
	t.Helper()
	if !bytes.Contains(original, []byte(old)) {
		t.Fatalf("missing fixture field %s", old)
	}
	return bytes.Replace(original, []byte(old), []byte(replacement), 1)
}

// Seals a planted snapshot the same way as ordinary state and proves refusal preserves its bytes.
func requireBudgetLedgerRejectsV2(t *testing.T, args *BudgetLedgerArgs, owner budgetLedgerRunOwner, planted []byte) {
	t.Helper()
	writeStoreFile(t, args.Store, budgetLedgerFileName, planted)
	opened, err := openBudgetLedgerForRun(args, owner)
	if opened != nil || !errors.Is(err, ErrBudgetLedgerUnreadable) {
		t.Fatalf("accepted damaged V2 evidence: %v", err)
	}
	requireStoreFile(t, args.Store, budgetLedgerFileName, planted)
}

// An otherwise matching receipt must fit its run scope after settled spending.
func TestBudgetLedgerRunReservationRejectsImpossibleHolds(t *testing.T) {
	ledger, store, clock := newTestBudgetLedger(t)
	family := newBudgetLedgerTestRunFamily()
	family.initializeForTest(t, ledger)
	attempt := testBudgetLedgerRunAttempt(family.parent, 3)
	family.reserve(t, ledger, attempt, true, family.parent)
	original := requireBudgetLedgerBytes(t, store)
	args := &BudgetLedgerArgs{Store: store, Clock: clock}
	for _, balances := range []struct{ held, settled uint64 }{{held: 4, settled: 0}, {held: 3, settled: 1}} {
		file := budgetLedgerRunFile{budgetLedgerState: &budgetLedgerState{}}
		if err := json.Unmarshal(original, &file); err != nil {
			t.Fatal(err)
		}
		file.RunBudget.Tallies[0].HeldNanoUsd = balances.held
		file.RunBudget.Tallies[0].SettledNanoUsd = balances.settled
		file.RunBudget.Receipts[0].Attempt.AmountNanoUsd = balances.held
		planted, err := json.Marshal(file)
		if err != nil {
			t.Fatal(err)
		}
		requireBudgetLedgerRejectsV2(t, args, family.owner, planted)
	}

	// Settled spending can be above the cap. With no pending hold, that is a known exhausted scope.
	file := budgetLedgerRunFile{budgetLedgerState: &budgetLedgerState{}}
	if err := json.Unmarshal(original, &file); err != nil {
		t.Fatal(err)
	}
	file.RunBudget.Tallies[0].HeldNanoUsd = 0
	file.RunBudget.Tallies[0].SettledNanoUsd = 4
	file.RunBudget.Receipts = []budgetLedgerRunReceipt{}
	data, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	writeStoreFile(t, store, budgetLedgerFileName, data)
	opened := family.open(t, args)
	requireBudgetRunRefusal(t, opened, family.owner, testBudgetLedgerRunAttempt(family.parent, 1), ErrBudgetExceeded, family.parent)
	requireStoreFile(t, store, budgetLedgerFileName, data)
}

// Changing one ancestor under its old run id invalidates the receipt already held against it.
func TestBudgetLedgerRunReservationRejectsChangedReceiptScope(t *testing.T) {
	ledger, store, clock := newTestBudgetLedger(t)
	family := newBudgetLedgerTestRunFamily()
	family.initializeForTest(t, ledger)
	attempt := testBudgetLedgerRunAttempt(family.first, 1)
	family.reserve(t, ledger, attempt, true, family.first, family.parent)
	original := requireBudgetLedgerBytes(t, store)
	args := &BudgetLedgerArgs{Store: store, Clock: clock}
	for _, alter := range []func(*budgetLedgerRunScope){
		func(scope *budgetLedgerRunScope) { scope.AgentId = NewId() },
		func(scope *budgetLedgerRunScope) { scope.BudgetId = NewId() },
		func(scope *budgetLedgerRunScope) { scope.CapNanoUsd++ },
	} {
		file := budgetLedgerRunFile{budgetLedgerState: &budgetLedgerState{}}
		if err := json.Unmarshal(original, &file); err != nil {
			t.Fatal(err)
		}
		alter(&file.RunBudget.Tallies[0].Scope)
		planted, err := json.Marshal(file)
		if err != nil {
			t.Fatal(err)
		}
		requireBudgetLedgerRejectsV2(t, args, family.owner, planted)
	}
}

// Decoding must never erase ambiguous or unsupported fields from authenticated V2 state.
func TestBudgetLedgerRunReservationRejectsAmbiguousV2Encoding(t *testing.T) {
	ledger, store, clock := newTestBudgetLedger(t)
	family := newBudgetLedgerTestRunFamily()
	family.initializeForTest(t, ledger)
	family.reserve(t, ledger, testBudgetLedgerRunAttempt(family.first, 1), true, family.first, family.parent)
	original := requireBudgetLedgerBytes(t, store)
	args := &BudgetLedgerArgs{Store: store, Clock: clock}
	for _, field := range []struct{ old, plant string }{
		{old: "\"settled_nano_usd\":0", plant: "\"settled_nano_usd\":1,\"settled_nano_usd\":0"},
		{old: "\"settled_nano_usd\":0", plant: "\"Settled_Nano_Usd\":0"},
		{old: "\"run_budget\":{", plant: "\"run_budget\":{\"unrecognized_accounting\":1,"},
	} {
		planted := plantBudgetLedgerField(t, original, field.old, field.plant)
		requireBudgetLedgerRejectsV2(t, args, family.owner, planted)
	}
}
