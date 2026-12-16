//go:build !ios_extension && !sidecar_http && !js

// The synthetic V3 owner keeps one sealed file and an independently held fixture authority.

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"sync"
	"testing"
)

// Which durable file step pauses in a concurrency fixture.
type settlementStoreWriteStep uint8

const (
	settlementStoreDirectorySync settlementStoreWriteStep = iota
	settlementStoreRename
)

// One deterministic stop at the actual ledger rename or directory sync.
type settlementStoreGate struct {
	SidecarStoreBackend
	stateLock sync.Mutex
	path      string
	step      settlementStoreWriteStep
	entered   chan struct{}
	release   chan struct{}
}

// Arms the next matching durable file step and provides teardown even on test failure.
func (self *settlementStoreGate) arm(t *testing.T, path string, step settlementStoreWriteStep) (<-chan struct{}, func()) {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.path != "" {
		t.Fatal("a file step is already armed")
	}
	entered, release := make(chan struct{}), make(chan struct{})
	self.path, self.step, self.entered, self.release = path, step, entered, release
	var once sync.Once
	resume := func() {
		once.Do(func() { close(release) })
	}
	t.Cleanup(resume)
	return entered, resume
}

// Stops before the selected backend call, once, for the exact ledger path.
func (self *settlementStoreGate) pause(path string, step settlementStoreWriteStep) {
	self.stateLock.Lock()
	var entered, release chan struct{}
	if self.path == path && self.step == step {
		entered, release = self.entered, self.release
		self.path, self.entered, self.release = "", nil, nil
	}
	self.stateLock.Unlock()
	if entered != nil {
		close(entered)
		<-release
	}
}

// Pauses the next matching directory sync after the file and rename steps.
func (self *settlementStoreGate) SyncDirectory(path string) error {
	self.pause(path, settlementStoreDirectorySync)
	return self.SidecarStoreBackend.SyncDirectory(path)
}

// Wraps a temporary file so the owner can be parked before the durable rename.
func (self *settlementStoreGate) CreateTemp() (SidecarStoreBackendFile, error) {
	file, err := self.SidecarStoreBackend.CreateTemp()
	if err != nil {
		return nil, err
	}
	return &settlementStoreGatedFile{SidecarStoreBackendFile: file, gate: self}, nil
}

// A real temporary file with a test barrier at its final path.
type settlementStoreGatedFile struct {
	SidecarStoreBackendFile
	gate *settlementStoreGate
}

// Pauses at the selected final path before replacing its durable bytes.
func (self *settlementStoreGatedFile) Rename(path string) error {
	self.gate.pause(path, settlementStoreRename)
	return self.SidecarStoreBackendFile.Rename(path)
}

// Private fixture balances. A third receipt, if present, belongs to an independent root.
type settlementStoreBalances struct {
	cap, prior, first, second, third uint64
}

// The mutable fixture owner, original exact bindings, and independent retained authority.
type settlementStoreFixture struct {
	world       *crashWorld
	gate        *settlementStoreGate
	faults      *syncFaultBackend
	instance    *SidecarInstance
	args        *BudgetLedgerArgs
	settings    *BudgetSettings
	predecessor *BudgetLedger
	baseline    []byte
	v1          []byte
	family      budgetLedgerTestRunFamily
	signer      budgetRunSettlementFixture
	bindings    []budgetRunSettlementStoredBinding
	authority   *budgetRunSettlementAuthority
}

// Opens the local medium and exact sealed ledger's directory under a single fixture instance.
func (self *settlementStoreFixture) openMedium(t *testing.T) {
	t.Helper()
	self.instance = newInstanceOn(t, self.gate, self.world.keyStore())
	if err := self.instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	self.args = testBudgetLedgerRunArgs(t, self.instance)
	self.args.Settings = self.settings
}

// Takes one genuine populated V2 baseline from the existing qualified writer and real sealed store.
func newSettlementStoreFixture(t *testing.T, balances settlementStoreBalances) *settlementStoreFixture {
	t.Helper()
	world := enrolledCrashWorld(t)
	backend := &syncFaultBackend{SidecarStoreBackend: &crashBackend{world: world}}
	fixture := &settlementStoreFixture{
		world: world, faults: backend, gate: &settlementStoreGate{SidecarStoreBackend: backend},
		settings: DefaultBudgetSettings(), family: newBudgetLedgerTestRunFamily(),
	}
	fixture.openMedium(t)
	ledger := requireBudgetLedgerLegacyOpen(t, fixture.args)
	legacyBudget := testBudgetAgentCall(fixture.family.owner.SidecarId, fixture.family.first.AgentId, fixture.args.Clock.Now())
	if err := ledger.Hold(NewId(), legacyBudget, 10); err != nil {
		t.Fatal(err)
	}
	fixture.v1 = requireBudgetLedgerBytes(t, fixture.args.Store)
	fixture.family.parent.CapNanoUsd = balances.cap
	fixture.family.first.CapNanoUsd = 200
	fixture.family.second.CapNanoUsd = 200
	fixture.family.initializeForTest(t, ledger)
	thirdScope := budgetLedgerRunScope{RunId: NewId(), AgentId: NewId(), BudgetId: NewId(), CapNanoUsd: 100}
	if balances.prior != 0 || balances.third != 0 {
		if err := func() error {
			ledger.stateLock.Lock()
			defer ledger.stateLock.Unlock()
			state := ledger.copyState()
			state.runBudget.Tallies[0].SettledNanoUsd = balances.prior
			if balances.third != 0 {
				state.runBudget.Tallies = append(state.runBudget.Tallies, budgetLedgerRunTally{Scope: thirdScope})
			}
			return ledger.save(state)
		}(); err != nil {
			t.Fatal(err)
		}
	}
	firstAttempt := testBudgetLedgerRunAttempt(fixture.family.first, balances.first)
	secondAttempt := testBudgetLedgerRunAttempt(fixture.family.second, balances.second)
	receipts := []budgetLedgerRunReceipt{
		fixture.family.reserve(t, ledger, firstAttempt, true, fixture.family.first, fixture.family.parent),
		fixture.family.reserve(t, ledger, secondAttempt, true, fixture.family.second, fixture.family.parent),
	}
	if balances.third != 0 {
		attempt := testBudgetLedgerRunAttempt(thirdScope, balances.third)
		receipts = append(receipts, fixture.family.reserve(t, ledger, attempt, true, thirdScope))
	}
	seed := sha256.Sum256([]byte("synthetic durable run settlement facts"))
	fixture.signer = budgetRunSettlementFixture{authorityId: NewId(), key: ed25519.NewKeyFromSeed(seed[:])}
	for _, receipt := range receipts {
		operationId := NewId()
		fixture.bindings = append(fixture.bindings, budgetRunSettlementStoredBinding{
			AuthorityId: fixture.signer.authorityId, OperationId: operationId, Receipt: receipt,
		})
		fixture.signer.state.bindings = append(fixture.signer.state.bindings, budgetRunSettlementBinding{
			key: budgetRunSettlementKey{authorityId: fixture.signer.authorityId, operationId: operationId}, receipt: receipt,
		})
	}
	fixture.predecessor = ledger
	fixture.baseline = requireBudgetLedgerBytes(t, fixture.args.Store)
	fixture.pin(t)
	return fixture
}

// Pins the independent fixture authority for exactly the original baseline and binding table.
func (self *settlementStoreFixture) pin(t *testing.T) {
	t.Helper()
	bindings, err := json.Marshal(self.bindings)
	if err != nil {
		t.Fatal(err)
	}
	verifier := self.signer
	self.authority = &budgetRunSettlementAuthority{
		budgetRunSettlementFrontier: budgetRunSettlementFrontier{floor: budgetRunSettlementFloor{
			owner: self.family.owner, genesisId: NewId(), baselineHash: budgetRunSettlementBytesHash(self.baseline),
			bindingsHash: budgetRunSettlementBytesHash(bindings),
		}},
		verify: func(envelope budgetRunSettlementEnvelope) (budgetRunSettlementVerifiedFact, error) {
			return verifier.verify(envelope.Payload, envelope.Signature)
		},
	}
}

// The usual room and hold values for a two-child private run.
func standardSettlementStoreFixture(t *testing.T) *settlementStoreFixture {
	t.Helper()
	return newSettlementStoreFixture(t, settlementStoreBalances{cap: 100, first: 30, second: 40})
}

// Runs the private handoff and its first actual sealed V3 commit.
func (self *settlementStoreFixture) migrate(t *testing.T) *budgetRunSettlementStore {
	t.Helper()
	store, err := migrateBudgetRunSettlementStore(self.predecessor, self.authority, self.bindings)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// Signs strict fixture claims without visiting a provider or service.
func (self *settlementStoreFixture) evidence(t *testing.T, index int, origin, outcome string, amount *int64) budgetRunSettlementEnvelope {
	t.Helper()
	message := self.signer.message(index, origin, outcome, amount)
	payload, signature := signBudgetRunSettlementTestMessage(t, self.signer.key, message)
	return budgetRunSettlementEnvelope{Payload: payload, Signature: signature}
}

// Issues a complete batch at the exact currently acknowledged predecessor.
func (self *settlementStoreFixture) issue(t *testing.T, evidence ...budgetRunSettlementEnvelope) budgetRunSettlementHead {
	t.Helper()
	head, err := self.authority.issue(NewId(), self.authority.frontier().acknowledged, evidence)
	if err != nil {
		t.Fatal(err)
	}
	return head
}

// Redrives the positively synced owner and verifies the tagged current result.
func requireSettlementStoreConfirm(t *testing.T, store *budgetRunSettlementStore) budgetRunSettlementPublication {
	t.Helper()
	publication, err := store.confirm()
	if err != nil {
		t.Fatal(err)
	}
	current, err := store.current()
	if err != nil || !reflect.DeepEqual(current, publication) || publication.owner != store.floor.owner ||
		publication.head != store.authority.frontier().acknowledged {
		t.Fatalf("current result does not name the acknowledged checkpoint: %v", err)
	}
	return publication
}

// Opens a new owner over the same medium and held fixture authority.
func (self *settlementStoreFixture) reopen(t *testing.T) *budgetRunSettlementStore {
	t.Helper()
	self.instance.Close()
	self.openMedium(t)
	store, err := openBudgetRunSettlementStore(self.args, self.authority)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.current(); !errors.Is(err, errBudgetRunSettlementFrontier) {
		t.Fatalf("cold V3 owner reported available room: %v", err)
	}
	return store
}

// Reads exact V3 evidence bytes for the corruption and migration controls.
func (self *settlementStoreFixture) file(t *testing.T) budgetRunSettlementFile {
	t.Helper()
	var file budgetRunSettlementFile
	if err := json.Unmarshal(requireBudgetLedgerBytes(t, self.args.Store), &file); err != nil {
		t.Fatal(err)
	}
	return file
}

// Writes exact typed fixture bytes independently of production writer approval.
func (self *settlementStoreFixture) plant(t *testing.T, file budgetRunSettlementFile) []byte {
	t.Helper()
	bytes, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	writeStoreFile(t, self.args.Store, budgetLedgerFileName, bytes)
	return bytes
}

// The fixture's exact durable ledger path for directory sync injection.
func settlementStoreFilePath() string {
	return networkFilePath(testNetworkId, budgetComponentName+"/"+budgetLedgerFileName)
}

// A V3 wrapper preserves each originally admitted receipt and legacy row and still enforces V2 caps.
func TestBudgetRunSettlementStoreRequiresExactV2Baseline(t *testing.T) {
	fixture := standardSettlementStoreFixture(t)
	// Leave the second reservation deliberately unbound.
	fixture.bindings = fixture.bindings[:1]
	fixture.pin(t)
	for _, change := range []func(*budgetRunSettlementFloor){
		func(floor *budgetRunSettlementFloor) {
			floor.baselineHash = budgetRunSettlementBytesHash([]byte("other baseline"))
		},
		func(floor *budgetRunSettlementFloor) { floor.owner.GenerationId = NewId() },
		func(floor *budgetRunSettlementFloor) {
			floor.bindingsHash = budgetRunSettlementBytesHash([]byte("other operation binding"))
		},
	} {
		original := fixture.authority.floor
		change(&fixture.authority.floor)
		if store, err := migrateBudgetRunSettlementStore(fixture.predecessor, fixture.authority, fixture.bindings); store != nil || err == nil {
			t.Fatal("migration used an independently different baseline or owner")
		}
		requireStoreFile(t, fixture.args.Store, budgetLedgerFileName, fixture.baseline)
		if fixture.predecessor.runBudgetRetired || fixture.authority.active {
			t.Fatal("a failed baseline preflight retired its owner")
		}
		fixture.authority.floor = original
	}

	// Plant an otherwise matching V2 receipt set whose original holds exceed the original cap.
	invalid := budgetLedgerRunFile{budgetLedgerState: &budgetLedgerState{}}
	if err := json.Unmarshal(fixture.baseline, &invalid); err != nil {
		t.Fatal(err)
	}
	parent := &invalid.RunBudget.Tallies[0].Scope
	parent.CapNanoUsd = 69
	for index := range invalid.RunBudget.Receipts {
		hash, err := budgetLedgerRunScopeHash([]budgetLedgerRunScope{invalid.RunBudget.Tallies[index+1].Scope, *parent})
		if err != nil {
			t.Fatal(err)
		}
		invalid.RunBudget.Receipts[index].ScopeSha256 = hash
	}
	raw, err := json.Marshal(invalid)
	if err != nil {
		t.Fatal(err)
	}
	invalidBindings := slices.Clone(fixture.bindings)
	invalidBindings[0].Receipt = invalid.RunBudget.Receipts[0]
	bindingBytes, err := json.Marshal(invalidBindings)
	if err != nil {
		t.Fatal(err)
	}
	floor := fixture.authority.floor
	floor.baselineHash, floor.bindingsHash = budgetRunSettlementBytesHash(raw), budgetRunSettlementBytesHash(bindingBytes)
	probe := budgetRunSettlementStore{store: fixture.args.Store, settings: fixture.settings, authority: fixture.authority, floor: floor}
	if _, err := probe.prepareGenesis(raw, invalidBindings); !errors.Is(err, ErrBudgetLedgerUnreadable) {
		t.Fatalf("V3 admitted an originally over-cap V2 hold: %v", err)
	}

	store := fixture.migrate(t)
	file := fixture.file(t)
	if !bytes.Equal(file.Baseline, fixture.baseline) {
		t.Fatal("V3 changed the V2 admission bytes or legacy rows")
	}
	publication := requireSettlementStoreConfirm(t, store)
	for index, original := range fixture.signer.state.bindings {
		if !sameBudgetRunSettlementReceipt(publication.result.state.attempts[index].receipt, original.receipt) {
			t.Fatal("an acknowledged receipt changed during conversion")
		}
	}
	amount := int64(20)
	fixture.issue(t, fixture.evidence(t, 0, "operation", "settled", &amount))
	publication = requireSettlementStoreConfirm(t, store)
	requireBudgetRunSettlementScope(t, publication.result, 0, 40, 20, 40, 0, true)
	if len(publication.result.state.attempts[1].holds) != 2 {
		t.Fatal("an unbound receipt lost its memberships")
	}
}

// After a whole overrun the other receipt remains held across cold reopen and duplicate delivery.
func TestBudgetRunSettlementStoreReopensOverhang(t *testing.T) {
	for _, outcome := range []string{"settled", "void"} {
		fixture := standardSettlementStoreFixture(t)
		store := fixture.migrate(t)
		whole, later := int64(120), int64(20)
		head := fixture.issue(t, fixture.evidence(t, 0, "operation", "settled", &whole))
		requireSettlementStoreConfirm(t, store)
		store = fixture.reopen(t)
		current := requireSettlementStoreConfirm(t, store)
		requireBudgetRunSettlementScope(t, current.result, 0, 40, 120, 0, 20, true)
		if current.head != head || current.result.state.attempts[0].accounted.amountNanoUsd != 120 {
			t.Fatal("reopen lost the whole committed amount")
		}
		if duplicate := fixture.issue(t, fixture.evidence(t, 0, "booked_charge", "settled", &whole)); duplicate != head {
			t.Fatal("equivalent proof grew history")
		}
		requireSettlementStoreConfirm(t, store)
		if len(fixture.file(t).Batches) != 1 {
			t.Fatal("equivalent observation added a durable batch")
		}
		want := uint64(120)
		var amount *int64
		if outcome == "settled" {
			want, amount = 140, &later
		}
		fixture.issue(t, fixture.evidence(t, 1, "operation", outcome, amount))
		recovered := requireSettlementStoreConfirm(t, store)
		requireBudgetRunSettlementScope(t, recovered.result, 0, 0, want, 0, want-100, true)
		for index, original := range fixture.signer.state.bindings {
			if !sameBudgetRunSettlementReceipt(recovered.result.state.attempts[index].receipt, original.receipt) {
				t.Fatal("settlement lost an original acknowledged receipt")
			}
		}
	}
}

// The V3 format's exact maximum survives reopen with the same durable checkpoint.
func TestBudgetRunSettlementStorePreservesFormatChargeCeiling(t *testing.T) {
	fixture := standardSettlementStoreFixture(t)
	store := fixture.migrate(t)
	maximum := int64(1<<53 - 1)
	head := fixture.issue(t, fixture.evidence(t, 0, "operation", "settled", &maximum))
	requireSettlementStoreConfirm(t, store)
	persisted := requireBudgetLedgerBytes(t, fixture.args.Store)
	frontier := fixture.authority.frontier()

	aboveMaximum := maximum + 1
	proof := fixture.evidence(t, 1, "operation", "settled", &aboveMaximum)
	if got, err := fixture.authority.issue(NewId(), head, []budgetRunSettlementEnvelope{proof}); got != (budgetRunSettlementHead{}) || !errors.Is(err, errBudgetRunSettlementEvidence) {
		t.Fatalf("a charge above the V3 ceiling advanced issuance: %+v, %v", got, err)
	}
	if fixture.authority.frontier() != frontier {
		t.Fatal("a refused charge changed the frontier")
	}
	requireStoreFile(t, fixture.args.Store, budgetLedgerFileName, persisted)

	fixture.settings = nil
	reopened := requireSettlementStoreConfirm(t, fixture.reopen(t))
	if reopened.head != head || fixture.authority.frontier() != frontier {
		t.Fatal("reopen changed the durable V3 checkpoint")
	}
	requireBudgetRunSettlementScope(t, reopened.result, 0, 40, uint64(maximum), 0, uint64(maximum)-100, true)
	requireStoreFile(t, fixture.args.Store, budgetLedgerFileName, persisted)
}

// Reopen distinguishes an originally disputed batch from a contradiction after application.
func TestBudgetRunSettlementStorePreservesDisputeChronology(t *testing.T) {
	for _, simultaneous := range []bool{true, false} {
		fixture := standardSettlementStoreFixture(t)
		store := fixture.migrate(t)
		amount := int64(20)
		charge := fixture.evidence(t, 0, "operation", "settled", &amount)
		void := fixture.evidence(t, 0, "operation", "void", nil)
		if simultaneous {
			fixture.issue(t, charge, void)
		} else {
			fixture.issue(t, charge)
			requireSettlementStoreConfirm(t, store)
			fixture.issue(t, void)
		}
		requireSettlementStoreConfirm(t, store)
		store = fixture.reopen(t)
		current := requireSettlementStoreConfirm(t, store)
		held, settled := uint64(40), uint64(20)
		if simultaneous {
			held, settled = 70, 0
		}
		requireBudgetRunSettlementScope(t, current.result, 0, held, settled, 0, 0, false)
		if len(current.result.state.attempts[0].observed) != 2 {
			t.Fatal("cold replay erased the dispute")
		}
		fixture.issue(t, void)
		side := requireSettlementStoreConfirm(t, store)
		if !reflect.DeepEqual(current, side) {
			t.Fatal("one-sided replay changed disputed accounting")
		}
		file := fixture.file(t)
		if simultaneous {
			// Both genuine facts are present, but the authorized grouping changed.
			first := file.Batches[0]
			first.Evidence = first.Evidence[:1]
			head, _, err := first.encode()
			if err != nil {
				t.Fatal(err)
			}
			second := budgetRunSettlementBatch{Id: NewId(), Sequence: 2, Previous: head.hash, Evidence: []budgetRunSettlementEnvelope{void}}
			file.Batches = []budgetRunSettlementBatch{first, second}
		} else {
			file.Batches[0], file.Batches[1] = file.Batches[1], file.Batches[0]
		}
		planted := fixture.plant(t, file)
		if opened, err := openBudgetRunSettlementStore(fixture.args, fixture.authority); opened != nil || err == nil {
			t.Fatal("the issued frontier accepted a changed batch history")
		}
		requireStoreFile(t, fixture.args.Store, budgetLedgerFileName, planted)
	}
}

// Overflow leaves full authenticated evidence pending and cannot block an independent root.
func TestBudgetRunSettlementStorePreservesOverflowEvidence(t *testing.T) {
	for _, outcome := range []string{"settled", "void"} {
		max := ^uint64(0)
		fixture := newSettlementStoreFixture(t, settlementStoreBalances{cap: max, prior: max - 10, first: 6, second: 4, third: 7})
		store := fixture.migrate(t)
		whole, otherAmount := int64(20), int64(9)
		var other *int64
		var want uint64
		if outcome == "settled" {
			other, want = &otherAmount, 9
		}
		fixture.issue(t, fixture.evidence(t, 0, "operation", "settled", &whole), fixture.evidence(t, 2, "operation", outcome, other))
		requireSettlementStoreConfirm(t, store)
		replayed := requireSettlementStoreConfirm(t, fixture.reopen(t))
		requireBudgetRunSettlementScope(t, replayed.result, 0, 10, max-10, 0, 0, false)
		requireBudgetRunSettlementScope(t, replayed.result, 3, 0, want, 100-want, 0, true)
		pending := replayed.result.state.attempts[0]
		if len(pending.observed) != 1 || pending.observed[0].amountNanoUsd != 20 || len(pending.holds) != 2 ||
			pending.accounted != (budgetRunSettlementOutcome{}) {
			t.Fatal("cold state lost the verified unapplied amount or changed its hold")
		}
	}
}

// A signed but unusable operation or corrupt evidence cannot be normalized into a committed outcome.
func TestBudgetRunSettlementStoreRejectsUnverifiedHistory(t *testing.T) {
	fixture := standardSettlementStoreFixture(t)
	store := fixture.migrate(t)
	zero := int64(0)
	proved := fixture.evidence(t, 0, "operation", "settled", &zero)
	base := fixture.authority.frontier()
	baseline := requireBudgetLedgerBytes(t, fixture.args.Store)
	for _, change := range []func(*budgetRunSettlementTestMessage){
		func(message *budgetRunSettlementTestMessage) { message.AgentId = NewId() },
		func(message *budgetRunSettlementTestMessage) { message.OperationId = NewId() },
	} {
		message := fixture.signer.message(0, "operation", "settled", &zero)
		change(&message)
		payload, signature := signBudgetRunSettlementTestMessage(t, fixture.signer.key, message)
		wrong := budgetRunSettlementEnvelope{Payload: payload, Signature: signature}
		if _, err := fixture.authority.verify(wrong); err != nil {
			t.Fatalf("the fixture did not authenticate the wrong binding: %v", err)
		}
		for _, evidence := range [][]budgetRunSettlementEnvelope{{wrong}, {proved, wrong}} {
			if head, err := fixture.authority.issue(NewId(), base.acknowledged, evidence); head.hash != "" ||
				!errors.Is(err, errBudgetRunSettlementEvidence) || fixture.authority.frontier() != base {
				t.Fatalf("a signed wrong binding took the issued slot: %v", err)
			}
		}
	}
	requireStoreFile(t, fixture.args.Store, budgetLedgerFileName, baseline)
	current, err := store.current()
	if err != nil || current.head != base.acknowledged {
		t.Fatalf("refused issuance displaced the current room: %v", err)
	}
	next := fixture.issue(t, proved)
	if got := requireSettlementStoreConfirm(t, store); got.head != next {
		t.Fatal("valid evidence did not settle after the refused batches")
	}
	valid := requireBudgetLedgerBytes(t, fixture.args.Store)
	frontier := fixture.authority.frontier()
	otherSeed := sha256.Sum256([]byte("other synthetic settlement signer"))
	otherKey := ed25519.NewKeyFromSeed(otherSeed[:])
	for _, alter := range []func(*budgetRunSettlementEnvelope){
		func(proof *budgetRunSettlementEnvelope) { proof.Signature[0] ^= 1 },
		func(proof *budgetRunSettlementEnvelope) {
			message := fixture.signer.message(0, "operation", "settled", nil)
			proof.Payload, proof.Signature = signBudgetRunSettlementTestMessage(t, fixture.signer.key, message)
		},
		func(proof *budgetRunSettlementEnvelope) {
			proof.Payload = bytes.Replace(proof.Payload, []byte("amount_nano_usd"), []byte("Amount_Nano_Usd"), 1)
			proof.Signature = ed25519.Sign(fixture.signer.key, proof.Payload)
		},
		func(proof *budgetRunSettlementEnvelope) { proof.Signature = ed25519.Sign(otherKey, proof.Payload) },
		func(proof *budgetRunSettlementEnvelope) {
			message := fixture.signer.message(0, "operation", "settled", &zero)
			message.AgentId = NewId()
			proof.Payload, proof.Signature = signBudgetRunSettlementTestMessage(t, fixture.signer.key, message)
		},
		func(proof *budgetRunSettlementEnvelope) {
			message := fixture.signer.message(0, "operation", "settled", &zero)
			message.OperationId = NewId()
			proof.Payload, proof.Signature = signBudgetRunSettlementTestMessage(t, fixture.signer.key, message)
		},
	} {
		writeStoreFile(t, fixture.args.Store, budgetLedgerFileName, valid)
		invalid := fixture.file(t)
		alter(&invalid.Batches[0].Evidence[0])
		head, _, err := invalid.Batches[0].encode()
		if err != nil {
			t.Fatal(err)
		}
		// Matching the claimed history head cannot stand in for authentication or exact subject.
		fixture.authority.issued, fixture.authority.acknowledged = head, head
		planted := fixture.plant(t, invalid)
		if opened, err := openBudgetRunSettlementStore(fixture.args, fixture.authority); opened != nil || err == nil {
			t.Fatal("unverified history became terminal")
		}
		requireStoreFile(t, fixture.args.Store, budgetLedgerFileName, planted)
	}
	fixture.authority.budgetRunSettlementFrontier = frontier
	writeStoreFile(t, fixture.args.Store, budgetLedgerFileName, valid)
	for _, alter := range []func(*budgetRunSettlementFile){
		func(file *budgetRunSettlementFile) { file.Bindings[0].Receipt.Attempt.AmountNanoUsd++ },
		func(file *budgetRunSettlementFile) { file.Bindings[0].OperationId = file.Bindings[1].OperationId },
		func(file *budgetRunSettlementFile) { file.Bindings = file.Bindings[1:] },
		func(file *budgetRunSettlementFile) { file.Batches = file.Batches[:0] },
	} {
		writeStoreFile(t, fixture.args.Store, budgetLedgerFileName, valid)
		file := fixture.file(t)
		alter(&file)
		data := fixture.plant(t, file)
		if opened, err := openBudgetRunSettlementStore(fixture.args, fixture.authority); opened != nil || err == nil {
			t.Fatal("a different history used the original independent frontier")
		}
		requireStoreFile(t, fixture.args.Store, budgetLedgerFileName, data)
	}
	writeStoreFile(t, fixture.args.Store, budgetLedgerFileName, valid)
	fixture.issue(t, fixture.evidence(t, 1, "operation", "void", nil))
	requireSettlementStoreConfirm(t, store)
}

// The private V3 floor never falls back, while older readers refuse a present V3 file.
func TestBudgetRunSettlementStoreFencesVersionFallback(t *testing.T) {
	fixture := standardSettlementStoreFixture(t)
	fixture.migrate(t)
	if legacy, err := NewBudgetLedger(fixture.args); legacy != nil || !errors.Is(err, ErrBudgetLedgerUnreadable) {
		t.Fatalf("V1 opened V3: %v", err)
	}
	if reservation, err := openBudgetLedgerForRun(fixture.args, fixture.family.owner); reservation != nil || !errors.Is(err, ErrBudgetLedgerUnreadable) {
		t.Fatalf("V2 opened V3: %v", err)
	}
	for _, older := range [][]byte{fixture.v1, fixture.baseline} {
		writeStoreFile(t, fixture.args.Store, budgetLedgerFileName, older)
		if opened, err := openBudgetRunSettlementStore(fixture.args, fixture.authority); opened != nil || err == nil {
			t.Fatal("V3 accepted the restored older file")
		}
		requireStoreFile(t, fixture.args.Store, budgetLedgerFileName, older)
	}
	if err := fixture.args.Store.Remove(budgetLedgerFileName); err != nil {
		t.Fatal(err)
	}
	if opened, err := openBudgetRunSettlementStore(fixture.args, fixture.authority); opened != nil || !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatalf("V3 synthesized a missing ledger: %v", err)
	}
	_, err := readStoreFile(fixture.args.Store, budgetLedgerFileName)
	requireError(t, err, ErrSidecarStoreAbsent)
}

// Every read, mutation and historical no-op or duplicate through the old alias must refuse.
func requireRetiredSettlementPredecessor(t *testing.T, fixture *settlementStoreFixture, predecessor *BudgetLedger) {
	t.Helper()
	budgets := testBudgetAgentCall(fixture.family.owner.SidecarId, fixture.family.first.AgentId, fixture.args.Clock.Now())
	requireError(t, predecessor.Check(budgets, 1), ErrBudgetLedgerUnreadable)
	if predecessor.Room(budgets[0]) != 0 {
		t.Fatal("retired V2 returned cached positive room")
	}
	requireError(t, predecessor.Hold(NewId(), budgets, 1), ErrBudgetLedgerUnreadable)
	requireError(t, predecessor.Settle(NewId(), 0), ErrBudgetLedgerUnreadable)
	requireError(t, predecessor.Release(NewId()), ErrBudgetLedgerUnreadable)
	receipt := fixture.bindings[0].Receipt
	requireBudgetRunRefusal(t, predecessor, receipt.Owner, receipt.Attempt, ErrBudgetLedgerUnreadable, fixture.family.first, fixture.family.parent)
}

// A warm owner must be retired before the very first V3 write even if its directory sync fails.
func TestBudgetRunSettlementStoreConsumesWarmPredecessor(t *testing.T) {
	for _, lose := range []bool{false, true} {
		fixture := standardSettlementStoreFixture(t)
		old := fixture.predecessor
		entered, resume := fixture.gate.arm(t, settlementStoreFilePath(), settlementStoreDirectorySync)
		fixture.faults.failNextSync(settlementStoreFilePath())
		finished := make(chan error, 1)
		go func() {
			_, err := migrateBudgetRunSettlementStore(old, fixture.authority, fixture.bindings)
			finished <- err
		}()
		select {
		case <-entered:
		case err := <-finished:
			t.Fatalf("migration returned before its directory sync: %v", err)
		}
		requireRetiredSettlementPredecessor(t, fixture, old)
		resume()
		requireError(t, <-finished, errMediumFault)
		requireRetiredSettlementPredecessor(t, fixture, old)
		fixture.instance.Close()
		fixture.world.reboot(lose)
		fixture.openMedium(t)
		if lose {
			requireStoreFile(t, fixture.args.Store, budgetLedgerFileName, fixture.baseline)
			if _, err := openBudgetRunSettlementStore(fixture.args, fixture.authority); err == nil {
				t.Fatal("ordinary V3 open fell back to the predecessor")
			}
			recovered, err := recoverBudgetRunSettlementGenesis(fixture.args, fixture.authority, fixture.bindings)
			if err != nil {
				t.Fatal(err)
			}
			requireSettlementStoreConfirm(t, recovered)
		} else {
			recovered, err := openBudgetRunSettlementStore(fixture.args, fixture.authority)
			if err != nil {
				t.Fatal(err)
			}
			requireSettlementStoreConfirm(t, recovered)
		}
		requireRetiredSettlementPredecessor(t, fixture, old)
	}

	// A V2 write already in flight can finish first. A handoff pinned to its older bytes must refuse.
	fixture := standardSettlementStoreFixture(t)
	entered, resume := fixture.gate.arm(t, settlementStoreFilePath(), settlementStoreDirectorySync)
	budgets := testBudgetAgentCall(fixture.family.owner.SidecarId, fixture.family.first.AgentId, fixture.args.Clock.Now())
	written := make(chan error, 1)
	go func() { written <- fixture.predecessor.Hold(NewId(), budgets, 1) }()
	select {
	case <-entered:
	case err := <-written:
		t.Fatalf("the V2 write returned before its directory sync: %v", err)
	}
	converted := make(chan error, 1)
	go func() {
		_, err := migrateBudgetRunSettlementStore(fixture.predecessor, fixture.authority, fixture.bindings)
		converted <- err
	}()
	resume()
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if err := <-converted; err == nil || fixture.authority.frontier().active || fixture.predecessor.runBudgetRetired {
		t.Fatal("handoff used bytes from before the old owner's completed write")
	}
}

// Advancement during a cold directory sync must be checked at publication, after the I/O.
func TestBudgetRunSettlementStoreRejectsStalePublication(t *testing.T) {
	fixture := standardSettlementStoreFixture(t)
	fixture.migrate(t)
	store := fixture.reopen(t)
	earlier := fixture.authority.frontier().acknowledged
	entered, resume := fixture.gate.arm(t, settlementStoreFilePath(), settlementStoreDirectorySync)
	type answer struct {
		publication budgetRunSettlementPublication
		err         error
	}
	finished := make(chan answer, 1)
	confirm := func() {
		publication, err := store.confirm()
		finished <- answer{publication: publication, err: err}
	}
	go confirm()
	select {
	case <-entered:
	case got := <-finished:
		t.Fatalf("confirmation returned before directory sync: %v", got.err)
	}
	amount := int64(20)
	newer := fixture.issue(t, fixture.evidence(t, 0, "operation", "settled", &amount))
	resume()
	got := <-finished
	if !errors.Is(got.err, errBudgetRunSettlementFrontier) || got.publication.head.hash != "" ||
		fixture.authority.frontier().acknowledged != earlier {
		t.Fatal("stale sync published old room or displaced the current authority")
	}
	if _, err := store.current(); !errors.Is(err, errBudgetRunSettlementFrontier) {
		t.Fatal("current read returned room while a batch was outstanding")
	}
	current := requireSettlementStoreConfirm(t, store)
	if current.head != newer {
		t.Fatal("the room view did not name the exact advanced checkpoint")
	}
	requireBudgetRunSettlementScope(t, current.result, 0, 40, 20, 40, 0, true)
	fixture.issue(t, fixture.evidence(t, 1, "operation", "void", nil))
	if _, err := store.current(); !errors.Is(err, errBudgetRunSettlementFrontier) {
		t.Fatal("a later advance did not invalidate the next read")
	}
	beforeRename := requireSettlementStoreConfirm(t, store)

	// A replacement writer cannot open past an older writer poised to rename the same file.
	entered, resume = fixture.gate.arm(t, settlementStoreFilePath(), settlementStoreRename)
	go confirm()
	select {
	case <-entered:
	case got := <-finished:
		t.Fatalf("confirmation returned before rename: %v", got.err)
	}
	latest := fixture.issue(t, fixture.evidence(t, 0, "operation", "void", nil))
	if replacement, err := openBudgetRunSettlementStore(fixture.args, fixture.authority); replacement != nil ||
		!errors.Is(err, errBudgetRunSettlementFrontier) {
		t.Fatalf("cold open displaced a writer before rename: %v", err)
	}
	resume()
	got = <-finished
	if !errors.Is(got.err, errBudgetRunSettlementFrontier) || got.publication.head.hash != "" ||
		fixture.authority.frontier().acknowledged != beforeRename.head {
		t.Fatalf("the older rename published across the successor: %v", got.err)
	}
	replacement, err := openBudgetRunSettlementStore(fixture.args, fixture.authority)
	if err != nil {
		t.Fatal(err)
	}
	if confirmed := requireSettlementStoreConfirm(t, replacement); confirmed.head != latest {
		t.Fatal("the replacement did not durably recover the exact successor")
	}
	latestBytes := requireBudgetLedgerBytes(t, fixture.args.Store)
	if confirmation, err := store.confirm(); confirmation.head.hash != "" || !errors.Is(err, errBudgetRunSettlementFrontier) {
		t.Fatalf("a displaced writer reused its old capability: %v", err)
	}
	requireStoreFile(t, fixture.args.Store, budgetLedgerFileName, latestBytes)

	// Even with a positively confirmed cache at the exact frontier, a replaced handle cannot read.
	cold, err := openBudgetRunSettlementStore(fixture.args, fixture.authority)
	if err != nil {
		t.Fatal(err)
	}
	if publication, err := replacement.current(); publication.head.hash != "" || !errors.Is(err, errBudgetRunSettlementFrontier) {
		t.Fatalf("a displaced owner returned its previously confirmed room: %v", err)
	}
	if confirmed := requireSettlementStoreConfirm(t, cold); confirmed.head != latest {
		t.Fatal("the latest acknowledgment did not survive the aborted older write")
	}
	requireStoreFile(t, fixture.args.Store, budgetLedgerFileName, latestBytes)
}

// Deduplication happens before assigning an exact in-flight identity, and cannot replace it.
func TestBudgetRunSettlementStorePreservesIssuedIdentity(t *testing.T) {
	fixture := standardSettlementStoreFixture(t)
	store := fixture.migrate(t)
	base := fixture.authority.frontier().acknowledged
	id := NewId()
	amount := int64(20)
	proof := fixture.evidence(t, 0, "operation", "settled", &amount)
	duplicate := fixture.evidence(t, 0, "booked_charge", "settled", &amount)
	head, err := fixture.authority.issue(id, base, []budgetRunSettlementEnvelope{proof, duplicate})
	if err != nil {
		t.Fatal(err)
	}
	pending := fixture.authority.frontier()
	batch, err := pending.pendingBatch()
	if err != nil || pending.issued != head || pending.acknowledged != base || len(batch.Evidence) != 1 ||
		batch.Id != id || batch.Previous != base.hash || batch.Sequence != base.sequence+1 {
		t.Fatal("issuance did not freeze a single canonical observation step")
	}
	exact, err := fixture.authority.issue(id, base, []budgetRunSettlementEnvelope{proof, duplicate})
	if err != nil || exact != head {
		t.Fatal("identical delivery before acknowledgment reissued the batch")
	}
	equivalent, err := fixture.authority.issue(NewId(), base, []budgetRunSettlementEnvelope{duplicate})
	if err != nil || equivalent != head {
		t.Fatal("semantic duplicate assigned another in-flight identity")
	}
	for _, attempt := range []struct {
		id       Id
		previous budgetRunSettlementHead
		proofs   []budgetRunSettlementEnvelope
	}{
		{id: id, previous: base, proofs: []budgetRunSettlementEnvelope{duplicate, proof}},
		{id: id, previous: base, proofs: []budgetRunSettlementEnvelope{fixture.evidence(t, 0, "operation", "void", nil)}},
		{id: id, previous: budgetRunSettlementHead{id: NewId(), hash: base.hash, sequence: base.sequence}, proofs: []budgetRunSettlementEnvelope{proof, duplicate}},
		{id: NewId(), previous: base, proofs: []budgetRunSettlementEnvelope{fixture.evidence(t, 1, "operation", "void", nil)}},
	} {
		if _, err := fixture.authority.issue(attempt.id, attempt.previous, attempt.proofs); !errors.Is(err, errBudgetRunSettlementFrontier) {
			t.Fatal("conflicting or ahead-of-ack issuance succeeded")
		}
	}
	proof.Payload[0] ^= 1
	if fixture.authority.frontier() != pending {
		t.Fatal("a retry changed the exact issued frontier")
	}
	current := requireSettlementStoreConfirm(t, store)
	if current.head != head {
		t.Fatal("the accepted identity changed after a refused retry")
	}
	requireBudgetRunSettlementScope(t, current.result, 0, 40, 20, 40, 0, true)
}

// A later authenticated dispute gets no acknowledgment on actual failed directory sync.
func testSettlementStoreRecoverRename(t *testing.T, lose bool) {
	t.Helper()
	fixture := standardSettlementStoreFixture(t)
	store := fixture.migrate(t)
	amount := int64(20)
	first := fixture.issue(t, fixture.evidence(t, 0, "operation", "settled", &amount))
	requireSettlementStoreConfirm(t, store)
	proof := fixture.evidence(t, 0, "operation", "void", nil)
	later := fixture.issue(t, proof)
	snapshot := fixture.authority.frontier()
	retrieved, err := snapshot.pendingBatch()
	if err != nil || len(retrieved.Evidence) != 1 {
		t.Fatalf("could not retrieve the issued batch: %v", err)
	}
	retrieved.Id = NewId()
	retrieved.Evidence[0].Payload[0] ^= 1
	retrieved.Evidence[0].Signature[0] ^= 1
	retrieved.Evidence[0] = budgetRunSettlementEnvelope{}
	requireBudgetRunDirectoryFault(t, fixture.world, func() error {
		publication, err := store.confirm()
		if publication.head.hash != "" {
			t.Fatal("uncertain dispute acknowledged")
		}
		return err
	})
	fixture.instance.Close()
	fixture.world.reboot(lose)
	fixture.openMedium(t)
	reopened, err := openBudgetRunSettlementStore(fixture.args, fixture.authority)
	if err != nil {
		t.Fatal(err)
	}
	batches := len(fixture.file(t).Batches)
	if lose && batches != 1 || !lose && batches != 2 || fixture.authority.frontier().acknowledged != first {
		t.Fatal("reboot did not retain the expected authorized prefix and earlier charge")
	}
	fixture.faults.failNextSync(settlementStoreFilePath())
	if publication, err := reopened.confirm(); !errors.Is(err, errMediumFault) || publication.head.hash != "" {
		t.Fatalf("fresh owner acknowledged an unconfirmed rename: %v", err)
	}
	if _, err := reopened.current(); !errors.Is(err, errBudgetRunSettlementFrontier) {
		t.Fatal("a stale prefix exposed room after a real sync fault")
	}
	replayed := requireSettlementStoreConfirm(t, reopened)
	file := fixture.file(t)
	if replayed.head != later || len(replayed.result.state.attempts[0].observed) != 2 || len(file.Batches) != 2 ||
		file.Batches[1].Id != later.id || len(file.Batches[1].Evidence) != 1 || !reflect.DeepEqual(file.Batches[1].Evidence[0], proof) {
		t.Fatal("recovery did not preserve the acknowledged charge and replay the exact dispute bytes once")
	}
	requireBudgetRunSettlementScope(t, replayed.result, 0, 40, 20, 0, 0, false)
}

// A lost terminal rename restores the earlier durable prefix, pending exact dispute replay.
func TestBudgetRunSettlementStoreRecoversLostRename(t *testing.T) {
	testSettlementStoreRecoverRename(t, true)
}

// A kept terminal rename still needs positive cold confirmation before acknowledging.
func TestBudgetRunSettlementStoreRecoversRetainedRename(t *testing.T) {
	testSettlementStoreRecoverRename(t, false)
}

// Both pre-conversion size failure and a later bounded/failed write preserve the correct owner state.
func TestBudgetRunSettlementStoreBoundedFailureKeepsLiability(t *testing.T) {
	fixture := standardSettlementStoreFixture(t)
	previousMax := fixture.settings.LedgerMaxByteCount
	fixture.settings.LedgerMaxByteCount = len(fixture.baseline)
	if store, err := migrateBudgetRunSettlementStore(fixture.predecessor, fixture.authority, fixture.bindings); store != nil || !errors.Is(err, ErrBudgetLedgerFull) {
		t.Fatalf("an oversized V3 wrapper did not refuse: %v", err)
	}
	requireStoreFile(t, fixture.args.Store, budgetLedgerFileName, fixture.baseline)
	budgets := testBudgetAgentCall(fixture.family.owner.SidecarId, fixture.family.first.AgentId, fixture.args.Clock.Now())
	if fixture.authority.frontier().active || fixture.predecessor.runBudgetRetired || fixture.predecessor.Room(budgets[0]) == 0 {
		t.Fatal("known preflight size failure retired the V2 owner")
	}
	fixture.settings.LedgerMaxByteCount = previousMax
	store := fixture.migrate(t)
	disk := requireBudgetLedgerBytes(t, fixture.args.Store)
	before := fixture.authority.frontier().acknowledged
	charge := int64(20)
	fixture.issue(t, fixture.evidence(t, 0, "operation", "settled", &charge))

	rowLimit := fixture.settings.LedgerHoldMaxCount
	fixture.settings.LedgerHoldMaxCount = 3 // The original legacy hold and two run receipts.
	if got, err := store.confirm(); got.head.hash != "" || !errors.Is(err, ErrBudgetLedgerFull) {
		t.Fatalf("later evidence did not honor the row bound: %v", err)
	}
	fixture.settings.LedgerHoldMaxCount = rowLimit
	fixture.world.stateLock.Lock()
	fixture.world.faultAt = fixture.world.steps + 1
	fixture.world.stateLock.Unlock()
	if got, err := store.confirm(); got.head.hash != "" || !errors.Is(err, errMediumFault) {
		t.Fatalf("pre-rename file sync acknowledged a batch: %v", err)
	}
	requireStoreFile(t, fixture.args.Store, budgetLedgerFileName, disk)
	if frontier := fixture.authority.frontier(); frontier.acknowledged != before || frontier.pending == "" {
		t.Fatal("failed storage lost the exact issued proof or changed its prior acknowledgment")
	}
	if _, err := store.current(); !errors.Is(err, errBudgetRunSettlementFrontier) {
		t.Fatal("a bounded failure published stale room")
	}
	got := requireSettlementStoreConfirm(t, store)
	requireBudgetRunSettlementScope(t, got.result, 0, 40, 20, 40, 0, true)
}
