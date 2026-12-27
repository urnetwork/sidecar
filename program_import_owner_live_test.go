//go:build !ios_extension && !sidecar_http && !js

// Synthetic month, enrollment, signed approval and control transitions.
// No provider, account or database participates in these checks.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An update keeps the prior enclave's running charge but a new copy
// never inherits it. A competing or missing predecessor closes the view.
func TestProgramImportOwnerLineage(t *testing.T) {
	p, _ := testProgramImportDefinition(t)
	next := p.clone()
	next.Import.Fields.UpdateOf = p.Import.Fields.Commit
	next.Import.Fields.Commit = strings.Repeat("c", 40)
	next.Import.Enclave = NewId().String()
	original, updated, writer := NewId(), NewId(), NewId()
	history := programHistory{entries: map[Id]*programHistoryEntry{}}
	add := func(id Id, seq uint64, before *Id, program *Program) {
		history.entries[id] = &programHistoryEntry{ref: RecordContentRef{EntryId: id}, writer: writer, seq: seq,
			source: RecordSourceApprover, replaces: before, version: &ProgramVersion{Program: program, EntryId: id, Source: RecordSourceApprover}}
	}
	add(original, 1, nil, p)
	add(updated, 2, &original, next)
	_, ids, err := importLineage(history, updated)
	if err != nil || len(ids) != 2 {
		t.Fatal("lost an installation", err)
	}
	copyId := NewId()
	another := p.clone()
	another.Id = NewId()
	add(copyId, 3, nil, another)
	if _, _, err := importLineage(history, updated); err == nil {
		t.Fatal("shared machine")
	}
	another.Import.Enclave = NewId().String()
	if _, ids, err := importLineage(history, updated); err != nil || len(ids) != 2 {
		t.Fatal("separate copy affected original", err)
	}
	extra := NewId()
	add(extra, 4, &original, next)
	if _, _, err := importLineage(history, updated); err == nil {
		t.Fatal("ambiguous transition")
	}
	delete(history.entries, extra)
	delete(history.entries, original)
	if _, _, err := importLineage(history, updated); err == nil {
		t.Fatal("unproved predecessor")
	}
}

// Count monthly day rows once across incarnations. An out-of-period or
// ambiguous agent, a repeated dimension and an absent statement all fail.
func TestProgramImportOwnerStatement(t *testing.T) {
	member, agent, first, last, other, device := NewId(), NewId(), NewId(), NewId(), NewId(), NewId()
	install := &programImportInstall{enclaveIds: map[Id]bool{first: true, last: true}}
	now := time.Date(2031, time.January, 31, 23, 0, 0, 0, time.UTC)
	charges := &ProgramImportCharges{MemberId: member, BillingAgentId: agent, Period: "2031-01"}
	machine := &ComputeStatementRow{Day: "2031-01-01", Kind: ComputeChargeKindEnclaveRun, MemberId: &member, EnclaveId: &first, SidecarId: device, AmountNanoUsd: 46}
	model := &ComputeStatementRow{Day: "2031-01-31", Kind: ComputeChargeKindInference, MemberId: &member, EnclaveId: &last, AgentId: &agent, SidecarId: device, AmountNanoUsd: 71}
	copyRow := *model
	copyRow.AgentId, copyRow.EnclaveId = &other, &other
	statement := func(rows ...*ComputeStatementRow) *ComputeStatementView {
		v := &ComputeStatementView{Month: charges.Period, Rows: []*ComputeStatementViewRow{}}
		for _, row := range rows {
			v.Rows = append(v.Rows, &ComputeStatementViewRow{Row: row})
		}
		return v
	}
	for _, c := range []struct {
		rows           []*ComputeStatementRow
		machine, model uint64
	}{
		{rows: []*ComputeStatementRow{machine}, machine: 46},
		{rows: []*ComputeStatementRow{model}, model: 71},
		{rows: []*ComputeStatementRow{machine, model, &copyRow}, machine: 46, model: 71},
		{rows: []*ComputeStatementRow{}},
	} {
		if err := install.applyStatement(charges, statement(c.rows...), now); err != nil ||
			*charges.RunningNanoUsd != c.machine || *charges.ModelNanoUsd != c.model {
			t.Fatal("statement total", err)
		}
	}
	for _, edit := range []func(*ComputeStatementRow){
		func(row *ComputeStatementRow) { row.Day = "2030-12-31" },
		func(row *ComputeStatementRow) { row.MemberId = &other },
		func(row *ComputeStatementRow) { row.AgentId = &other },
		func(row *ComputeStatementRow) { row.AgentId = nil },
		func(row *ComputeStatementRow) { row.EnclaveId = &other },
		func(row *ComputeStatementRow) { row.AmountNanoUsd = math.MaxInt64 },
	} {
		edited := *model
		edit(&edited)
		if err := install.applyStatement(charges, statement(machine, &edited), now); err == nil {
			t.Fatal("unverified statement")
		}
	}
	if install.applyStatement(charges, nil, now) == nil || install.applyStatement(charges, statement(machine, machine), now) == nil ||
		install.applyStatement(charges, statement(machine), now.Add(time.Hour)) == nil {
		t.Fatal("missing, duplicate or closed month")
	}
}

// Real ledger holds survive a restart. An active reservation visible at
// both ends is counted once, a conflicting amount is never guessed.
func TestProgramImportOwnerReservations(t *testing.T) {
	ledger, store, clock := newTestBudgetLedger(t)
	agent, device, call, remote := NewId(), NewId(), NewId(), NewId()
	budgets := testBudgetAgentCall(device, agent, clock.Now())
	if err := ledger.Hold(call, budgets, 21); err != nil {
		t.Fatal(err)
	}
	again, err := NewBudgetLedger(&BudgetLedgerArgs{Store: store, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	held, blocked, err := again.importHolds(clock.Now(), agent, budgets, map[Id]uint64{call: 21, remote: 8})
	if err != nil || held != 29 || blocked {
		t.Fatal("reservation after reload", held, blocked, err)
	}
	if _, _, err := again.importHolds(clock.Now(), agent, budgets, map[Id]uint64{call: 22}); err == nil {
		t.Fatal("accepted mismatched hold")
	}
	if _, _, err := again.importHolds(clock.Now(), agent, budgets, nil); err == nil {
		t.Fatal("missing holds treated as zero")
	}
	budgets[0].CapNanoUsd = 21
	if _, blocked, err := again.importHolds(clock.Now(), agent, budgets, map[Id]uint64{}); err != nil || !blocked {
		t.Fatal("ignored day cap", err)
	}
	if err := again.Settle(call, 7); err != nil {
		t.Fatal(err)
	}
	if held, blocked, err := again.importHolds(clock.Now(), agent, budgets, map[Id]uint64{}); err != nil || held != 0 || blocked {
		t.Fatal("settled amount counted twice", err)
	}
}

// Two taps on one revision cannot cross the same effect boundary.
// An unresolved stop cannot become a retry merely by reopening a card.
func TestProgramImportOwnerClaim(t *testing.T) {
	registry := &programImportLiveRegistry{programIdControls: map[Id]*programImportControl{}}
	original := programImportBinding{MemberId: NewId(), ProgramId: NewId(), EntryId: NewId(), AgentId: NewId(), EnclaveId: NewId(), BillingAgentId: NewId(),
		Incarnation: 3, Revision: NewId(), Phase: "running"}
	read := func(source programImportBinding) *programImportState {
		state := &programImportState{binding: source, canStop: true, session: NewId()}
		if err := registry.attach(state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	first, second := read(original), read(original)
	changed := first.binding
	changed.BillingAgentId = NewId()
	if registry.claim(changed, "stop") == nil {
		t.Fatal("another subject admitted")
	}
	if err := registry.claim(first.binding, "stop"); err != nil {
		t.Fatal(err)
	}
	if registry.claim(second.binding, "stop") == nil {
		t.Fatal("duplicate claim")
	}
	pending := read(original)
	if pending.canStop || pending.session != (Id{}) || registry.claim(pending.binding, "stop") == nil {
		t.Fatal("unreconciled stop")
	}
	replaced := original
	replaced.Incarnation++
	replaced.Revision = NewId()
	if !read(replaced).canStop || registry.attach(&programImportState{binding: original}) == nil {
		t.Fatal("stale incarnation")
	}
}

// A start this device undid makes its stopped incarnation a failed import with why and Retry, on every read, until the
// next incarnation. Another entry's or incarnation's stop stays a stop.
func TestProgramImportOwnerRefusedStart(t *testing.T) {
	registry := &programImportLiveRegistry{programIdControls: map[Id]*programImportControl{}, programIdRefusedStarts: map[Id]*programImportRefusedStart{}}
	before := programImportBinding{MemberId: NewId(), ProgramId: NewId(), EntryId: NewId(), EnclaveId: NewId(), BillingAgentId: NewId(),
		Incarnation: 3, Revision: NewId(), Phase: "stopped"}
	read := func(source programImportBinding) *programImportState {
		t.Helper()
		state := &programImportState{binding: source, canRetry: true}
		if err := registry.attach(state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	registry.refuseStart(read(before).binding, 4, "snapshot")
	if state := read(before); state.binding.Phase != "stopped" || state.failure != "" || registry.startRefused(state.binding) {
		t.Errorf("the incarnation before the refused start reads %+v", state)
	}
	refused := before
	refused.Incarnation, refused.Revision = 4, NewId()
	stopping := refused
	stopping.Phase = "stopping"
	if state := read(stopping); state.binding.Phase != "stopping" || state.failure != "" {
		t.Errorf("the refused start still stopping reads %+v", state)
	}
	first := read(refused)
	if second := read(refused); second.binding != first.binding || second.binding.Phase != "failed" || second.failure != "snapshot" ||
		!second.canRetry || !registry.startRefused(second.binding) {
		t.Errorf("the refused start reads %+v, then %+v", first, second)
	}
	if err := registry.claim(first.binding, "start"); err != nil {
		t.Fatal(err)
	}
	if state := read(refused); state.canRetry {
		t.Error("two retries of one refused start")
	}
	another := before
	another.EntryId, another.Incarnation = NewId(), 4
	if state := read(another); state.binding.Phase != "stopped" || state.failure != "" {
		t.Errorf("another entry's stop reads %+v", state)
	}
	next := refused
	next.Incarnation, next.Revision = 5, NewId()
	if state := read(next); state.binding.Phase != "stopped" || state.failure != "" {
		t.Errorf("the stop after a start that held reads %+v", state)
	}
}

// A start the broker refused gives its claim back, once: the person may ask again, with a fresh review. A claim of
// another binding stays.
func TestProgramImportOwnerReleasesRefusedStart(t *testing.T) {
	registry := &programImportLiveRegistry{programIdControls: map[Id]*programImportControl{}}
	source := programImportBinding{MemberId: NewId(), ProgramId: NewId(), EntryId: NewId(), EnclaveId: NewId(), BillingAgentId: NewId(),
		Incarnation: 3, Revision: NewId(), Phase: "stopped"}
	state := &programImportState{binding: source}
	if err := registry.attach(state); err != nil {
		t.Fatal(err)
	}
	asked := state.binding
	if err := registry.claim(asked, "start"); err != nil {
		t.Fatal(err)
	}
	another := asked
	another.EntryId = NewId()
	registry.release(another)
	state = &programImportState{binding: source}
	if err := registry.attach(state); err != nil {
		t.Fatal(err)
	}
	if registry.claim(state.binding, "start") == nil {
		t.Fatal("another binding gave the claim back")
	}
	registry.release(asked)
	state = &programImportState{binding: source}
	if err := registry.attach(state); err != nil {
		t.Fatal(err)
	}
	if registry.claim(asked, "start") == nil {
		t.Fatal("the refused start's review was used again")
	}
	if err := registry.claim(state.binding, "start"); err != nil {
		t.Fatal("no start after a refused one", err)
	}
}

// A stop whose request was lost leaves the import with its Stop and its turns, since its enclave still runs and is charged.
// One that was sent leaves nothing to press until the enclave says what came of it.
func TestProgramImportOwnerStopFails(t *testing.T) {
	registry := &programImportLiveRegistry{programIdControls: map[Id]*programImportControl{}}
	source := programImportBinding{MemberId: NewId(), ProgramId: NewId(), EntryId: NewId(), AgentId: NewId(), EnclaveId: NewId(), BillingAgentId: NewId(),
		Incarnation: 3, Revision: NewId(), Phase: "ready"}
	read := func() *programImportState {
		t.Helper()
		state := &programImportState{binding: source, canStop: true, session: NewId()}
		if err := registry.attach(state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	lost := errors.New("the connection was lost")
	for _, sent := range []error{lost, lost, nil} {
		state := read()
		if !state.canStop || state.session == (Id{}) {
			t.Fatal("no Stop after a stop that was lost")
		}
		if err := registry.claim(state.binding, "stop"); err != nil {
			t.Fatal(err)
		}
		if err := registry.stopClaimed(state.binding, func() error {
			if registry.claim(read().binding, "stop") == nil {
				t.Error("a second stop beside the first")
			}
			return sent
		}); !errors.Is(err, sent) {
			t.Fatal(err)
		}
	}
	if state := read(); state.canStop || state.session != (Id{}) {
		t.Fatal("a Stop beside the one that was sent")
	}
}

// A start whose answer was lost gives its claim back once the enclave shows, stopped, that nothing started; not while it
// cannot say so, and not where it runs.
func TestProgramImportOwnerSettlesLostStart(t *testing.T) {
	registry := &programImportLiveRegistry{programIdControls: map[Id]*programImportControl{}}
	source := programImportBinding{MemberId: NewId(), ProgramId: NewId(), EntryId: NewId(), EnclaveId: NewId(), BillingAgentId: NewId(),
		Incarnation: 3, Revision: NewId(), Phase: "stopped"}
	read := func(source programImportBinding) *programImportState {
		t.Helper()
		state := &programImportState{binding: source, canWake: true}
		if err := registry.attach(state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	if registry.claimed(source.ProgramId) {
		t.Fatal("a claim nobody made")
	}
	if err := registry.claim(read(source).binding, "start"); err != nil {
		t.Fatal(err)
	}
	registry.settleStart(read(source), false)
	if !registry.claimed(source.ProgramId) || read(source).canWake {
		t.Fatal("a start that may be under way was offered again")
	}
	registry.settleStart(read(source), true)
	if registry.claimed(source.ProgramId) || !read(source).canWake {
		t.Fatal("a start that was lost cannot be asked for again")
	}
	running := source
	running.Incarnation, running.Phase, running.Revision = 4, "ready", NewId()
	if err := registry.claim(read(running).binding, "stop"); err != nil {
		t.Fatal(err)
	}
	registry.settleStart(read(running), true)
	if !registry.claimed(source.ProgramId) {
		t.Fatal("a stop under way was taken for a lost start")
	}
}

// Exercise the actual decision verifier, gate, ledger and post-restart
// policy check. The synthetic result represents one settled broker use.
func TestProgramImportOwnerSignedRaise(t *testing.T) {
	world := newTestApprovalWorld(t)
	world.lookups[SidecarActionComputeBudgetRaise] = world.effect.lookup
	agent := NewId()
	stored := testBudgetRaiseStored(t, agent, uint32(ComputeBudgetPeriodMonth), 90)
	action := world.action(stored)
	action.RunId, action.AgentId = nil, nil
	request := world.pendingRequest(world.gate.Authorize(t.Context(), action, nil))
	id := request.ApprovalId()
	now := world.clock.Now()
	if world.gate.importRaise(world.state(id), agent, now) != nil {
		t.Fatal("pending approval increased budget")
	}
	world.log.putDecision(id, world.approve(request))
	if err := world.inbox.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	// A second total has a different canonical action, even with the
	// same agent and the same approved current amount.
	edited := world.action(testBudgetRaiseStored(t, agent, uint32(ComputeBudgetPeriodMonth), 91))
	edited.RunId, edited.AgentId = nil, nil
	editedRequest := world.pendingRequest(world.gate.Authorize(t.Context(), edited, nil))
	if editedRequest.ApprovalId() == id || len(world.state(id).Reserves) != 0 {
		t.Fatal("changed amount reused approval")
	}
	if runs, _ := world.effect.counts(); runs != 0 {
		t.Fatal("earlier approval spent on a different amount")
	}
	key := ApprovalEffectKey(id, stored.ActionId(id))
	result := &protocol.ComputeBudgetRaiseAnswer{ApprovalId: id.Bytes(), SubjectId: agent.Bytes(), Period: 2, Amount: 90, ExpireMs: now.Add(time.Hour).UnixMilli()}
	data, err := proto.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	world.effect.keyRefs[string(key[:])] = data
	if err := world.gate.Authorize(t.Context(), action, nil); err != nil {
		t.Fatal(err)
	}
	world.open()
	state := world.state(id)
	if fields := world.gate.importRaise(state, agent, now); fields == nil || fields.Amount != 90 || fields.Current != 45 {
		t.Fatal("verified increase lost")
	}
	if world.gate.importRaise(state, NewId(), now) != nil || world.gate.importRaise(state, agent, now.Add(time.Hour)) != nil {
		t.Fatal("expired or misbound raise")
	}
	world.states.rule.refused = true
	if world.gate.importRaise(state, agent, now) != nil {
		t.Fatal("rejected current policy")
	}
	world.states.rule.refused = false
	state.Decisions[0][len(state.Decisions[0])-1] ^= 1
	if world.gate.importRaise(state, agent, now) != nil {
		t.Fatal("damaged decision")
	}
}

// Supplies only deterministic decision outcomes to the real private
// control entry. The signed decision gate is exercised independently.
type importRaiseOutcomeTest struct {
	*importLiveFixture
	outcome  string
	mismatch bool
}

// An effective increase must be visible on a fresh meter read.
func (self *importRaiseOutcomeTest) raiseImport(ctx context.Context, b programImportBinding, shown ProgramImportBudget, amount uint64) (string, error) {
	if err := self.consume(b, b.Phase); err != nil {
		return "", err
	}
	if (self.outcome == "done") != self.mismatch {
		self.bill.Raises = []*protocol.BudgetFields{{AgentId: self.bill.BillingAgentId.Bytes(), Period: 2, Current: shown.LimitNanoUsd, Amount: amount}}
	}
	return self.outcome, ctx.Err()
}

// Personal increases cannot disclose the durable agent. Pending is not
// completion, a changed subject invalidates the card, and stale taps fail.
func TestProgramImportOwnerPrivateRaise(t *testing.T) {
	for _, outcome := range []string{"approval_pending", "done", "mismatch", "pending-changed"} {
		settings, f := testImportLive(t, nil)
		host := &importRaiseOutcomeTest{importLiveFixture: f, outcome: outcome}
		if outcome == "mismatch" {
			host.outcome, host.mismatch = "done", true
		} else if outcome == "pending-changed" {
			host.outcome, host.mismatch = "approval_pending", true
		}
		settings.ImportHost = host
		host.active.binding.BillingAgentId = host.bill.BillingAgentId
		cap := host.saved[0].Reference.Fields.BudgetMonth
		*host.bill.ModelNanoUsd = cap
		host.bill.MayRaise = true
		rows, err := settings.InstalledPacks(t.Context(), "")
		if err != nil || len(rows) != 1 {
			t.Fatal(err)
		}
		card := rows[0].Live
		encoded, err := json.Marshal(card)
		if err != nil || card.Budget.BillingAgentId != "" || bytes.Contains(encoded, []byte("billing_agent_id")) ||
			bytes.Contains(encoded, []byte(host.bill.BillingAgentId.String())) {
			t.Fatal("billing subject leaked", err)
		}
		request := ProgramPackControl{Input: rows[0].Reference.Name, Action: "raise", AmountNanoUsd: cap + 1}
		for _, candidate := range card.Actions {
			if candidate.Action == "raise" {
				request.Review = candidate.Review
			}
		}
		if request.Review == (ProgramSha256{}) {
			t.Fatal("no review")
		}
		for _, amount := range []uint64{0, cap, math.MaxUint64} {
			bad := request
			bad.AmountNanoUsd = amount
			if _, err := settings.ControlPack(t.Context(), &bad, true); err == nil || host.applied != 0 {
				t.Fatal("invalid total")
			}
		}
		if _, err := settings.ControlPack(t.Context(), &request, false); !errors.Is(err, ErrProgramConfirmationRequired) {
			t.Fatal(err)
		}
		*host.bill.ModelNanoUsd++
		if _, err := settings.ControlPack(t.Context(), &request, true); err == nil || host.applied != 0 {
			t.Fatal("stale spend")
		}
		*host.bill.ModelNanoUsd--
		result, err := settings.ControlPack(t.Context(), &request, true)
		if host.mismatch {
			if err == nil {
				t.Fatal("unconfirmed result")
			}
			continue
		}
		if err != nil || result.Live.RaiseOutcome != outcome || result.Reference.Fields.BudgetMonth != cap {
			t.Fatal("incorrect response", outcome, err)
		}
		expected := cap
		if outcome == "done" {
			expected = request.AmountNanoUsd
		}
		if result.Live.Budget.Period != card.Budget.Period || result.Live.Budget.LimitNanoUsd != expected {
			t.Fatal("unstable increase", outcome)
		}
		rows, err = settings.InstalledPacks(t.Context(), "")
		if err != nil || len(rows) != 1 || rows[0].Live.RaiseOutcome != "" {
			t.Fatal("transient decision escaped into a subsequent listing")
		}
		if _, err := settings.ControlPack(t.Context(), &request, true); err == nil || host.applied != 1 {
			t.Fatal("replay")
		}
	}
}

// A signed remote roster alone cannot advertise an unsealed, untainted,
// ambiguous or personal-plan process as the installed import.
func TestProgramImportOwnerGuest(t *testing.T) {
	program, _ := testProgramImportDefinition(t)
	ref := program.Import
	receipt := &ProgramImportProgress{Reference: ref, programId: program.Id, installedEntryId: NewId(), billingAgentId: NewId()}
	source := programImportObservation{memberId: NewId(), billingAgentId: receipt.billingAgentId, revision: NewId(),
		restored: true, tainted: true, gatewayOnly: true, agent: HarnessManageAgent{
			Id: NewId(), Name: ref.Name, Run: NewId(), Model: ref.Fields.Model, Status: AgentStateIdle}}
	facts := &programImportFacts{target: EnclaveLifecycleTarget{EnclaveId: NewId(), Incarnation: 1, SidecarId: NewId()},
		card: &EnclaveKeeperCard{Running: true, CanStop: true}, view: &protocol.EnclaveView{
			PricePerHour: 2, State: protocol.EnclaveState_ENCLAVE_STATE_RUNNING}, observation: &source}
	active, err := facts.state(receipt)
	if err != nil || active.session != source.agent.Run || active.runId != source.agent.Run || active.binding.AgentId != source.agent.Id ||
		active.binding.BillingAgentId != receipt.billingAgentId || active.binding.Phase != "ready" {
		t.Fatal("unverified session", err)
	}
	for _, edit := range []func(*programImportObservation){
		func(o *programImportObservation) { o.restored = false },
		func(o *programImportObservation) { o.tainted = false },
		func(o *programImportObservation) { o.gatewayOnly = false },
		func(o *programImportObservation) { o.agent.Model = "another" },
		func(o *programImportObservation) { o.agent.Parent = &source.agent.Id },
		func(o *programImportObservation) { o.agent.Id = receipt.billingAgentId },
		func(o *programImportObservation) { o.agent.Status = AgentStateOffline },
	} {
		edited := source
		edit(&edited)
		facts.observation = &edited
		if _, err := facts.state(receipt); err == nil {
			t.Fatal("invalid agent acquired controls")
		}
	}
	facts.observation = &source
	facts.view.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED
	facts.card.CanStart = true
	source.failure = "start"
	failed, err := facts.state(receipt)
	if err != nil || !failed.canRetry || failed.session != (Id{}) {
		t.Fatal("verified failed start unavailable", err)
	}
	source.failure = "untrusted stderr"
	failed, err = facts.state(receipt)
	if err != nil || failed.canRetry || failed.failure != "" {
		t.Fatal("unknown failure enabled retry", err)
	}
}

// An import's enclave is contained only while its settings and the mode in force at its guest both say so (§7.8,
// QD-2062): an egress opened since the install and one the guest has not applied each reach out. The network's rules are
// read by the same view (TestEnclaveDialsReadsDialAndListenerRules).
func TestProgramImportContainedByLiveFacts(t *testing.T) {
	const none, auto = EnclaveEgressNone, EnclaveEgressAuto
	for _, test := range []struct {
		name      string
		settings  EnclaveEgressMode
		applied   EnclaveEgressMode
		contained bool
	}{
		{name: "nothing leaves", settings: none, applied: none, contained: true},
		{name: "opened since the install", settings: auto, applied: auto},
		{name: "opened and not applied yet", settings: auto, applied: none},
		{name: "closed and not applied yet", settings: none, applied: auto},
		{name: "a guest that says nothing", settings: none},
	} {
		net := newTestEnclaveNet(t)
		enclaveId := testConfigId("import enclave")
		guest := net.incarnation("import incarnation")
		net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(guest, net.member, enclaveId))
		facts := &programImportFacts{target: EnclaveLifecycleTarget{EnclaveId: enclaveId, Incarnation: 1, SidecarId: guest.sidecarId},
			observation: &programImportObservation{memberId: net.member, egress: test.applied},
			read: &EnclaveSettingsRead{EnclaveId: enclaveId, Version: 2, base: 2, File: &EnclaveSettingsFile{
				Version: 1, EnclaveId: enclaveId, Name: "stackpack", Shape: "cpu-4", Role: "agents", Provider: "reference", Label: "AP", Egress: string(test.settings),
				Incarnations: []*EnclaveProvisionState{{Incarnation: 1, Step: EnclaveStepRunning, SidecarId: &guest.sidecarId}},
			}}}
		now := time.UnixMilli(net.timeMs)
		if contained := facts.contained(&Sidecar{}, net.log.State(), now); contained != test.contained {
			t.Errorf("%s: contained %t", test.name, contained)
		}
		// what is not proved reaches out
		if facts.contained(&Sidecar{}, nil, now) {
			t.Errorf("%s: contained with no config", test.name)
		}
		facts.target.SidecarId = net.owner.sidecarId
		if facts.contained(&Sidecar{}, net.log.State(), now) {
			t.Errorf("%s: another guest's rules counted", test.name)
		}
	}
}

// Community and an absent approval policy cannot offer a raise at the
// same exhausted limit that permits the ordinary personal review.
func TestProgramImportOwnerRaiseUnavailable(t *testing.T) {
	settings, host := testImportLive(t, nil)
	host.active.binding.BillingAgentId = host.bill.BillingAgentId
	*host.bill.ModelNanoUsd = host.saved[0].Reference.Fields.BudgetMonth
	for _, community := range []bool{true, false} {
		host.bill.Community = community
		host.bill.MayRaise = community
		rows, err := settings.InstalledPacks(t.Context(), "")
		if err != nil || len(rows) != 1 || rows[0].Live == nil {
			t.Fatal("missing exhausted card", err)
		}
		card := rows[0].Live
		if card.Budget.BillingAgentId != "" || card.Talk {
			t.Fatal("exhausted subject escaped")
		}
		for _, a := range card.Actions {
			if a.Action == "raise" {
				t.Fatal("raise without authority")
			}
		}
		encoded, err := json.Marshal(card)
		if err != nil || bytes.Contains(encoded, []byte("billing_agent_id")) || bytes.Contains(encoded, []byte("raise_outcome")) {
			t.Fatal("ordinary card exposed private raise fields")
		}
	}
}

// Competing holders of one still-visible review race for its single
// dispatch. This remains exclusive even if the first result is pending.
func TestProgramImportOwnerConcurrentRaise(t *testing.T) {
	registry := &programImportLiveRegistry{programIdControls: map[Id]*programImportControl{}}
	source := programImportBinding{ProgramId: NewId(), EntryId: NewId(), Revision: NewId(), BillingAgentId: NewId()}
	old := &programImportState{binding: source}
	if err := registry.attach(old); err != nil {
		t.Fatal(err)
	}
	pull, draft := &programPullReview{}, &programImportDraft{execution: ProgramImportExecution{ProgramId: source.ProgramId, EntryId: source.EntryId}}
	if !registry.takePull(draft) || !registry.offerPull(draft, pull) || registry.attach(old) != nil {
		t.Fatal("no pull request waits")
	}
	start := make(chan struct{})
	ready := make(chan struct{}, 2)
	attempts := make(chan error, 2)
	for range 2 {
		go func() {
			ready <- struct{}{}
			<-start
			attempts <- registry.claim(old.binding, "raise")
		}()
	}
	<-ready
	<-ready
	close(start)
	first, second := <-attempts, <-attempts
	if (first == nil) == (second == nil) {
		t.Fatal("expected one dispatch", first, second)
	}
	current := &programImportState{binding: source}
	if err := registry.attach(current); err != nil || current.binding.Revision == old.binding.Revision {
		t.Fatal("pending review reusable", err)
	}
	if current.pull != pull {
		t.Fatal("requesting an increase discarded a waiting pull")
	}
	if err := registry.claim(old.binding, "raise"); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal("old review accepted", err)
	}
}

// A pull request waits for its person whatever the import does meanwhile, for they come to its card when they come to it:
// a turn's end, an idle stop and the next start among it. Another version of the import has none of it, and what the
// import itself does needs it at work (IMP-9; DESIGN-COMPUTE 43.12).
func TestProgramImportPullOutlivesItsRun(t *testing.T) {
	run, networkId := NewId(), NewId()
	source := programImportBinding{MemberId: NewId(), ProgramId: NewId(), EntryId: NewId(), EnclaveId: NewId(), AgentId: NewId(),
		Incarnation: 2, Revision: NewId(), Phase: "running"}
	for name, change := range map[string]struct {
		edit  func(state *programImportState, held *programImportControl)
		waits bool
	}{
		"at rest":         {edit: func(state *programImportState, _ *programImportControl) { state.binding.Phase = "ready" }, waits: true},
		"next turn":       {edit: func(*programImportState, *programImportControl) {}, waits: true},
		"another run":     {edit: func(state *programImportState, _ *programImportControl) { state.runId = NewId() }, waits: true},
		"stopped":         {edit: func(state *programImportState, _ *programImportControl) { state.binding.Phase = "stopped" }, waits: true},
		"failed":          {edit: func(state *programImportState, _ *programImportControl) { state.binding.Phase = "failed" }, waits: true},
		"another start":   {edit: func(state *programImportState, _ *programImportControl) { state.binding.Incarnation++ }, waits: true},
		"after its stop":  {edit: func(_ *programImportState, held *programImportControl) { held.pending = true }, waits: true},
		"another version": {edit: func(state *programImportState, _ *programImportControl) { state.binding.EntryId = NewId() }},
	} {
		held := &programImportControl{source: source, revision: NewId()}
		registry := &programImportLiveRegistry{programIdControls: map[Id]*programImportControl{source.ProgramId: held}}
		draft, pull := &programImportDraft{execution: ProgramImportExecution{ProgramId: source.ProgramId, EntryId: source.EntryId}}, &programPullReview{}
		if !registry.takePull(draft) || !registry.offerPull(draft, pull) || registry.takePull(&programImportDraft{execution: draft.execution}) {
			t.Fatalf("%s: the import's one place was not its first proposal's", name)
		}
		before := held.revision
		state := &programImportState{binding: source, runId: run, session: run}
		state.binding.Revision = NewId()
		change.edit(state, held)
		if err := registry.attach(state); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if waits := state.pull == pull && state.service == programPullHost(draft); waits != change.waits {
			t.Errorf("%s: the proposal waits: %t", name, waits)
		}
		if state.binding.Revision == before {
			t.Errorf("%s: the import's page kept its old revision", name)
		}
		registry.dropPull(draft)
		if registry.pullWaits(draft) || !registry.takePull(&programImportDraft{execution: draft.execution}) {
			t.Errorf("%s: a proposal that is over kept its place", name)
		}
	}
	// no action is offered while a stop is under way
	control := &programImportControl{source: source, revision: NewId(), pending: true}
	registry := &programImportLiveRegistry{programIdControls: map[Id]*programImportControl{source.ProgramId: control}}
	draft := &programImportDraft{execution: ProgramImportExecution{ProgramId: source.ProgramId, EntryId: source.EntryId}}
	registry.takePull(draft)
	registry.offerPull(draft, &programPullReview{})
	stopping := &programImportState{binding: source, runId: run, session: run}
	if err := registry.attach(stopping); err != nil || stopping.pull != nil || !registry.pullWaits(draft) {
		t.Errorf("an import that is stopping offers its pull request, or lost it: %v", err)
	}

	state := &programImportState{binding: source, runId: run, session: run}
	for phase, acts := range map[string]bool{"running": true, "ready": false, "stopping": false, "stopped": false, "waking": false, "failed": false} {
		state.binding.Phase = phase
		acting, err := state.execution(networkId)
		if (err == nil) != acts || err == nil && (acting.RunId != run || acting.NetworkId != networkId || !acting.Tainted) {
			t.Errorf("%s: the import acts for %+v, %v", phase, acting, err)
		}
	}
}

// What the import does while its person's device proves it again, as a card passes its limit or a turn ends, starts the
// proof over. What refuses it for good, or never stands still, refuses at once or after the last try.
func TestProgramImportRuntimeProvesAMovedImportAgain(t *testing.T) {
	run, networkId := NewId(), NewId()
	state := &programImportState{runId: run, session: run, binding: programImportBinding{MemberId: NewId(), ProgramId: NewId(),
		EntryId: NewId(), EnclaveId: NewId(), AgentId: NewId(), Incarnation: 1, Revision: NewId(), Phase: "running"}}
	for name, test := range map[string]struct {
		refusals []error
		looks    int
		runs     bool
	}{
		"still":        {looks: 1, runs: true},
		"moved once":   {refusals: []error{importMoved("its card", nil)}, looks: 2, runs: true},
		"always moves": {refusals: slices.Repeat([]error{importMoved("its card", nil)}, 9), looks: 3},
		"changed":      {refusals: []error{ErrProgramImportChanged}, looks: 1},
	} {
		looks := 0
		member := &Sidecar{clock: fixedClock{at: time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC)}}
		runtime := &programImportRuntime{owner: &programImportOwner{member: member, networkId: networkId,
			settings: &ProgramSettings{ImportReadTryMaxCount: 3, ImportReadRetryWindow: time.Second}},
			look: func(context.Context) (*programImportState, error) {
				looks++
				if looks <= len(test.refusals) {
					return nil, test.refusals[looks-1]
				}
				return state, nil
			}}
		execution, err := runtime.CurrentImportRun(t.Context())
		if runs := err == nil && execution != nil && execution.RunId == run; runs != test.runs || looks != test.looks || !runs && !errors.Is(err, ErrProgramImportHeld) {
			t.Errorf("%s: %+v, %v after %d looks", name, execution, err, looks)
		}
	}
}

// A private wake cannot attach a prior tool call by name or id. Changing
// the active installation, authenticated session or request loses it.
func TestProgramImportOwnerWakeReview(t *testing.T) {
	member := &Sidecar{}
	b := programImportBinding{ProgramId: NewId(), EntryId: NewId(), Revision: NewId(), Phase: "stopped"}
	tools := &EnclaveTools{core: member, run: NewId(), agent: NewId()}
	wake := &programImportWake{tools: tools}
	if err := wake.enter(member, b); err != nil {
		t.Fatal(err)
	}
	if (&programImportWake{}).enter(member, b) == nil || (&programImportWake{person: true, tools: tools}).enter(member, b) == nil ||
		wake.enter(&Sidecar{}, b) == nil {
		t.Fatal("unbound requester")
	}
	pin := &enclaveToolInvocation{id: NewId(), request: []byte{1}}
	tools.pending = &EnclaveToolPending{launch: pin}
	review := programImportWakeReview{binding: b, tools: tools, id: pin.id, pending: tools.pending}
	if wake.enter(member, b) == nil {
		t.Fatal("borrowed another tool's pending call")
	}
	wake.review = &review
	if err := wake.enter(member, b); err != nil || wake.review != nil {
		t.Fatal("lost exact review", err)
	}
	if wake.enter(member, b) == nil {
		t.Fatal("reused review")
	}
	for _, change := range []func(*programImportWakeReview){
		func(r *programImportWakeReview) { r.binding.EntryId = NewId() },
		func(r *programImportWakeReview) { r.binding.Revision = NewId() },
		func(r *programImportWakeReview) { r.tools = &EnclaveTools{} },
		func(r *programImportWakeReview) { r.pending = &EnclaveToolPending{launch: pin} },
		func(r *programImportWakeReview) { r.id = NewId() },
	} {
		other := review
		change(&other)
		wake.review = &other
		if wake.enter(member, b) == nil || wake.review != nil {
			t.Fatal("changed parked call")
		}
	}
	pin.closed = true
	wake.review = &review
	if wake.enter(member, b) == nil {
		t.Fatal("closed invocation")
	}
}

// Preserve the exact ciphertext while waiting. Only the second fresh
// personal review can use it after the ordinary signed decision arrives.
func TestProgramImportOwnerPendingRaise(t *testing.T) {
	world := newTestApprovalWorld(t)
	world.lookups[SidecarActionComputeBudgetRaise] = world.effect.lookup
	agent := NewId()
	shown := ProgramImportBudget{Period: world.clock.Now().UTC().Format("2006-01"), LimitNanoUsd: 45, SpentNanoUsd: 45}
	b := programImportBinding{ProgramId: NewId(), EntryId: NewId(), BillingAgentId: agent, Revision: NewId()}
	r := &programImportLiveRegistry{programIdControls: map[Id]*programImportControl{}}
	state := &programImportState{binding: b}
	if err := r.attach(state); err != nil {
		t.Fatal(err)
	}
	b = state.binding
	if previous, err := r.takeRaise(&b, shown, 90); err != nil || previous != nil {
		t.Fatal("first tap", err)
	}
	file := func(amount uint64) (*StoredApprovalRequest, *programImportRaiseReview) {
		action := world.action(testBudgetRaiseStored(t, agent, uint32(ComputeBudgetPeriodMonth), amount))
		action.RunId, action.AgentId = nil, nil
		request := world.pendingRequest(world.gate.Authorize(t.Context(), action, nil))
		budget := shown
		budget.LimitNanoUsd, budget.SpentNanoUsd = amount/2, amount/2
		return request, &programImportRaiseReview{gate: world.gate, id: request.ApprovalId(), request: bytes.Clone(request.Bytes), budget: budget, amount: amount}
	}
	request, pending := file(90)
	if _, approved, err := pending.action(t.Context(), world.gate, agent); err != nil || approved {
		t.Fatal("pending request", err)
	}
	if err := r.keepRaise(b, pending); err != nil {
		t.Fatal(err)
	}
	first := b
	review, err := r.takeRaise(&b, shown, 90)
	if err != nil || review != pending || b.Revision == first.Revision || r.keepRaise(first, pending) == nil {
		t.Fatal("pending request lost or late response accepted", err)
	}
	if _, _, err := review.action(t.Context(), world.gate, NewId()); err == nil {
		t.Fatal("another billing agent")
	}
	damaged := *review
	damaged.request = bytes.Clone(review.request)
	damaged.request[0] ^= 1
	if _, _, err := damaged.action(t.Context(), world.gate, agent); err == nil {
		t.Fatal("replaced request")
	}
	world.log.putDecision(request.ApprovalId(), world.approve(request))
	stored, approved, err := review.action(t.Context(), world.gate, agent)
	if err != nil || !approved || !bytes.Equal(stored.Bytes, request.Action.Bytes) {
		t.Fatal("approved original did not resume", err)
	}
	action := world.action(stored)
	action.RunId, action.AgentId = nil, nil
	action.mayReserve = func(id Id) bool { return id == review.id }
	if err := world.gate.Authorize(t.Context(), action, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := review.action(t.Context(), world.gate, agent); err == nil {
		t.Fatal("reused spent approval")
	}
	cancelled, cancelledReview := file(92)
	world.log.stateLock.Lock()
	world.log.approvalIdCancelled[cancelled.ApprovalId()] = true
	world.log.stateLock.Unlock()
	if _, _, err := cancelledReview.action(t.Context(), world.gate, agent); err == nil {
		t.Fatal("cancelled approval")
	}
	denied, deniedReview := file(94)
	world.log.putDecision(denied.ApprovalId(), world.decision(denied, world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, 1))
	if _, _, err := deniedReview.action(t.Context(), world.gate, agent); err == nil {
		t.Fatal("denied approval")
	}
	for _, edit := range []func(*ProgramImportBudget, *uint64){
		func(_ *ProgramImportBudget, amount *uint64) { *amount++ },
		func(b *ProgramImportBudget, _ *uint64) { b.Period = "2099-01" },
		func(b *ProgramImportBudget, _ *uint64) { b.SpentNanoUsd++ },
		func(b *ProgramImportBudget, _ *uint64) { b.LimitNanoUsd++ },
	} {
		if err := r.keepRaise(b, pending); err != nil {
			t.Fatal(err)
		}
		budget, amount := shown, uint64(90)
		edit(&budget, &amount)
		if previous, err := r.takeRaise(&b, budget, amount); err != nil || previous != nil {
			t.Fatal("changed terms reused the review", err)
		}
	}
}
