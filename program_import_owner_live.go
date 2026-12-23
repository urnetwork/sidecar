//go:build !ios_extension && !sidecar_http && !js

// Personal import controls use the registered device's keeper, the signed
// installation and the enrolled guest. A card never supplies a provider.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

var _ programImportLiveHost = (*programImportOwner)(nil)

const programImportLiveComponent = "program-import-live"

// The authenticated provisioning source keeps the guest and its snapshot
// bound to one billing agent. Each operation compares the exact target.
// Restore checks the sealed archive before unpacking. Erase commits only
// after an independent read proves that exact archive is gone.
type programImportLiveProvider interface {
	bindImportPayments(context.Context, programImportBinding, programImportPayments) error
	importObservation(context.Context, EnclaveLifecycleTarget, string) (*programImportObservation, error)
	importGuest(context.Context, EnclaveLifecycleTarget, Id) (ProgramImportEnclave, error)
	importRestore(context.Context, EnclaveLifecycleTarget, ProgramSha256) (ProgramSha256, error)
	importErase(context.Context, EnclaveLifecycleTarget, ProgramSha256) error
}

// Supplied by the device's enrolled source for a single current month.
// Revision covers the session, holds and execution state, including any
// unresolved effect. Nil holds means unknown. The guest cannot set it.
type programImportObservation struct {
	target         EnclaveLifecycleTarget
	memberId       Id
	billingAgentId Id
	exclusive      bool
	snapshot       ProgramSha256
	seal           ProgramSha256
	revision       Id
	period         string
	holds          map[Id]uint64
	uncertain      bool
	restored       bool
	tainted        bool
	gatewayOnly    bool
	failure        string
	agent          HarnessManageAgent
	commands       map[string]string
	// The mode in force at the guest's daemon (EnclaveEgressPlan.Applied), empty where the source has none.
	egress EnclaveEgressMode
	// Its enclave runs and the import is not in it yet; fresh where nothing was begun there, so it can be restored.
	waking bool
	fresh  bool
	// Its enclave runs and does not answer: nothing its guest says is known, and holds has none of its calls.
	silent bool
	// The guest holds this device's runtime link.
	bound bool
	// It is ready and holds no device's runtime link, so it takes no turn.
	unlinked bool
	// How long it has had no turn and nobody attached, nil where it has either or does not say.
	idle *time.Duration
}

// What it says of the import, in words for its person.
func (self *programImportObservation) report() []string {
	return []string{
		fmt.Sprintf("its enclave is silent: %t", self.silent), fmt.Sprintf("its enclave is starting: %t", self.waking), fmt.Sprintf("its files are restored: %t", self.restored),
		fmt.Sprintf("its enclave says %q failed", self.failure), fmt.Sprintf("its agent is %q", self.agent.Status),
		fmt.Sprintf("its run is %s", self.agent.Run), fmt.Sprintf("%d of its calls hold a charge", len(self.holds)),
		fmt.Sprintf("this device answers its enclave: %t", self.bound), fmt.Sprintf("it offers %d commands", len(self.commands)),
		fmt.Sprintf("its enclave's way out is %q", self.egress),
	}
}

// A read never carries authority across a newer keeper observation.
type programImportFacts struct {
	target      EnclaveLifecycleTarget
	read        *EnclaveSettingsRead
	lifecycle   *EnclaveLifecycle
	card        *EnclaveKeeperCard
	view        *protocol.EnclaveView
	observation *programImportObservation
}

// A new revision invalidates the owner's previous tap. The local pull
// and waiting raise both require a fresh review on process restart.
type programImportControl struct {
	source   programImportBinding
	revision Id
	pull     *programPullReview
	service  programPullHost
	pending  bool
	raise    *programImportRaiseReview
}

// A start this device undid, since what came up was not the import: its machine ran and stopped like any other, so the
// broker's record alone would read as an import that only waits for a message.
type programImportRefusedStart struct {
	entryId     Id
	incarnation uint64
	// The importFailure code the import's page gives.
	failure string
}

// The one turn to change an import on this device. Each change takes it at once or is refused; a new import alone waits
// for it, since it gives its turn up while a person decides it (programImportTurn). The zero value is free.
type programImportMutation struct {
	once sync.Once
	turn chan struct{}
}

// Holds one value while the turn is taken.
func (self *programImportMutation) taken() chan struct{} {
	self.once.Do(func() { self.turn = make(chan struct{}, 1) })
	return self.turn
}

// Takes the turn if it is free, and answers whether it did.
func (self *programImportMutation) TryLock() bool {
	select {
	case self.taken() <- struct{}{}:
		return true
	default:
		return false
	}
}

// Waits for the turn until ctx ends, whose error it then answers.
func (self *programImportMutation) Lock(ctx context.Context) error {
	select {
	case self.taken() <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Gives the turn back. Only its holder may call it: with the turn free it waits for the next holder's.
func (self *programImportMutation) Unlock() {
	<-self.taken()
}

// One new import's hold of the turn, on that import's own goroutine.
type programImportTurn struct {
	mutation *programImportMutation
	held     bool
}

// Names a new import's *programImportTurn in its context.
type programImportTurnKey struct{}

// Waits for the turn until ctx ends. Does nothing while this import holds it.
func (self *programImportTurn) take(ctx context.Context) error {
	if self.held {
		return nil
	}
	if err := self.mutation.Lock(ctx); err != nil {
		return err
	}
	self.held = true
	return nil
}

// Gives the turn back. Does nothing while this import does not hold it.
func (self *programImportTurn) release() {
	if self.held {
		self.held = false
		self.mutation.Unlock()
	}
}

// Runs wait, a person's decision, with the turn given up, so another import can be asked for meanwhile, and takes the
// turn again once it is made. What was checked before it is checked again by the caller.
func (self *programImportTurn) during(ctx context.Context, wait func() error) error {
	if self == nil {
		return wait()
	}
	self.release()
	if err := wait(); err != nil {
		return err
	}
	return self.take(ctx)
}

// One per Sidecar. The turn is shared by install, update and remove. No state lock crosses a provider call.
type programImportLiveRegistry struct {
	mutation          programImportMutation
	stateLock         sync.Mutex
	programIdControls map[Id]*programImportControl
	// Each import's newest refused start, until a later incarnation.
	programIdRefusedStarts map[Id]*programImportRefusedStart
	removal                *programImportRemovalGrant
	// The new imports under way on this device, in the order they were asked for.
	setups []*programImportSetupRun
	// The enclaves set up for an import that no signed record names, each stopped once by this process.
	haltedEnclaveIds map[Id]bool
}

// Build an empty registry even before the first signed installation.
func init() {
	registerComputeComponent(programImportLiveComponent, func(*Sidecar) (*programImportLiveRegistry, error) {
		return &programImportLiveRegistry{programIdControls: map[Id]*programImportControl{},
			programIdRefusedStarts: map[Id]*programImportRefusedStart{}}, nil
	}, nil)
}

// Each new service for the same member observes the same transition.
func (self *Sidecar) programImportLive() (*programImportLiveRegistry, error) {
	return sidecarComputeComponent[programImportLiveRegistry](self, programImportLiveComponent)
}

// A released or replaced provider cannot reuse a previous program handle.
func (self *programImportOwner) liveCurrent(ctx context.Context) error {
	if self == nil || self.provider == nil || self.provider.programImportLiveProvider == nil || self.live == nil ||
		self.member == nil || self.member.clock == nil || self.store == nil || self.scope.memberId == (Id{}) {
		return ErrProgramImportUnavailable
	}
	if err := self.current(ctx); err != nil {
		return err
	}
	if err := self.provider.current(self.member); err != nil {
		return err
	}
	return ctx.Err()
}

// Use the enrolled device's clock for budgets and incarnations.
func (self *programImportOwner) importClock() Clock {
	if self == nil || self.member == nil {
		return nil
	}
	return self.member.clock
}

// Check the sealed receipt again after all independent observations.
func (self *programImportOwner) checkLiveEntry(ctx context.Context, receipt *ProgramImportProgress) error {
	if err := self.liveCurrent(ctx); err != nil {
		return err
	}
	view, err := self.store.DefinitionSnapshot(ctx)
	if err != nil {
		return ErrProgramImportChanged
	}
	v := view.version(receipt.programId)
	if v == nil || v.Source != RecordSourceApprover {
		return ErrProgramImportChanged
	}
	if v.EntryId != receipt.installedEntryId {
		return importMoved("its record", nil)
	}
	current, err := self.importReceiptIn(ctx, v, view)
	if err != nil || current == nil || current.Seal != receipt.Seal || current.billingAgentId != receipt.billingAgentId ||
		current.installedEntryId != receipt.installedEntryId || current.programId != receipt.programId {
		return ErrProgramImportChanged
	}
	return self.liveCurrent(ctx)
}

// Read the device's verified membership and the keeper's admitted target.
// A stale guest cannot name the member, its price, or its successor.
func (self *programImportOwner) importFacts(ctx context.Context, receipt *ProgramImportProgress, period string) (*programImportFacts, error) {
	if err := self.liveCurrent(ctx); err != nil {
		return nil, err
	}
	id, err := ParseId(receipt.Reference.Enclave)
	if err != nil {
		return nil, ErrProgramImportChanged
	}
	lifecycle, err := self.member.EnclaveLifecycle()
	if err != nil || lifecycle == nil || lifecycle.Sidecar != self.member || lifecycle.Keeper == nil || lifecycle.Store == nil ||
		lifecycle.Keeper.Store != lifecycle.Store || lifecycle.Keeper.Observe == nil {
		return nil, ErrProgramImportUnavailable
	}
	read, err := lifecycle.Store.Read(ctx, id)
	if err != nil || read == nil || read.Version == 0 || len(read.PassedOver) != 0 || read.File == nil ||
		read.File.EnclaveId != id || read.File.Role != "agents" || read.File.Shape != receipt.Reference.Fields.Size {
		return nil, ErrProgramImportChanged
	}
	target, boot, err := enclaveKeeperTarget(read.File, lifecycle.Store.settings)
	if err != nil || !bytes.Equal(boot.GetSidecarId(), self.deviceId.Bytes()) {
		return nil, ErrProgramImportChanged
	}
	card, err := lifecycle.Keeper.Card(ctx, id)
	if err != nil || card == nil || card.Indexer {
		return nil, ErrProgramImportChanged
	}
	if card.Target != target {
		return nil, importMoved("another start of its enclave", nil)
	}
	current, err := lifecycle.Keeper.Observe(ctx, target)
	if err != nil || current == nil || current.View == nil {
		return nil, ErrProgramImportUnavailable
	}
	view := current.View
	hash := EnclaveBootstrapSha256(read.File.Incarnation(target.Incarnation).Bootstrap)
	if view.Incarnation != target.Incarnation || !bytes.Equal(view.EnclaveId, id.Bytes()) ||
		!bytes.Equal(hash[:], view.BootstrapSha256) || view.Provider != read.File.Provider || view.Label != read.File.Label ||
		view.Shape != read.File.Shape || view.Role != boot.Role || view.PricePerHour == 0 {
		return nil, ErrProgramImportChanged
	}
	if card.Running != (view.State == protocol.EnclaveState_ENCLAVE_STATE_RUNNING) {
		return nil, importMoved("its enclave's state", nil)
	}
	facts, err := self.provider.importObservation(ctx, target, period)
	if err != nil {
		return nil, importMoved("what its enclave answers", err)
	}
	if facts == nil || facts.uncertain || facts.revision == (Id{}) || !facts.exclusive || facts.holds == nil ||
		facts.target != target || facts.period != period || facts.memberId != self.scope.memberId ||
		facts.billingAgentId != receipt.billingAgentId || facts.snapshot.String() != receipt.Reference.Snapshot || facts.seal != receipt.Seal {
		return nil, ErrProgramImportChanged
	}
	observation := *facts
	observation.holds = maps.Clone(facts.holds)
	observation.commands = maps.Clone(facts.commands)
	return &programImportFacts{target: target, read: read, lifecycle: lifecycle, card: card, view: view, observation: &observation}, self.liveCurrent(ctx)
}

// Whether nothing can leave the import's enclave at now (§7.8, §43.8, QD-2062): its settings and the mode in force at its
// guest are both none, and no rule lets it dial another device's services. False where any of it is not proved.
func (self *programImportFacts) contained(member *Sidecar, config *ConfigState, now time.Time) bool {
	if self.observation.egress != EnclaveEgressNone {
		return false
	}
	view, err := sponsorCrossingView(member, self.read, self.observation.memberId, config, now)
	return err == nil && view.guest == self.target.SidecarId && !view.reaches()
}

// The only process that can offer Talk is the named headless agent of
// the verified guest. Opening it later also checks the signed SSH roster.
func (self *programImportFacts) state(receipt *ProgramImportProgress) (*programImportState, error) {
	observed := self.observation
	b := programImportBinding{MemberId: observed.memberId, ProgramId: receipt.programId, EntryId: receipt.installedEntryId,
		EnclaveId: self.target.EnclaveId, Incarnation: self.target.Incarnation, Snapshot: observed.snapshot, Seal: observed.seal,
		BillingAgentId: observed.billingAgentId, Revision: observed.revision}
	state := &programImportState{pricePerHour: self.view.PricePerHour, report: observed.report()}
	switch self.view.State {
	case protocol.EnclaveState_ENCLAVE_STATE_REQUESTED, protocol.EnclaveState_ENCLAVE_STATE_CREATING, protocol.EnclaveState_ENCLAVE_STATE_ATTESTING,
		protocol.EnclaveState_ENCLAVE_STATE_PROVISIONED, protocol.EnclaveState_ENCLAVE_STATE_JOINING:
		b.Phase = "waking"
	case protocol.EnclaveState_ENCLAVE_STATE_RUNNING:
		if observed.waking {
			b.Phase = "waking"
			break
		}
		state.canStop = self.card.CanStop
		if observed.failure == "run" {
			b.Phase, state.failure = "failed", observed.failure
			break
		}
		if observed.silent || self.card.Unreachable || self.view.Unreachable {
			b.Phase, state.failure = "failed", "silent"
			break
		}
		b.Phase = "ready"
		a := observed.agent
		if !observed.restored || !observed.tainted || !observed.gatewayOnly || observed.failure != "" ||
			a.Id == (Id{}) || a.Id == observed.billingAgentId || a.Run == (Id{}) || a.Parent != nil ||
			a.Name != receipt.Reference.Name || a.Model != receipt.Reference.Fields.Model || !a.Status.valid() || a.Status == AgentStateOffline {
			return nil, ErrProgramImportChanged
		}
		if a.Status != AgentStateIdle {
			b.Phase = "running"
		}
		b.AgentId = a.Id
		state.runId, state.session, state.agentName = a.Run, a.Run, a.Name
		state.commands, state.unlinked = maps.Clone(observed.commands), observed.unlinked
	case protocol.EnclaveState_ENCLAVE_STATE_STOPPING:
		b.Phase = "stopping"
	case protocol.EnclaveState_ENCLAVE_STATE_STOPPED:
		b.Phase = "stopped"
		// Retry is offered where the start it stopped from was refused (attach), Start where it was not
		state.canRetry, state.canWake = self.card.CanStart, self.card.CanStart
	case protocol.EnclaveState_ENCLAVE_STATE_FAILED:
		b.Phase = "failed"
		state.failure, _ = importFailure(observed.failure)
		state.canRetry = self.card.CanStart && state.failure == "start"
	default:
		return nil, ErrProgramImportUnavailable
	}
	state.binding = b
	return state, nil
}

// Merge a provider revision and a local proposal without exposing a
// process credential. Any different incarnation discards the proposal.
// A machine stopped because its start was refused is a failed import, with why.
func (self *programImportLiveRegistry) attach(state *programImportState) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if refused := self.programIdRefusedStarts[state.binding.ProgramId]; refused.of(state.binding) && state.binding.Phase == "stopped" {
		state.binding.Phase, state.failure = "failed", refused.failure
	}
	b := state.binding
	control := self.programIdControls[b.ProgramId]
	if control == nil || control.source != b {
		if control != nil && control.source.EntryId == b.EntryId && control.source.Incarnation > b.Incarnation {
			return ErrProgramImportChanged
		}
		held := control
		control = &programImportControl{source: b, revision: NewId()}
		// a turn that begins or ends leaves what the person has not decided yet
		if held != nil && held.pull != nil && !held.pending && held.source.sameStart(b) && held.pull.proposal.Run == state.runId {
			control.pull, control.service = held.pull, held.service
		}
		self.programIdControls[b.ProgramId] = control
	}
	state.binding.Revision = control.revision
	state.pull, state.service = control.pull, control.service
	if control.pending {
		state.canRetry, state.canStop, state.canWake = false, false, false
		state.session = Id{}
		state.pull, state.service = nil, nil
	}
	return nil
}

// Whether this is the start b's incarnation came from. False for nil.
func (self *programImportRefusedStart) of(b programImportBinding) bool {
	return self != nil && self.entryId == b.EntryId && self.incarnation == b.Incarnation
}

// Keeps why this device undid the start of one incarnation of b's import.
func (self *programImportLiveRegistry) refuseStart(b programImportBinding, incarnation uint64, failure string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.programIdRefusedStarts[b.ProgramId] = &programImportRefusedStart{entryId: b.EntryId, incarnation: incarnation, failure: failure}
}

// Whether this device undid the start b's incarnation came from.
func (self *programImportLiveRegistry) startRefused(b programImportBinding) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.programIdRefusedStarts[b.ProgramId].of(b)
}

// Gives back b's claimed start, which is known to have started nothing, so the person may ask again.
func (self *programImportLiveRegistry) release(b programImportBinding) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	control := self.programIdControls[b.ProgramId]
	if control == nil || !control.pending {
		return
	}
	b.Revision = control.source.Revision
	if control.source == b {
		control.pending, control.revision = false, NewId()
	}
}

// Runs b's claimed stop. One that fails, a lost connection's too, gives its claim back: a stop names one incarnation, so
// asking for it again ends nothing else, and a claim kept would leave the import running and charged with no stop, no
// turn and no idle stop (§43.7).
func (self *programImportLiveRegistry) stopClaimed(b programImportBinding, stop func() error) error {
	err := stop()
	if err != nil {
		self.release(b)
	}
	return err
}

// Whether a start or a stop of the program's import is claimed, whose end no newer look has shown.
func (self *programImportLiveRegistry) claimed(programId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	control := self.programIdControls[programId]
	return control != nil && control.pending
}

// Gives back the claim of a start whose answer was lost, where its enclave, stopped still, may be started: it started
// nothing. Call it with the turn held, which a start keeps until it is over, and with what was read since then. The next
// Start asks for the same incarnation, so nothing starts twice.
func (self *programImportLiveRegistry) settleStart(state *programImportState, canStart bool) {
	if canStart && (state.binding.Phase == "stopped" || state.binding.Phase == "failed") {
		self.release(state.binding)
	}
}

// Rebuild one card. Read-only callers never register a runtime, stop
// a machine, or start an agent on the strength of a displayed name.
func (self *programImportOwner) importState(ctx context.Context, entryId Id) (*programImportState, error) {
	if entryId == (Id{}) {
		return nil, ErrProgramImportChanged
	}
	install, err := self.installation(ctx, entryId, Id{}, ProgramSha256{})
	if err != nil {
		return nil, err
	}
	receipt := install.receipt
	facts, err := self.importFacts(ctx, receipt, self.importClock().Now().UTC().Format("2006-01"))
	if err != nil {
		return nil, err
	}
	state, err := facts.state(receipt)
	if err != nil {
		return nil, err
	}
	// a config that does not verify proves nothing
	if config, err := self.member.verifiedConfigState(); err == nil {
		state.contained = facts.contained(self.member, config, self.importClock().Now())
	}
	if state.session != (Id{}) {
		state.enclave, err = self.provider.importGuest(ctx, facts.target, entryId)
		if err != nil || state.enclave == nil {
			return nil, ErrProgramImportUnavailable
		}
	}
	if err := self.checkLiveEntry(ctx, receipt); err != nil {
		return nil, err
	}
	if err := self.live.attach(state); err != nil {
		return nil, err
	}
	return state, ctx.Err()
}

// Reserve one exact action. Do not repeat an uncertain effect. The
// provider must supply a new reconciled revision before another attempt.
func (self *programImportLiveRegistry) claim(b programImportBinding, action string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.programIdControls[b.ProgramId].claim(b, action)
}

// Takes host's proposal back where it is still the one that waits, so the import's next one can.
func (self *programImportLiveRegistry) dropPull(programId Id, host programPullHost) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if control := self.programIdControls[programId]; control != nil && control.pull != nil && control.service == host {
		control.pull, control.service, control.revision = nil, nil, NewId()
	}
}

// The registry lock protects the revision and pending reviews together.
func (self *programImportControl) claim(b programImportBinding, action string) error {
	if self == nil || self.pending || b.Revision != self.revision {
		return ErrProgramImportChanged
	}
	b.Revision = self.source.Revision
	if self.source != b {
		return ErrProgramImportChanged
	}
	switch action {
	case "stop", "start":
		self.pending = true
		self.pull, self.service = nil, nil
	case "pull":
		self.pull, self.service = nil, nil
	case "raise":
		// The person can still review a waiting pull against fresh terms.
	default:
		return ErrProgramImportChanged
	}
	self.revision = NewId()
	self.raise = nil
	return nil
}

// Reacquire both the enrolled guest and the signed installation inside
// the shared mutation reservation, before the first irreversible step.
func (self *programImportOwner) currentControl(ctx context.Context, b programImportBinding) (*programImportFacts, *ProgramImportProgress, error) {
	install, err := self.installation(ctx, b.EntryId, Id{}, ProgramSha256{})
	if err != nil {
		return nil, nil, err
	}
	facts, err := self.importFacts(ctx, install.receipt, self.importClock().Now().UTC().Format("2006-01"))
	if err != nil {
		return nil, nil, err
	}
	active, err := facts.state(install.receipt)
	if err != nil || self.live.attach(active) != nil {
		return nil, nil, ErrProgramImportChanged
	}
	if active.binding != b {
		return nil, nil, importMoved("its record or its enclave", nil)
	}
	if err := self.checkLiveEntry(ctx, install.receipt); err != nil {
		return nil, nil, err
	}
	return facts, install.receipt, nil
}

// Use the normal keeper stop. Nothing here deletes the sealed snapshot.
func (self *programImportOwner) stopImport(ctx context.Context, b programImportBinding) error {
	return self.stopImportWhile(ctx, b, func(*ProgramImportProgress) bool { return true })
}

// stopImport, given up without a stop where still does not hold once the stop is claimed, from when no turn may start.
func (self *programImportOwner) stopImportWhile(ctx context.Context, b programImportBinding, still func(receipt *ProgramImportProgress) bool) error {
	if !self.live.mutation.TryLock() {
		return ErrProgramImportChanged
	}
	defer self.live.mutation.Unlock()
	facts, receipt, err := self.currentControl(ctx, b)
	if err != nil {
		return err
	}
	if !facts.card.CanStop || !facts.card.Running || facts.lifecycle.RequestStop == nil {
		return ErrProgramImportChanged
	}
	if err := self.live.claim(b, "stop"); err != nil {
		return err
	}
	if !still(receipt) {
		self.live.release(b)
		return nil
	}
	return self.live.stopClaimed(b, func() error {
		return facts.lifecycle.stopReviewed(ctx, facts.target, facts.card, EnclaveStopRecord{Cause: EnclaveStopPerson}, func() bool {
			return self.liveCurrent(ctx) == nil
		})
	})
}

// No paid operation may borrow a related program's budget or use a
// reservation left over from a different run.
func (self *programImportOwner) checkImportPayment(ctx context.Context, receipt *ProgramImportProgress) error {
	charges, budget, err := self.importBudget(ctx, receipt)
	if err != nil {
		return err
	}
	if !charges.admits(budget) {
		return ErrProgramImportBudget
	}
	return ctx.Err()
}

// What an import was charged this month and the budget that is under.
func (self *programImportOwner) importBudget(ctx context.Context, receipt *ProgramImportProgress) (*ProgramImportCharges, *ProgramImportBudget, error) {
	id, err := ParseId(receipt.Reference.Enclave)
	snapshot, ok := agentxSha256(receipt.Reference.Snapshot)
	if err != nil || !ok {
		return nil, nil, ErrProgramImportChanged
	}
	charges, err := self.ImportCharges(ctx, id, snapshot)
	if err != nil {
		return nil, nil, err
	}
	budget, err := charges.budget(self.importClock().Now(), id, snapshot, receipt.Reference.Fields.BudgetMonth)
	if err != nil || charges.ProgramId != receipt.programId || charges.BillingAgentId != receipt.billingAgentId {
		return nil, nil, ErrProgramImportChanged
	}
	return charges, budget, nil
}

// A retry is a personal start for this exact reconciled failure. Recheck
// capacity through the lifecycle, then restore and verify before binding.
func (self *programImportOwner) retryImport(ctx context.Context, b programImportBinding) error {
	if !self.live.mutation.TryLock() {
		return ErrProgramImportChanged
	}
	defer self.live.mutation.Unlock()
	facts, receipt, err := self.currentControl(ctx, b)
	if err != nil {
		return err
	}
	if b.Phase != "failed" || facts.observation.failure != "start" && !self.live.startRefused(b) {
		return ErrProgramImportChanged
	}
	return self.startImport(ctx, b, facts, receipt, &programImportWake{person: true})
}

// The enrolled source identifies the sender of a real message. For a
// non-person send it keeps one dedicated native tool session on that
// call and discards the entire wake when the call ends.
type programImportWake struct {
	person bool
	tools  *EnclaveTools
	review *programImportWakeReview
}

// Only the exact original live call can resume its kind 19 request.
type programImportWakeReview struct {
	binding programImportBinding
	tools   *EnclaveTools
	id      Id
	pending *EnclaveToolPending
}

// Consume any previous proof before rechecking. A changed call cannot
// present the original request or automatically file a replacement.
func (self *programImportWake) enter(member *Sidecar, b programImportBinding) error {
	review := self.review
	self.review = nil
	tools := self.tools
	if self.person {
		if tools != nil || review != nil {
			return ErrProgramImportChanged
		}
		return nil
	}
	if tools == nil || tools.core != member || member == nil || tools.run == (Id{}) || tools.agent == (Id{}) {
		return ErrProgramImportChanged
	}
	if review == nil {
		if tools.pending != nil {
			return ErrProgramImportChanged
		}
		return nil
	}
	if review.binding != b || review.tools != tools || review.pending == nil || tools.PendingLaunch(review.id) != review.pending {
		return ErrProgramImportChanged
	}
	return nil
}

// The owner keeps both hooks private. The provider checks payment before
// each turn and paid operation and on every change in charges or holds.
// It invokes wake only for an authenticated send, never for opening Talk.
type programImportPayments struct {
	check func(context.Context) error
	wake  func(context.Context, *programImportWake) error
}

// Bind the observed incarnation once. Each new guest replaces these
// callbacks after restore. An old callback cannot wake or stop a successor.
func (self *programImportOwner) bindImportPayments(ctx context.Context, b programImportBinding) error {
	current := func(ctx context.Context) (*programImportState, error) {
		state, err := self.importState(ctx, b.EntryId)
		if err != nil {
			return nil, err
		}
		active := state.binding
		if active.Incarnation != b.Incarnation || active.ProgramId != b.ProgramId || active.EntryId != b.EntryId ||
			active.EnclaveId != b.EnclaveId || active.MemberId != b.MemberId || active.BillingAgentId != b.BillingAgentId ||
			active.Seal != b.Seal || active.Snapshot != b.Snapshot || active.AgentId != (Id{}) && active.AgentId != b.AgentId {
			return nil, ErrProgramImportChanged
		}
		return state, nil
	}
	hooks := programImportPayments{}
	check := func(ctx context.Context) error {
		state, err := current(ctx)
		if err != nil {
			return err
		}
		if state.session == (Id{}) || !state.canStop {
			return ErrProgramImportUnavailable
		}
		facts, receipt, err := self.currentControl(ctx, state.binding)
		if err != nil {
			return err
		}
		if err := self.checkImportPayment(ctx, receipt); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.As(err, new(*programImportMovedError)) {
				// nothing says yet that its budget is spent
				return err
			}
			return errors.Join(err, self.stopImport(ctx, state.binding))
		}
		if !facts.card.Running || receipt.CheckInstall(ctx, state.enclave) != nil {
			return ErrProgramImportChanged
		}
		return self.checkLiveEntry(ctx, receipt)
	}
	hooks.check = func(ctx context.Context) error {
		return self.settings.readImport(ctx, self.importClock(), func() error { return check(ctx) })
	}
	hooks.wake = func(ctx context.Context, wake *programImportWake) error {
		if wake == nil || !self.live.mutation.TryLock() {
			return ErrProgramImportChanged
		}
		defer self.live.mutation.Unlock()
		state, err := current(ctx)
		if err != nil {
			wake.review = nil
			return err
		}
		if err := wake.enter(self.member, state.binding); err != nil {
			return err
		}
		if state.binding.Phase != "stopped" {
			return ErrProgramImportChanged
		}
		facts, receipt, err := self.currentControl(ctx, state.binding)
		if err != nil {
			return err
		}
		return self.startImport(ctx, state.binding, facts, receipt, wake)
	}
	if _, err := current(ctx); err != nil {
		return err
	}
	return self.provider.bindImportPayments(ctx, b, hooks)
}

// Personal starts use the keeper's verified authority. A run first has
// to spend the normal signed start action, even if the price is unchanged.
func (self *programImportOwner) startImport(ctx context.Context, b programImportBinding, facts *programImportFacts, receipt *ProgramImportProgress, wake *programImportWake) error {
	if !facts.card.CanStart {
		return ErrProgramImportChanged
	}
	ref := receipt.Reference
	model, err := self.GatewayModel(ctx, ref.Fields.Harness, ref.Task, ref.Fields.Model)
	if err != nil || model != ref.Fields.Model {
		return ErrProgramImportChanged
	}
	if err := self.checkImportPayment(ctx, receipt); err != nil {
		return err
	}
	var next EnclaveLifecycleTarget
	if wake.person {
		if err := self.live.claim(b, "start"); err != nil {
			return err
		}
		next, err = self.startByPerson(ctx, facts)
		if err != nil {
			if enclaveStartRefused(err) || self.startsStill(ctx, facts) {
				self.live.release(b)
			}
			return err
		}
	} else {
		read, err := facts.lifecycle.Store.Read(ctx, b.EnclaveId)
		if err != nil || read == nil || read.File == nil {
			return ErrProgramImportChanged
		}
		prior, _, err := enclaveKeeperTarget(read.File, facts.lifecycle.Store.settings)
		if err != nil || prior != facts.target {
			return ErrProgramImportChanged
		}
		tools := wake.tools
		req, err := tools.Start(ctx, read.File.Name)
		if err != nil {
			return err
		}
		fields := req.Action.Action.GetEnclave()
		if req.Kind != SidecarActionEnclaveCreate || req.Uses != 1 || !bytes.Equal(fields.GetEnclaveId(), b.EnclaveId.Bytes()) ||
			fields.GetIncarnation() != b.Incarnation+1 {
			return ErrProgramImportChanged
		}
		action, err := NewSidecarAction(req.Action, req.PolicyRisk, req.AgentAskedRisk, &tools.run, &tools.agent)
		if err != nil {
			return err
		}
		if err := self.checkLiveEntry(ctx, receipt); err != nil {
			return err
		}
		action.Effect, action.Uses = req.Effect, req.Uses
		action.mayReserve = func(id Id) bool {
			return id != (Id{}) && ctx.Err() == nil && self.live.claim(b, "start") == nil
		}
		if err := self.member.Authorize(ctx, action, nil); err != nil {
			var waiting *ApprovalPendingError
			if errors.As(err, &waiting) && ctx.Err() == nil {
				pending := tools.PendingLaunch(waiting.ApprovalId)
				if pending == nil {
					return ErrProgramImportChanged
				}
				wake.review = &programImportWakeReview{binding: b, tools: tools, id: waiting.ApprovalId, pending: pending}
			}
			return err
		}
		if err := enclaveLaunchOutcome(action.Outcome); err != nil {
			if action.Outcome != nil && action.Outcome.State == ApprovalOutcomeNotDone {
				self.live.release(b)
			}
			return err
		}
		current, err := facts.lifecycle.Store.Read(ctx, b.EnclaveId)
		if err != nil || current == nil || current.File == nil {
			return ErrProgramImportChanged
		}
		next, _, err = enclaveKeeperTarget(current.File, facts.lifecycle.Store.settings)
		if err != nil || next.EnclaveId != b.EnclaveId || next.Incarnation != b.Incarnation+1 || next.SidecarId == facts.target.SidecarId {
			return ErrProgramImportChanged
		}
	}
	return self.restoreStarted(ctx, b, facts.lifecycle, receipt, next)
}

// Puts the import of b into next, an enclave that was just started for it: its snapshot, the check of every sealed file,
// its month and its link to this device. Anything short of that stops the machine, with why on the import's page.
func (self *programImportOwner) restoreStarted(ctx context.Context, b programImportBinding, lifecycle *EnclaveLifecycle, receipt *ProgramImportProgress, next EnclaveLifecycleTarget) error {
	fail := func(cause error, failure string) error {
		if failure != "" {
			self.live.refuseStart(b, next.Incarnation, failure)
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), self.member.settings.Enclave.JoiningTimeout)
		defer cancel()
		return errors.Join(cause, lifecycle.Stop(cleanup, next, SidecarActConfirmed, EnclaveStopRecord{Cause: EnclaveStopPerson}))
	}
	if err := self.checkLiveEntry(ctx, receipt); err != nil {
		return fail(err, "")
	}
	restored, err := self.provider.importRestore(ctx, next, b.Snapshot)
	if err != nil {
		return fail(ErrProgramImportChanged, importRestoreFailure(err))
	}
	if restored != b.Snapshot {
		return fail(ErrProgramImportChanged, "snapshot")
	}
	guest, err := self.provider.importGuest(ctx, next, b.EntryId)
	if err != nil {
		return fail(ErrProgramImportChanged, "start")
	}
	if receipt.CheckInstall(ctx, guest) != nil {
		return fail(ErrProgramImportChanged, "install")
	}
	if err := self.checkImportPayment(ctx, receipt); err != nil {
		return fail(err, "")
	}
	if err := self.bindImportRuntime(ctx, receipt.Reference); err != nil {
		return fail(err, "start")
	}
	return nil
}

// What a refused restore is shown as (importFailure): its snapshot where that or its files are what failed, so its page
// offers Set up again too, else its start (§43.9).
func importRestoreFailure(err error) string {
	if errors.Is(err, ErrProgramImportSnapshot) || errors.Is(err, ErrProgramImportSnapshotSize) {
		return "snapshot"
	}
	return "start"
}

// Store one immutable checked proposal under the exact installed run.
// Another proposal must wait for a decision or a new run.
func (self *programImportOwner) stageImportPull(ctx context.Context, b programImportBinding, review *programPullReview, host programPullHost) error {
	if review == nil || host == nil || !self.live.mutation.TryLock() {
		return ErrProgramImportChanged
	}
	defer self.live.mutation.Unlock()
	facts, receipt, err := self.currentControl(ctx, b)
	if err != nil {
		return err
	}
	p := review.proposal.clone()
	if p.Program != b.ProgramId || p.ImportEntry != b.EntryId.String() || p.ImportName != receipt.Reference.Name ||
		p.Run == (Id{}) || p.Run != facts.observation.agent.Run {
		return ErrProgramImportChanged
	}
	checked, err := p.review(ctx, host, review.secrets)
	if err != nil || checked.digest != review.digest {
		return ErrProgramImportChanged
	}
	if err := self.checkLiveEntry(ctx, receipt); err != nil {
		return err
	}
	self.live.stateLock.Lock()
	defer self.live.stateLock.Unlock()
	control := self.live.programIdControls[b.ProgramId]
	if control == nil || control.revision != b.Revision || control.pull != nil || control.pending {
		return ErrProgramImportChanged
	}
	control.pull, control.service, control.revision = checked, host, NewId()
	control.raise = nil
	return nil
}

// The person's tap binds both exact branch bytes and the full kind 26
// action. Delivery repeats the independent permit and branch checks.
func (self *programImportOwner) confirmImportPull(ctx context.Context, b programImportBinding, proposal programPullProposal) error {
	if !self.live.mutation.TryLock() {
		return ErrProgramImportChanged
	}
	defer self.live.mutation.Unlock()
	state, err := self.importState(ctx, b.EntryId)
	if err != nil || state.binding != b {
		return ErrProgramImportChanged
	}
	return self.confirmPull(ctx, state, proposal)
}

// Delivers draft, whose card its person approved, if it is still what waits. A press on the import's page may hold the
// turn for the same decision, and delivers it then: nothing is left to do here after that.
func (self *programImportOwner) deliverImportPull(ctx context.Context, draft *programImportDraft) error {
	if err := self.live.mutation.Lock(ctx); err != nil {
		return err
	}
	defer self.live.mutation.Unlock()
	state, err := self.importState(ctx, draft.execution.EntryId)
	if err != nil || state.pull == nil || state.service != programPullHost(draft) {
		return ErrProgramImportChanged
	}
	return self.confirmPull(ctx, state, state.pull.proposal)
}

// Under the turn, with state just read.
func (self *programImportOwner) confirmPull(ctx context.Context, state *programImportState, proposal programPullProposal) error {
	if state.pull == nil || state.service == nil || proposal.Run != state.runId {
		return ErrProgramImportChanged
	}
	checked, err := proposal.clone().review(ctx, state.service, state.pull.secrets)
	if err != nil || checked.digest != state.pull.digest {
		return ErrProgramImportChanged
	}
	if err := self.authorizeImportPull(ctx, state.binding, checked, state.service); err != nil {
		return err
	}
	// it is open; an import that began or ended a turn meanwhile has another revision, and the proposal still goes
	if self.live.claim(state.binding, "pull") != nil {
		self.live.dropPull(state.binding.ProgramId, state.service)
	}
	return nil
}
