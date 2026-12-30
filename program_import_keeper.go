//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What the device that got an import does for it between its person's visits (§43.7). Its enclave says how long it has
// been idle; this device alone may stop it, start it or restore it:
//
//	idle       an import with no turn and nobody attached for its idle stop is stopped, its person's own standing choice,
//	           which their Get approved
//	spent      an import whose month's spend reached its budget is stopped, in a turn or between two: its machine draws on
//	           the budget while it only runs, and a turn asks only as it starts and before each call it pays for
//	started    an import whose enclave runs with nothing in it yet, because a keeper, another device or a run its person
//	           said yes to started it, gets its snapshot back, as a wake on this device does
//	left       what a setup, an update or a removal left behind when this device went away in the middle of it is ended
//	           (program_import_recover.go)
//	asked      a pull request the person's card asks for, which no process of this device waits for any more or could not
//	           deliver, is waited for again (program_import_pull_wait.go)
//	linked     an import whose link to this device ended, as this device restarts, gets a new one, without which it
//	           starts no turn
//	ended      an import whose harness ended by itself is stopped, and its page says so, with Retry; so is one whose
//	           start was cut off, as this device went away while it restored
//
// While this device is off none of it happens: an enclave no turn can start in runs until this device is back or its
// person stops it. The broker is never told whether an import is idle.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

const programImportKeeperComponent = "program-import-keeper"

// One per Sidecar. It runs only on a device that can launch enclaves.
type programImportKeeper struct {
	device   *Sidecar
	settings ProgramImportKeeperSettings
	ctx      context.Context
	cancel   context.CancelFunc
	running  sync.WaitGroup
	// asks for a pass now
	looks chan struct{}
}

// Registers the keeper with the compute components.
func init() {
	registerComputeComponent(programImportKeeperComponent, newProgramImportKeeper, (*programImportKeeper).close)
}

// The keeper of device, at work at once where the device can launch enclaves.
func newProgramImportKeeper(device *Sidecar) (*programImportKeeper, error) {
	keeper := DefaultProgramImportKeeperSettings()
	if settings := device.settings; settings != nil && settings.Program != nil && settings.Program.ImportKeeper != nil {
		keeper = settings.Program.ImportKeeper
	}
	self := &programImportKeeper{device: device, settings: *keeper, looks: make(chan struct{}, 1)}
	self.ctx, self.cancel = context.WithCancel(device.ctx)
	if settings := device.settings; settings != nil && settings.Enclave != nil && settings.Enclave.Client != nil && settings.Enclave.Client.Provision != nil {
		self.running.Go(self.run)
	}
	return self, nil
}

// Ends the keeper, and waits for a pass under way.
func (self *programImportKeeper) close() {
	self.cancel()
	self.running.Wait()
}

// Looks after the device's imports every CheckInterval, and at once when asked, until close.
func (self *programImportKeeper) run() {
	pause := self.settings.CheckInterval
	for {
		select {
		case <-self.device.clock.After(pause):
		case <-self.looks:
		case <-self.ctx.Done():
			return
		}
		waking, err := self.pass(self.ctx)
		if err != nil && self.ctx.Err() == nil && self.device.log != nil {
			self.device.log.Infof("[import] an import was not looked after: %v", err)
		}
		pause = self.settings.CheckInterval
		if waking {
			pause = min(pause, self.settings.WakingInterval)
		}
	}
}

// Looks after this device's imports now, beside the pass under way.
func (self *programImportKeeper) look() {
	select {
	case self.looks <- struct{}{}:
	default:
	}
}

// Whether this device ever reserved an import's enclave, so one without imports reads nothing else.
func (self *programImportKeeper) any() bool {
	local := self.device.LocalStore()
	if local == nil {
		return false
	}
	store, err := local.Directory(programImportRoomsDirectory, programImportRoomsDirectory)
	if err != nil {
		return false
	}
	entries, err := store.List("")
	return err == nil && 0 < len(entries)
}

// This device's owner of imports and every import of its person's, none where it hosts none or held none. One that another
// device installed, which that device looks after, has no installedEntryId.
func (self *programImportKeeper) installed(ctx context.Context) (*programImportOwner, []*ProgramImportProgress, error) {
	if !self.any() {
		return nil, nil, nil
	}
	settings, err := self.device.ProgramPacks()
	if err != nil {
		// not enrolled as one that hosts imports, or not yet
		return nil, nil, nil
	}
	owner, ok := settings.ImportHost.(*programImportOwner)
	if !ok || owner.provider == nil {
		return nil, nil, nil
	}
	items, err := owner.ListImports(ctx)
	if err != nil {
		return nil, nil, err
	}
	return owner, items, nil
}

// Looks after each installed import of this device once, and answers whether one still starts. One that cannot be read
// now waits for the next pass.
func (self *programImportKeeper) pass(ctx context.Context) (bool, error) {
	owner, items, err := self.installed(ctx)
	if err != nil {
		return false, err
	}
	if owner == nil {
		return false, nil
	}
	failures := []error{owner.recoverImports(ctx, items, self.settings.CheckTimeout)}
	waking := false
	for _, item := range items {
		if item.installedEntryId == (Id{}) {
			continue
		}
		starts, err := owner.keepImport(ctx, item, self.settings.CheckTimeout)
		waking, failures = waking || starts, append(failures, err)
	}
	failures = append(failures, owner.resumePulls(ctx, items, &self.settings, owner.resumePull))
	return waking, errors.Join(failures...)
}

// Whether enclave, as a card of its agent names it, is the import's: the one with the tag of the import's enclave alone.
func (self *ProgramImportReference) runsIn(enclave *AgentsEnclave) bool {
	enclaveId, err := ParseId(self.Enclave)
	return err == nil && slices.Contains(enclave.TagIds, EnclaveIdTagAtom(enclaveId))
}

// The name of this device's import that runs in enclave, where it is stopped and may start, else empty.
func (self *programImportKeeper) stoppedImport(ctx context.Context, enclave *AgentsEnclave) string {
	ctx, cancel := context.WithTimeout(ctx, self.settings.CheckTimeout)
	defer cancel()
	owner, items, err := self.installed(ctx)
	if err != nil {
		return ""
	}
	for _, item := range items {
		if item.installedEntryId == (Id{}) || !item.Reference.runsIn(enclave) {
			continue
		}
		state, _, err := owner.keptState(ctx, item)
		if err != nil || state.binding.Phase != "stopped" || !state.canWake {
			return ""
		}
		return item.Reference.Name
	}
	return ""
}

// One import's turn of a pass, and whether its enclave still starts.
func (self *programImportOwner) keepImport(ctx context.Context, receipt *ProgramImportProgress, timeout time.Duration) (bool, error) {
	checkCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	state, facts, err := self.keptState(checkCtx, receipt)
	if err != nil {
		return false, err
	}
	observed := facts.observation
	if self.live.claimed(receipt.programId) {
		return false, self.settleStart(checkCtx, receipt)
	}
	switch {
	case state.binding.Phase == "waking" && observed.fresh:
		return false, self.resumeImport(ctx, state.binding)
	case state.binding.Phase == "waking":
		return true, nil
	case state.harnessEnded():
		self.live.refuseStart(state.binding, state.binding.Incarnation, observed.failure)
		return false, self.stopImport(checkCtx, state.binding)
	case state.binding.Phase != "ready" && state.binding.Phase != "running":
		return false, nil
	}
	return false, observed.keep(receipt.Reference, func() error {
		return self.stopIdleImport(checkCtx, state.binding)
	}, func() (bool, error) {
		return self.stopSpentImport(checkCtx, state.binding, receipt)
	}, func() error {
		return self.linkImport(checkCtx, receipt.Reference)
	})
}

// What a pass does of an import that runs: it stops one that is idle or spent, and links one that goes on and has no
// link. The stops come first, since a link needs a month that still pays and an install as approved (verifiedOnce): an
// import that lost either while this device was off has to stop all the same. stopSpent says whether the month is spent.
func (self *programImportObservation) keep(reference *ProgramImportReference, stopIdle func() error, stopSpent func() (bool, error), link func() error) error {
	if self.idleFor(reference) {
		return stopIdle()
	}
	spent, err := stopSpent()
	if spent || self.bound {
		return err
	}
	// a month that could not be read stops nothing and costs the import no link
	return errors.Join(err, link())
}

// Whether its harness ended, or never began since its start was cut off, in an enclave that still runs: the failures the
// device itself stops an import for. One that is only silent goes on, as every silent enclave does (§11.11), until its
// person stops it.
func (self *programImportState) harnessEnded() bool {
	return self.binding.Phase == "failed" && (self.failure == "run" || self.failure == "cut") && self.canStop
}

// An installed import's state as this device's own controls see it, nil where another change of an import is under way.
func (self *programImportOwner) keptState(ctx context.Context, receipt *ProgramImportProgress) (*programImportState, *programImportFacts, error) {
	facts, err := self.importFacts(ctx, receipt, self.importClock().Now().UTC().Format("2006-01"))
	if err != nil {
		return nil, nil, err
	}
	state, err := facts.state(receipt)
	if err != nil {
		return nil, nil, err
	}
	if err := self.live.attach(state); err != nil {
		return nil, nil, err
	}
	return state, facts, ctx.Err()
}

// Whether its enclave says it has been idle for its idle stop. One that says nothing of it is never idle.
func (self *programImportObservation) idleFor(reference *ProgramImportReference) bool {
	return self.idle != nil && 0 < reference.Fields.IdleStop && time.Duration(reference.Fields.IdleStop)*time.Minute <= *self.idle
}

// Stops an import that is idle still once no turn can start any more.
func (self *programImportOwner) stopIdleImport(ctx context.Context, b programImportBinding) error {
	return self.stopImportWhile(ctx, b, func(receipt *ProgramImportProgress) bool {
		facts, err := self.importFacts(ctx, receipt, self.importClock().Now().UTC().Format("2006-01"))
		return err == nil && facts.target.Incarnation == b.Incarnation && facts.observation.idleFor(receipt.Reference)
	})
}

// Stops an import whose month's spend has reached its budget, unless its person raised that meanwhile. Answers whether
// it had.
func (self *programImportOwner) stopSpentImport(ctx context.Context, b programImportBinding, receipt *ProgramImportProgress) (bool, error) {
	_, budget, err := self.importBudget(ctx, receipt)
	if err != nil || !budget.reached() {
		return false, err
	}
	return true, self.stopImportWhile(ctx, b, func(receipt *ProgramImportProgress) bool {
		_, budget, err := self.importBudget(ctx, receipt)
		return err == nil && budget.reached()
	})
}

// Puts an import back into an enclave that something else than this device's own wake started.
func (self *programImportOwner) resumeImport(ctx context.Context, b programImportBinding) error {
	if !self.live.mutation.TryLock() {
		return nil
	}
	defer self.live.mutation.Unlock()
	facts, receipt, err := self.currentControl(ctx, b)
	if err != nil {
		return err
	}
	if !facts.observation.fresh {
		return nil
	}
	return self.restoreStarted(ctx, b, facts.lifecycle, receipt, facts.target)
}

// Looks at an import whose start or stop is claimed: where its start was lost on the way, its person may start it again.
func (self *programImportOwner) settleStart(ctx context.Context, receipt *ProgramImportProgress) error {
	if !self.live.mutation.TryLock() {
		// it is under way
		return nil
	}
	defer self.live.mutation.Unlock()
	state, facts, err := self.keptState(ctx, receipt)
	if err != nil {
		return err
	}
	self.live.settleStart(state, facts.card.CanStart)
	return nil
}

// Binds a ready import's runtime to this process again.
func (self *programImportOwner) linkImport(ctx context.Context, reference *ProgramImportReference) error {
	if !self.live.mutation.TryLock() {
		return nil
	}
	defer self.live.mutation.Unlock()
	return self.bindImportRuntime(ctx, reference)
}

// The person's own message to a stopped import, or their Start on its page: its next incarnation, on the same shape and
// provider, with no approval (§16.3). Where the plan's enclaves all run, the answer names the import that has been idle
// the longest, empty for none, beside the refusal.
func (self *programImportOwner) wakeImport(ctx context.Context, b programImportBinding) (string, error) {
	err := func() error {
		if !self.live.mutation.TryLock() {
			return ErrProgramImportChanged
		}
		defer self.live.mutation.Unlock()
		facts, receipt, err := self.currentControl(ctx, b)
		if err != nil {
			return err
		}
		if b.Phase != "stopped" {
			return ErrProgramImportChanged
		}
		return self.startImport(ctx, b, facts, receipt, &programImportWake{person: true})
	}()
	var limit *EnclaveLimitError
	if errors.As(err, &limit) && limit.Reason == EnclaveLimitReasonEnclaves {
		return self.oldestIdleImport(ctx), err
	}
	return "", err
}

// The name of the running import that has been idle the longest, empty where every one that runs has a turn. The log has
// why each other that runs is not it.
func (self *programImportOwner) oldestIdleImport(ctx context.Context) string {
	items, err := self.ListImports(ctx)
	if err != nil {
		self.notOffered("any import", err)
		return ""
	}
	return self.oldestIdleOf(ctx, items, self.keptState)
}

// Says in the log why an import is not offered.
func (self *programImportOwner) notOffered(which string, why any) {
	if self.member.log != nil {
		self.member.log.Infof("[import] %s is not offered to be stopped for another's start: %v", which, why)
	}
}

// oldestIdleImport among items by what look, keptState but in a test, finds of each: one that moved under its look is
// looked at again, as for its own page.
func (self *programImportOwner) oldestIdleOf(ctx context.Context, items []*ProgramImportProgress,
	look func(ctx context.Context, receipt *ProgramImportProgress) (*programImportState, *programImportFacts, error)) string {
	passed := self.notOffered
	oldest, name := time.Duration(0), ""
	for _, item := range items {
		which := "the import of enclave " + item.Reference.Enclave
		if item.installedEntryId == (Id{}) {
			passed(which, "this device holds no receipt of it that reads")
			continue
		}
		var state *programImportState
		var facts *programImportFacts
		if err := self.settings.readImport(ctx, self.importClock(), func() (err error) {
			state, facts, err = look(ctx, item)
			return err
		}); err != nil {
			passed(which, err)
			continue
		}
		if state.binding.Phase == "stopped" {
			continue
		}
		if state.binding.Phase != "ready" || !state.canStop || facts.observation.idle == nil {
			passed(which, fmt.Sprintf("it is %s, may be stopped: %t, open on a device or not yet idle: %t",
				state.binding.Phase, state.canStop, facts.observation.idle == nil))
			continue
		}
		if idle := *facts.observation.idle; name == "" || oldest < idle {
			oldest, name = idle, item.Reference.Name
		}
	}
	if name != "" && self.member.log != nil {
		self.member.log.Infof("[import] another's start found the plan's enclaves running, and the one idle the longest is offered to be stopped, for %s", oldest)
	}
	return name
}
