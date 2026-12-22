//go:build !ios_extension && !sidecar_http

// An import's idle stop and wake. The provider owns the persistent count of running
// enclaves and incarnations so another device cannot reset either limit (§43.7).

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// The provider checks the same limits atomically at Start. A wake opens no new
// scope. A run's request first goes through the separate kind 19 approval.
type ProgramImportRuntime interface {
	ProgramImportMeter
	Capacity(ctx context.Context, id Id) (*ProgramImportCapacity, error)
	ApproveWake(ctx context.Context, id Id) error
	Start(ctx context.Context, id Id) error
	Restore(ctx context.Context, id Id, expected ProgramSha256) (ProgramSha256, error)
	Stop(ctx context.Context, id Id) error
}

// An authoritative view of the network's plan and today's starts for this import.
type ProgramImportCapacity struct {
	Tier    string
	Running int
	Starts  int
	Reset   time.Time
}

// One attached runtime. All methods may overlap. A transition claims its phase
// before the provider call. A competing message can never observe a partial restore.
type ProgramImportSession struct {
	stateLock  sync.Mutex
	subject    programImportSubject
	approved   uint64
	generation uint64
	id         Id
	runtime    ProgramImportRuntime
	clock      Clock
	limits     *EnclaveTierLimits
	snapshot   ProgramSha256
	idle       time.Duration
	// How long a start and its restore may take, past which the message that woke the import isn't sent (K-123).
	wakeTimeout time.Duration
	last        time.Time
	phase       string
}

// Opens a finished setup. A restart from a stopped record never implies a running VM.
func NewProgramImportSession(reference *ProgramImportReference, runtime ProgramImportRuntime, clock Clock, stopped bool) (*ProgramImportSession, error) {
	if runtime == nil || clock == nil || reference == nil || reference.Task != "build" || reference.Removed || CheckCanonicalActionDetail5(nil, reference.detail()) != nil {
		return nil, ErrProgramImportTree
	}
	id, err := ParseId(reference.Enclave)
	digest, ok := agentxSha256(reference.Snapshot)
	if err != nil || id == (Id{}) || !ok || digest == (ProgramSha256{}) {
		return nil, ErrProgramImportTree
	}
	phase := "ready"
	if stopped {
		phase = "stopped"
	}
	enclave := DefaultEnclaveSettings()
	return &ProgramImportSession{wakeTimeout: enclave.AttestingTimeout + enclave.JoiningTimeout, id: id, approved: reference.Fields.BudgetMonth, runtime: runtime, clock: clock, limits: DefaultEnclaveTierLimits(), snapshot: digest, idle: time.Duration(reference.Fields.IdleStop) * time.Minute, last: clock.Now(), phase: phase}, nil
}

// The current lifecycle state, independent of any model output.
func (self *ProgramImportSession) Phase() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.phase
}

// An idle check cannot suspend an in-flight turn or a person's attachment.
func (self *ProgramImportSession) StopIdle(ctx context.Context) error {
	now := self.clock.Now()
	stop := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.phase != "ready" || now.Before(self.last.Add(self.idle)) {
			return false
		}
		self.phase = "stopping"
		return true
	}()
	if !stop {
		return nil
	}
	err := self.runtime.Stop(ctx, self.id)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err != nil {
		// The VM's state is uncertain. Reconcile with the provider before attaching again.
		self.phase = "failed"
		return err
	}
	self.phase = "stopped"
	return nil
}

// A trusted caller identifies the origin. No message reaches the harness until restore succeeds.
func (self *ProgramImportSession) Begin(ctx context.Context, person bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	previous := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		phase := self.phase
		switch phase {
		case "ready":
			self.phase = "checking"
		case "stopped":
			self.generation++
			self.phase = "waking"
		}
		return phase
	}()
	switch previous {
	case "ready":
		err := self.checkBudget(ctx)
		self.stateLock.Lock()
		if err != nil {
			self.phase = "stopping"
			self.stateLock.Unlock()
			return self.stopForBudget(ctx, err)
		}
		self.phase = "running"
		self.stateLock.Unlock()
		return nil
	case "stopped":
	default:
		return errors.New("import unavailable")
	}
	next := "stopped"
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.phase = next
	}()
	if !person {
		if err := self.runtime.ApproveWake(ctx, self.id); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	capacity, err := self.runtime.Capacity(ctx, self.id)
	if err != nil {
		return err
	}
	if capacity == nil || capacity.Running < 0 || capacity.Starts < 0 {
		return ErrProgramImportTree
	}
	limit := self.limits.For(capacity.Tier)
	if capacity.Running >= limit.EnclaveMaxCount {
		return errors.New("enclave limit reached, stop an idle import first")
	}
	if capacity.Starts >= limit.IncarnationMaxCountPerDay {
		return fmt.Errorf("daily start limit reached, retry at %s", capacity.Reset.UTC().Format(time.RFC3339))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := self.checkBudget(ctx); err != nil {
		return err
	}
	started := false
	wait := &HarnessWait{Row: "K-123", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall, On: "the import to start again",
		Deadline: self.clock.Now().Add(self.wakeTimeout), Default: "the message isn't sent"}
	_, err = waitForWork(ctx, self.clock, wait, func(ctx context.Context) (struct{}, error) {
		if err := self.runtime.Start(ctx, self.id); err != nil {
			return struct{}{}, err
		}
		started = true
		return struct{}{}, self.restore(ctx)
	})
	if !started && !errors.Is(err, ErrHarnessWaitDeadline) {
		return err
	}
	if err != nil {
		// Starting the VM can race a cancellation. Always revoke that
		// incarnation, even if no snapshot bytes have been restored.
		self.stateLock.Lock()
		self.phase = "stopping"
		self.stateLock.Unlock()
		if stopErr := self.runtime.Stop(context.WithoutCancel(ctx), self.id); stopErr != nil {
			next = "failed"
			return errors.Join(ErrProgramImportChanged, err, stopErr)
		}
		return errors.Join(ErrProgramImportChanged, err)
	}
	next = "running"
	return nil
}

// Restores the snapshot into the incarnation that started, its digest checked, while the budget still holds.
func (self *ProgramImportSession) restore(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	got, err := self.runtime.Restore(ctx, self.id, self.snapshot)
	if err != nil {
		return err
	}
	if got != self.snapshot {
		return ErrProgramImportChanged
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return self.checkBudget(ctx)
}

// The idle timer starts when the last turn or attachment finishes.
func (self *ProgramImportSession) Finish() {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.phase == "running" {
		self.last = now
		self.phase = "ready"
	}
}
