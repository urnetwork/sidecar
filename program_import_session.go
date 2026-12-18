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
	mutex    sync.Mutex
	id       Id
	runtime  ProgramImportRuntime
	clock    Clock
	limits   *EnclaveTierLimits
	snapshot ProgramSha256
	idle     time.Duration
	last     time.Time
	phase    string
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
	return &ProgramImportSession{id: id, runtime: runtime, clock: clock, limits: DefaultEnclaveTierLimits(), snapshot: digest, idle: time.Duration(reference.Fields.IdleStop) * time.Minute, last: clock.Now(), phase: phase}, nil
}

// The current lifecycle state, independent of any model output.
func (self *ProgramImportSession) Phase() string {
	self.mutex.Lock()
	defer self.mutex.Unlock()
	return self.phase
}

// An idle check cannot suspend an in-flight turn or a person's attachment.
func (self *ProgramImportSession) StopIdle(ctx context.Context) error {
	now := self.clock.Now()
	stop := func() bool {
		self.mutex.Lock()
		defer self.mutex.Unlock()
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
	self.mutex.Lock()
	defer self.mutex.Unlock()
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
	previous := func() string {
		self.mutex.Lock()
		defer self.mutex.Unlock()
		phase := self.phase
		switch phase {
		case "ready":
			self.phase = "running"
		case "stopped":
			self.phase = "waking"
		}
		return phase
	}()
	switch previous {
	case "ready":
		return nil
	case "stopped":
	default:
		return errors.New("import unavailable")
	}
	next := "stopped"
	defer func() {
		self.mutex.Lock()
		defer self.mutex.Unlock()
		self.phase = next
	}()
	if !person {
		if err := self.runtime.ApproveWake(ctx, self.id); err != nil {
			return err
		}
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
	if err := self.runtime.Start(ctx, self.id); err != nil {
		return err
	}
	got, err := self.runtime.Restore(ctx, self.id, self.snapshot)
	if err != nil || got != self.snapshot {
		if stopErr := self.runtime.Stop(context.WithoutCancel(ctx), self.id); stopErr != nil {
			next = "failed"
			return errors.Join(ErrProgramImportChanged, stopErr)
		}
		return ErrProgramImportChanged
	}
	next = "running"
	return nil
}

// The idle timer starts when the last turn or attachment finishes.
func (self *ProgramImportSession) Finish() {
	now := self.clock.Now()
	self.mutex.Lock()
	defer self.mutex.Unlock()
	if self.phase == "running" {
		self.last = now
		self.phase = "ready"
	}
}
