//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// A computer owns one local schedule monitor for each enrolled network:
// its daemon's (program_schedule_host_daemon.go), or that of a Mac app that
// runs its Sidecar itself. The verified host supplies current model
// eligibility and personal notices. A page, tool or remote control request
// cannot start it.
package sidecar

import (
	"context"
	"sync"
	"sync/atomic"
)

// A copy of the signed selection, without the program, its prompt,
// standing scope or private account material.
type ProgramScheduledModel struct {
	ProgramId  Id
	ScheduleId Id
	ApprovalId Id
	RunId      Id
	Agent      string
	Model      string
	Label      string
}

// A host verifies the person's explicit model pick and current plan
// eligibility before starting any agent. A failed check is terminal
// for this occurrence. Notices go to the person outside all locks.
type ProgramScheduleHost struct {
	CheckModel func(context.Context, ProgramScheduledModel) error
	Report     func(ProgramScheduleNotice)
}

// Hosts the schedules that name this device for as long as lifetime
// lasts and hosted holds. An absent policy arms nothing.
func (self *Sidecar) hostProgramSchedules(lifetime context.Context, networkId Id, host *ProgramScheduleHost, hosted func() bool) (func(), error) {
	if self == nil || lifetime == nil || lifetime.Err() != nil || networkId == (Id{}) ||
		host == nil || host.CheckModel == nil || host.Report == nil || self.ConfigFollower() == nil {
		return nil, ErrProgramScheduleRefused
	}
	return self.AddComponent(&programScheduleComponent{
		lifetime: lifetime, network: networkId, local: self, host: *host, hosted: hosted,
	})
}

// The current generation owns the subscriptions. Each worker counts
// until its last timer or its final occurrence, including a pause.
type programScheduleComponent struct {
	lifetime  context.Context
	hosted    func() bool
	network   Id
	local     *Sidecar
	host      ProgramScheduleHost
	stateLock sync.Mutex
	current   *programScheduleGeneration
	closed    bool
}

// A canceled generation can no longer start runs or publish notices.
type programScheduleGeneration struct {
	ctx    context.Context
	cancel context.CancelFunc
	count  atomic.Int64
}

// This component stores no independent schedule history.
func (self *programScheduleComponent) Name() string {
	return programScheduleComponentName
}

// An empty monitor cannot keep an otherwise idle daemon running.
func (self *programScheduleComponent) Active() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.current != nil && self.current.ctx.Err() == nil && self.current.count.Load() > 0
}

// A new generation replaces every timer owned by the old one. Start
// only after the follower confirms standing, outside the attach path.
func (self *programScheduleComponent) Attach(env *SidecarEnv) error {
	if env == nil || env.Ctx == nil || env.Ctx.Err() != nil || env.Identity == nil || env.Identity.NetworkId != self.network ||
		env.Identity.SidecarId == (Id{}) || env.Identity.Generation <= 0 {
		return ErrProgramScheduleRefused
	}
	generation, err := self.replace(env.Ctx)
	if err != nil {
		return err
	}
	identity := env.Identity.clone()
	go self.watch(generation, identity)
	return nil
}

// Own this context until it ends, replacement or component removal.
func (self *programScheduleComponent) replace(ctx context.Context) (*programScheduleGeneration, error) {
	next, cancel := context.WithCancel(ctx)
	generation := &programScheduleGeneration{ctx: next, cancel: cancel}
	self.stateLock.Lock()
	if self.closed {
		self.stateLock.Unlock()
		cancel()
		return nil, ErrSidecarClosed
	}
	old := self.current
	self.current = generation
	self.stateLock.Unlock()
	if old != nil {
		old.cancel()
	}
	return generation, nil
}

// Withdraw authority before canceling any callbacks.
func (self *programScheduleComponent) Close() {
	self.stateLock.Lock()
	old := self.current
	self.current = nil
	self.closed = true
	self.stateLock.Unlock()
	if old != nil {
		old.cancel()
	}
}

// Keep runner and generation checks independent of a host callback.
// Neither a newly enrolled device nor an older daemon can use this start.
func (self *programScheduleComponent) owns(generation *programScheduleGeneration, identity *SidecarIdentity) bool {
	self.stateLock.Lock()
	current := self.current == generation && !self.closed
	self.stateLock.Unlock()
	if !current || generation.ctx.Err() != nil || self.lifetime == nil || self.lifetime.Err() != nil {
		return false
	}
	if self.hosted == nil || !self.hosted() || self.local.isClosed() {
		return false
	}
	now := self.local.Identity()
	return now != nil && now.SidecarId == identity.SidecarId && now.NetworkId == identity.NetworkId && now.ClientId == identity.ClientId && now.Generation == identity.Generation
}

// Observe the same verified follower before and after eligibility
// callbacks. The trigger, runner and durable claim are checked by Watch.
func (self *programScheduleComponent) watch(generation *programScheduleGeneration, identity *SidecarIdentity) {
	defer generation.cancel()
	end := context.AfterFunc(self.lifetime, generation.cancel)
	defer end()
	follower := self.local.ConfigFollower()
	if follower == nil || !self.owns(generation, identity) {
		return
	}
	client, err := follower.WaitStanding(generation.ctx)
	if err != nil || client == nil {
		if self.owns(generation, identity) {
			self.host.Report(ProgramScheduleNotice{Err: ErrProgramScheduleRefused})
		}
		return
	}
	current := func() bool {
		return self.owns(generation, identity) && self.local.ConfigFollower() == follower && follower.Client() == client && client.Fork() == nil
	}
	if !current() {
		return
	}
	run := func(ctx context.Context, start *ProgramScheduledStart) error {
		if !current() {
			return ErrProgramScheduleRefused
		}
		if err := self.host.preflight(ctx, start, identity.SidecarId, current); err != nil {
			return err
		}
		runner, err := self.local.ProgramRun()
		if err != nil {
			return err
		}
		if !current() {
			return ErrProgramScheduleRefused
		}
		return runner.StartScheduled(ctx, start)
	}
	report := func(notice ProgramScheduleNotice) {
		if current() {
			self.host.Report(notice)
		}
	}
	err = self.local.watchProgramSchedules(generation.ctx, run, report, current, func(delta int64) { generation.count.Add(delta) })
	if err != nil && current() {
		report(ProgramScheduleNotice{Err: ErrProgramScheduleRefused})
	}
}

// Check the exact models of a verified occurrence. An opaque host
// error is retained for the local caller but never used as UI text.
func (self *ProgramScheduleHost) preflight(ctx context.Context, start *ProgramScheduledStart, device Id, current func() bool) error {
	origin, _ := ctx.Value(approvalScheduleContextKey{}).(*programScheduledRun)
	if self == nil || self.CheckModel == nil || current == nil || !current() || origin == nil || start == nil || start.Approval == nil || start.Version == nil ||
		start.Approval.Schedule.RunnerSidecarId != device || device == (Id{}) || origin.approval != start.ApprovalId ||
		origin.program != start.Approval.Schedule.ProgramId || origin.schedule != start.Approval.Schedule.ScheduleId ||
		origin.root != start.RunId || origin.version != start.Version.EntryId || !origin.deadline.Equal(start.Deadline) ||
		origin.root == (Id{}) || origin.approval == (Id{}) || origin.schedule == (Id{}) || origin.program == (Id{}) || origin.version == (Id{}) || len(origin.models) == 0 || len(origin.models) != len(start.Approval.Agents) {
		return ErrProgramScheduleRefused
	}
	seen := map[string]bool{}
	for _, agent := range start.Approval.Agents {
		if agent == nil || agent.Name == "" || agent.Model == "" || seen[agent.Name] || origin.models[agent.Name] != agent.Model || !current() {
			return ErrProgramScheduleRefused
		}
		if err := origin.checkWindow(ctx); err != nil {
			return err
		}
		seen[agent.Name] = true
		model := ProgramScheduledModel{ProgramId: origin.program, ScheduleId: origin.schedule, ApprovalId: origin.approval, RunId: origin.root,
			Agent: agent.Name, Model: agent.Model, Label: agent.Label}
		if err := self.CheckModel(ctx, model); err != nil {
			return &ProgramRunRefusedError{Code: ProgramRunRefusedModel, Agent: agent.Name, Err: err,
				Message: "The selected model is unavailable for this scheduled run. Check its access and limits."}
		}
	}
	if !current() {
		return ErrProgramScheduleRefused
	}
	return origin.checkWindow(ctx)
}

// Bind a local Harness host to this verified device and generation.
// A control request cannot start a watch or choose its runner.
func (local *Sidecar) watchProgramSchedules(ctx context.Context, run func(context.Context, *ProgramScheduledStart) error,
	report func(ProgramScheduleNotice), currentGeneration func() bool, activity func(int64)) error {
	if local == nil || run == nil || report == nil || currentGeneration == nil || !currentGeneration() {
		return ErrProgramScheduleRefused
	}
	standing, err := local.ProgramStanding()
	if err != nil {
		return err
	}
	identity := local.Identity()
	if identity == nil {
		return ErrProgramScheduleRefused
	}
	device := identity.SidecarId
	scheduler := &ProgramScheduler{activity: activity,
		Standing: standing, Clock: local.settings.ClockOrReal(), review: local.programStandingReview, runner: local, RunnerId: device, Run: run, Decision: local.programScheduleDecision,
		Eligible: func(ctx context.Context, id Id) error {
			if id != device || !currentGeneration() {
				return ErrProgramScheduleRefused
			}
			devices, err := local.programDevicesForRunner(device)
			if err != nil {
				return err
			}
			if devices == nil || devices.Devices == nil || devices.SidecarId != device {
				return ErrProgramScheduleRefused
			}
			readers := *devices.Devices
			readers.Daemon = func(candidate Id) bool { return candidate == device }
			if err := ProgramCommunityMayRun(&readers, device); err != nil {
				return err
			}
			return ctx.Err()
		},
	}
	scheduler.removed = func(id Id) bool {
		state, _, ok := listenersSidecarState(local)
		return ok && state.SidecarRow(id).GetRevokedAt() != 0
	}
	return scheduler.Watch(ctx, report)
}
