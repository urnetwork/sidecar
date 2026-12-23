//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Queued, whole-task sessions on the daemon (§46.7–10, K-130, K-131).
// A machine runs one ACP process with bounded concurrency. Every side
// effect and every answer remain bound to the authenticated requesting
// device. No task can choose a different provider or turn on AI credits.
package sidecar

import (
	"context"
	"encoding/json"
	"math"
	"slices"
	"strings"
	"sync"
	"time"
)

// One local turn. The machine lock guards the queue and admission. The
// turn lock guards replies from the independent ACP reader.
type googlePlanTurn struct {
	machine    *GooglePlanMachine
	device     Id
	task       GooglePlanTask
	generation uint64
	ctx        context.Context
	cancel     context.CancelFunc
	slot       chan struct{}
	running    bool
	folder     string

	stateLock sync.Mutex
	process   *googleAcp
	session   string
	seen      map[uint64]bool
	pending   bool
	// The message so far, and whether a tool call ended it. The next chunk after one begins another.
	text       string
	textEnded  bool
	lastUpdate time.Time
}

// A version before usage support or an unavailable report has no shares.
// Only percentages and resets are accepted, never credit balances or cost.
func (self *GooglePlanMachine) refreshUsage(ctx context.Context) {
	offer := self.snapshot()
	if offer == nil || !googlePlanAtLeast(offer.Version, "1.5.22") {
		return
	}
	var report struct {
		Limits  []GooglePlanLimit `json:"limits"`
		Credits bool              `json:"useG1Credits"`
	}
	data, err := self.args.Runtime.Usage(ctx, []string{"usage", "--json"})
	if err != nil || len(data) > self.settings.FrameMaxByteCount || json.Unmarshal(data, &report) != nil {
		return
	}
	for _, limit := range report.Limits {
		if limit.Group == "" || limit.Window != "5h" && limit.Window != "weekly" || limit.Resets.IsZero() || math.IsNaN(limit.Left) || limit.Left < 0 || limit.Left > 1 {
			return
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.offer != nil && self.offer.Version == offer.Version && self.offer.Account == offer.Account {
		self.offer.Limits, self.offer.Credits = report.Limits, report.Credits
	}
}

// The sender's signed choice and approval are mandatory even if the
// program has standing permissions for its own tools.
func (self *GooglePlanMachine) checkTask(ctx context.Context, device Id, task *GooglePlanTask) (*GooglePlanGrant, error) {
	if task == nil || len(task.Task) > self.settings.FrameMaxByteCount {
		return nil, ErrGooglePlanMachine
	}
	grant, err := self.authorize(ctx, device, task.RunId, false)
	if err != nil {
		return nil, err
	}
	offer, err := self.Offer(ctx, device)
	if err != nil {
		return nil, err
	}
	if err := offer.eligible(self.clock.Now(), grant.Policy.LeastVersion, &self.settings); err != nil {
		return nil, err
	}
	name, err := googlePlanSelection(offer, task)
	if err != nil {
		return nil, err
	}
	if grant.OriginLine == "" || strings.ContainsAny(grant.OriginLine, "\r\n") || grant.Tainted && !grant.Approved ||
		(grant.Program || grant.Scheduled) && grant.PickedModel != name || task.AcceptEdits && !grant.AcceptEdits {
		return nil, ErrGooglePlanPermission
	}
	if err := googlePlanAllows(grant.Models, grant.Network, name, offer); err != nil {
		return nil, err
	}
	return grant, nil
}

// Admit in arrival order. Counting agent wakes before queuing prevents a
// blocked provider being used to build an unbounded agent backlog.
func (self *GooglePlanMachine) reserve(turn *googlePlanTurn, agent bool) error {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.stopped || self.settingSandbox || self.offer == nil || self.turns[turn.task.RunId] != nil {
		return ErrGooglePlanMachine
	}
	if thread := self.threads[turn.task.RunId]; thread != nil && thread.device != turn.device {
		return ErrGooglePlanOwner
	}
	if agent {
		self.wakes = slices.DeleteFunc(self.wakes, func(at time.Time) bool { return now.Sub(at) >= time.Hour })
		if len(self.wakes) >= self.settings.Wakes {
			return ErrGooglePlanWake
		}
		self.wakes = append(self.wakes, now)
	}
	turn.generation = self.generation
	self.turns[turn.task.RunId] = turn
	self.queue = append(self.queue, turn)
	self.idle++
	self.advanceWithLock()
	return nil
}

// A queued turn can be cancelled at any time, even before its slot.
func (self *GooglePlanMachine) advanceWithLock() {
	for self.running < self.settings.Concurrent && len(self.queue) > 0 {
		turn := self.queue[0]
		self.queue = self.queue[1:]
		if turn.generation != self.generation || turn.ctx.Err() != nil {
			continue
		}
		turn.running = true
		self.running++
		close(turn.slot)
	}
}

// Drop the slot and close an unused process after the idle threshold.
// A still-active thread may load its own session into a new process.
func (self *GooglePlanMachine) release(turn *googlePlanTurn) {
	turn.cancel()
	self.stateLock.Lock()
	delete(self.turns, turn.task.RunId)
	if turn.running {
		self.running--
	} else {
		self.queue = slices.DeleteFunc(self.queue, func(row *googlePlanTurn) bool { return row == turn })
	}
	self.advanceWithLock()
	empty, idle := self.running == 0, self.idle
	self.stateLock.Unlock()
	if empty {
		self.clock.AfterFunc(self.settings.ProcessIdle, func() {
			self.stateLock.Lock()
			var process *googleAcp
			if self.running == 0 && self.idle == idle {
				process, self.process = self.process, nil
			}
			self.stateLock.Unlock()
			if process != nil {
				process.close()
			}
		})
	}
	if self.ctx.Err() == nil {
		self.publish(self.ctx)
	}
}

// Exactly one process per machine. Contending starts wait without
// holding stateLock, and a disconnect invalidates the whole launch.
func (self *GooglePlanMachine) acquire(turn *googlePlanTurn) (*googleAcp, error) {
	for {
		self.stateLock.Lock()
		if self.closed || self.generation != turn.generation || turn.ctx.Err() != nil {
			self.stateLock.Unlock()
			return nil, ErrGooglePlanMachine
		}
		if process := self.process; process != nil {
			select {
			case <-process.ended:
				self.process = nil
			default:
				self.stateLock.Unlock()
				return process, nil
			}
		}
		if wait := self.starting; wait != nil {
			self.stateLock.Unlock()
			select {
			case <-turn.ctx.Done():
				return nil, turn.ctx.Err()
			case <-wait:
				continue
			}
		}
		ready := make(chan struct{})
		self.starting = ready
		sandbox := !self.args.SandboxOff
		self.stateLock.Unlock()
		args := []string{"acp"}
		if sandbox {
			args = append(args, "--sandbox")
		}
		stream, err := self.args.Runtime.Start(self.ctx, args)
		var process *googleAcp
		if err == nil {
			process, err = newGoogleAcp(turn.ctx, stream, self.settings.FrameMaxByteCount)
		}
		self.stateLock.Lock()
		valid := err == nil && self.generation == turn.generation && !self.closed
		if valid {
			self.process = process
		}
		self.starting = nil
		close(ready)
		self.stateLock.Unlock()
		if !valid {
			if process != nil {
				process.close()
			}
			return nil, ErrGooglePlanProtocol
		}
		return process, nil
	}
}

// The whole request is untrusted content. The host's redactor and
// private record sink run even when progress delivery is throttled.
func (self *googlePlanTurn) event(kind, text string) *GooglePlanEvent {
	return &GooglePlanEvent{RunId: self.task.RunId, Kind: kind, Text: self.machine.args.Redact(text), ContextPartial: true, Untrusted: true}
}

// No third-party content crosses a UI or record boundary unredacted.
func (self *googlePlanTurn) record(event *GooglePlanEvent) error {
	if err := self.machine.args.Record(self.ctx, self.device, event); err != nil {
		return ErrGooglePlanProtocol
	}
	return nil
}

// One update of the session. False where a message chunk is no content block, which ends the process.
func (self *googlePlanTurn) update(kind string, content json.RawMessage) bool {
	switch kind {
	case "agent_message_chunk":
		var block struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}
		if json.Unmarshal(content, &block) != nil {
			return false
		}
		if block.Type == "text" {
			self.progress(block.Text)
		}
	case "tool_call":
		self.stateLock.Lock()
		self.textEnded = true
		self.stateLock.Unlock()
	}
	return true
}

// The latest message is redacted as an aggregate to cover split values.
func (self *googlePlanTurn) progress(chunk string) {
	now := self.machine.clock.Now()
	self.stateLock.Lock()
	if self.textEnded {
		self.text, self.textEnded = "", false
	}
	if len(self.text)+len(chunk) > self.machine.settings.FrameMaxByteCount {
		self.stateLock.Unlock()
		self.cancel()
		return
	}
	self.text += chunk
	text := self.text
	show := self.lastUpdate.IsZero() || now.Sub(self.lastUpdate) >= self.machine.settings.ProgressEvery
	if show {
		self.lastUpdate = now
	}
	self.stateLock.Unlock()
	event := self.event("progress", text)
	if self.record(event) != nil {
		self.cancel()
		return
	}
	if show {
		self.machine.args.Notify(self.device, event)
	}
}

// A repeated RPC id or a second pending permission is a protocol error.
func (self *googlePlanTurn) beginPermission(id uint64) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.pending || self.seen[id] {
		return false
	}
	self.seen[id] = true
	self.pending = true
	return true
}

// Relinquish the permission slot once decided or cancelled, before the agent hears of it.
func (self *googlePlanTurn) endPermission() {
	self.stateLock.Lock()
	self.pending = false
	self.stateLock.Unlock()
}

// Approval is an independent human response on the sending device.
// A rule, agent or classifier cannot answer a scheduled prompt either.
func (self *googlePlanTurn) permission(title string) (bool, error) {
	event := self.event("permission", title)
	if err := self.record(event); err != nil {
		return false, err
	}
	self.machine.args.Notify(self.device, event)
	type reply struct {
		origin SidecarActOrigin
		allow  bool
	}
	wait := &HarnessWait{Row: "K-130", Cause: HarnessWaitPerson, Holds: HarnessWaitHoldsRun, On: "your answer to Antigravity's permission prompt"}
	answered, err := waitForWork(self.ctx, self.machine.clock, wait, func(ctx context.Context) (reply, error) {
		origin, allow, err := self.machine.args.Ask(ctx, self.device, event)
		return reply{origin: origin, allow: allow}, err
	})
	allow := answered.allow
	if err != nil || answered.origin != SidecarActConfirmed || self.ctx.Err() != nil {
		return false, ErrGooglePlanPermission
	}
	if _, err := self.machine.checkTask(self.ctx, self.device, &self.task); err != nil {
		return false, err
	}
	answer := "deny"
	if allow {
		answer = "allow_once"
	}
	return allow, self.record(self.event("permission_answer", answer))
}

// Keep the thread for the same device only. Close it after expiry, while
// leaving another turn on the same machine alone.
func (self *GooglePlanMachine) retain(turn *googlePlanTurn, process *googleAcp, session string) {
	thread := &googlePlanThread{device: turn.device, session: session, folder: turn.folder, ended: self.clock.Now()}
	self.stateLock.Lock()
	if turn.generation != self.generation {
		self.stateLock.Unlock()
		return
	}
	self.threads[turn.task.RunId] = thread
	self.stateLock.Unlock()
	self.clock.AfterFunc(self.settings.SessionIdle, func() {
		self.stateLock.Lock()
		current := self.threads[turn.task.RunId] == thread && self.turns[turn.task.RunId] == nil
		if current {
			delete(self.threads, turn.task.RunId)
		}
		self.stateLock.Unlock()
		if current {
			process.call(self.ctx, "session/close", map[string]string{"sessionId": session}, nil)
		}
	})
}

// Start one whole task. The selected machine and model are rechecked
// after the wait. Limits never trigger a fallback, payment or retry.
func (self *GooglePlanMachine) Run(ctx context.Context, device Id, task *GooglePlanTask) (*GooglePlanEvent, error) {
	grant, err := self.checkTask(ctx, device, task)
	if err != nil {
		return nil, err
	}
	run, cancel := context.WithCancel(ctx)
	turn := &googlePlanTurn{machine: self, device: device, task: *task, ctx: run, cancel: cancel, slot: make(chan struct{}), seen: map[uint64]bool{}}
	if err := self.reserve(turn, grant.Agent); err != nil {
		cancel()
		return nil, err
	}
	defer self.release(turn)
	if err := self.publish(run); err != nil {
		return nil, err
	}
	select {
	case <-turn.slot:
	default:
		self.args.Notify(device, turn.event("queued", self.args.Host))
		wait := &HarnessWait{Row: "K-131", Cause: HarnessWaitDevice, Holds: HarnessWaitHoldsCall, On: "a running run's end on this computer"}
		if err := WaitRegistered(run, self.clock, wait, turn.slot, nil); run.Err() != nil {
			return nil, run.Err()
		} else if err != nil {
			return nil, err
		}
	}
	grant, err = self.checkTask(run, device, &turn.task)
	if err != nil {
		return nil, err
	}
	release, err := self.args.Runtime.Probe(run)
	offer := self.snapshot()
	if err != nil || offer == nil || offer.Version != release.Version || offer.ReadOnly == release.Acp || !googlePlanAtLeast(release.Version, grant.Policy.LeastVersion) || !release.Acp && !release.ReadOnly {
		return nil, ErrGooglePlanVersion
	}
	self.refreshUsage(run)
	if err := self.publish(run); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	thread := self.threads[task.RunId]
	self.stateLock.Unlock()
	var previous string
	if thread != nil && self.clock.Now().Sub(thread.ended) < self.settings.SessionIdle {
		turn.folder, previous = thread.folder, thread.session
		if task.Folder != "" && task.Folder != turn.folder {
			return nil, ErrGooglePlanMachine
		}
	} else {
		folder, err := self.args.Runtime.Folder(run, task.RunId, task.Folder)
		if err != nil || folder == "" || folder == "/" || folder == "~" {
			return nil, ErrGooglePlanMachine
		}
		turn.folder = folder
	}
	if err := turn.record(turn.event("task", task.Task)); err != nil {
		return nil, err
	}
	text := grant.OriginLine + "\n" + task.Task
	if !release.Acp {
		args := []string{"-p", "--output-format", "stream-json", "--input-format", "stream-json", "--mode", "plan", "--sandbox"}
		result, err := self.args.Runtime.ReadOnlyTask(run, args, turn.folder, text)
		if err != nil || len(result) > self.settings.FrameMaxByteCount {
			return nil, ErrGooglePlanProtocol
		}
		event := turn.event("read_only", result)
		return event, turn.record(event)
	}
	process, err := self.acquire(turn)
	if err != nil {
		return nil, err
	}
	session, err := process.attach(turn, previous)
	if err != nil {
		return nil, err
	}
	defer process.detach(session)
	turn.stateLock.Lock()
	turn.process, turn.session = process, session
	turn.stateLock.Unlock()
	answer, err := process.prompt(run, session, text)
	if err != nil {
		if run.Err() != nil {
			process.cancel(self.ctx, session)
			return nil, run.Err()
		}
		return nil, ErrGooglePlanProtocol
	}
	self.retain(turn, process, session)
	turn.stateLock.Lock()
	result := turn.text
	turn.stateLock.Unlock()
	switch answer.Reason {
	case "quota_exceeded", "plan_limit":
		event := turn.event("plan_limit", "")
		if err := turn.record(event); err != nil {
			return nil, err
		}
		self.args.Notify(device, event)
		return event, ErrGooglePlanLimit
	case "end_turn", "max_tokens", "cancelled":
	default:
		return nil, ErrGooglePlanProtocol
	}
	if answer.Usage.Input < 0 || answer.Usage.Output < 0 {
		return nil, ErrGooglePlanProtocol
	}
	event := turn.event(answer.Reason, result)
	event.Input, event.Output = answer.Usage.Input, answer.Usage.Output
	return event, turn.record(event)
}

// Withdraw a waiting or running turn without any implicit follow-up.
func (self *GooglePlanMachine) Stop(ctx context.Context, device, run Id) error {
	if _, err := self.admit(ctx, device, run, false); err != nil {
		return err
	}
	self.stateLock.Lock()
	turn := self.turns[run]
	self.stateLock.Unlock()
	if turn == nil || turn.device != device {
		return ErrGooglePlanOwner
	}
	turn.cancel()
	return nil
}

// The new message belongs to the live session, without opening a run or a
// shortcut around the agent wake limit.
func (self *GooglePlanMachine) Steer(ctx context.Context, device, run Id, text string) error {
	self.stateLock.Lock()
	turn := self.turns[run]
	self.stateLock.Unlock()
	if turn == nil || turn.device != device {
		return ErrGooglePlanOwner
	}
	if _, err := self.checkTask(ctx, device, &turn.task); err != nil {
		return err
	}
	if strings.TrimSpace(text) == "" || len(text) > self.settings.FrameMaxByteCount {
		return ErrGooglePlanProtocol
	}
	turn.stateLock.Lock()
	process, session := turn.process, turn.session
	turn.stateLock.Unlock()
	if process == nil {
		return ErrGooglePlanMachine
	}
	if err := turn.record(turn.event("steer", text)); err != nil {
		return err
	}
	_, err := process.prompt(ctx, session, text)
	return err
}
