//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"sync/atomic"
)

// One verified session or sponsor link. Waiting on changed only tails
// this connection's log, without creating an agent wait or work claim.
type harnessWatchSender struct {
	codec     *HarnessRpcCodec
	harness   *Harness
	selected  Id
	authorize func(context.Context) bool
	options   *HarnessWatchOptions
	cancel    context.CancelFunc
	// Set by the daemon's own session mode alone: whether a link is this device's session of its person, whose origin
	// the daemon read. No link from another device is one.
	local func(HarnessAttachLink) bool
	// Closed when the tail wrote its last event, and whether the link goes on after it.
	tailed chan struct{}
	left   atomic.Bool
}

// The selector carries no rights. Check the actual host, live person
// link and current enrollment before each release of journal bytes.
func (self *harnessWatchSender) allowed(ctx context.Context) bool {
	link := self.codec.link
	session := self.selected != (Id{}) && self.codec.Mode() == HarnessRpcModeSession && sshJoinLink(link, sshJoinedRun(link))
	local := self.selected != (Id{}) && self.codec.Mode() == HarnessRpcModeSession && self.local != nil && self.local(link)
	return ctx.Err() == nil && self.codec.endedErr() == nil && (sshAgentManagement(link) || session || local) &&
		!sshRequestedManagement(self.codec.link) && self.authorize(ctx)
}

// Terminate any journal wait even if no further events are emitted.
func (self *harnessWatchSender) close() {
	if self.cancel != nil {
		self.cancel()
	}
}

// Ends the subscription and leaves the link open, returning once none of its events can follow.
func (self *harnessWatchSender) leave() {
	self.left.Store(true)
	self.close()
	if self.tailed != nil {
		<-self.tailed
	}
}

// The agent's seq before the oldest request since after that still waits for the person and may cross to another of their
// devices, and whether one does.
func (self *HarnessUiBroker) relayedSince(agentId Id, after uint64) (uint64, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	since, waits := uint64(0), false
	for _, pending := range self.idPendings {
		if pending.agentId == agentId && after <= pending.beforeSeq && harnessRelayedDialog(pending.request) != nil && (!waits || pending.beforeSeq < since) {
			since, waits = pending.beforeSeq, true
		}
	}
	return since, waits
}

// Pin the starting cursor before acknowledgement, so the first event
// after the caller sees success cannot disappear between read and tail.
// Without a cursor of the caller's it is the newest event, or the one before
// the oldest dialog that still waits: nothing else would show the person who
// attaches now what the agent waits for. So with a cursor the log no longer
// reaches, where it is also the one before the agent came to rest: a view that
// took it to be working would have the person's next line wait in its queue.
func (self *harnessWatchSender) subscribe(ctx context.Context, cmd *HarnessRpcCommand) error {
	refuse := func() error {
		return self.codec.WriteResponse(NewHarnessRpcFailure(cmd.Id, cmd.Type, harnessRpcManageRefusal))
	}
	opts, ok := harnessWatchOptions(cmd, self.selected)
	if !ok || self.cancel != nil || !self.allowed(ctx) || self.harness.stamper == nil {
		return refuse()
	}
	view := self.harness.viewLog()
	rows, err := self.harness.manageListAgents()
	if err != nil {
		return refuse()
	}
	next := map[Id]uint64{}
	start := &harnessWatchStart{From: map[string]uint64{}}
	// seq, or the one before the oldest dialog that still waits and is kept
	asked := func(id Id, seq uint64) uint64 {
		if opts.Level != "status" && sshJoinedRun(self.codec.link) == (Id{}) && self.harness.ui != nil {
			if before, waits := self.harness.ui.relayedSince(id, view.keptAfter(id)); waits {
				return min(before, seq)
			}
		}
		return seq
	}
	follow := func(id Id, after uint64) {
		from, lost, follows := view.resume(id, after, self.harness.stamper.seqOf(id), opts.Level == "status")
		if lost && follows {
			from = asked(id, from)
			// a status watch takes nothing else, and one that takes everything is spared what a working agent did
			if before, works, kept := view.workAfter(id); kept && (!works || opts.Level == "status") {
				from = min(before, from)
			}
		}
		if follows {
			next[id] = from
		}
		if lost {
			start.Lost = append(start.Lost, id.String())
		} else if follows {
			// the cursor as it was given, also where the tail skips dropped events that a status watch is never shown:
			// the caller refuses one that moved where nothing is said to be lost
			start.From[id.String()] = after
		}
	}
	for _, row := range rows.Agents {
		name := row.Id.String()
		if len(opts.Agents) > 0 && !slices.Contains(opts.Agents, name) {
			continue
		}
		seq := self.harness.stamper.seqOf(row.Id)
		view.open(row.Id, seq)
		after, specified := opts.From[name]
		if opts.resume != "" && (specified || opts.resume == harnessWatchResumeAll) {
			follow(row.Id, after)
			continue
		}
		if specified {
			if after > seq || view.read(row.Id, after, 1, self.codec.settings.RpcLineByteCount).gap {
				return refuse()
			}
			seq = after
		} else {
			seq = asked(row.Id, seq)
		}
		next[row.Id] = seq
	}
	if opts.resume == "" && len(opts.Agents) > 0 && len(opts.Agents) != len(next) {
		return refuse()
	}
	for name, after := range opts.From {
		id, _ := harnessWatchId(name)
		if _, open := next[id]; open || slices.Contains(start.Lost, name) {
			continue
		}
		if opts.resume == "" {
			return refuse()
		}
		// it ended since, and what is left of it, its end with it, is still read
		follow(id, after)
	}
	if !self.allowed(ctx) {
		return refuse()
	}
	life, cancel := context.WithCancel(ctx)
	self.cancel, self.options = cancel, opts
	var data any
	if cmd.Type == HarnessRpcManageSubscribe {
		for id, seq := range next {
			if _, given := start.From[id.String()]; !given {
				start.From[id.String()] = seq
			}
		}
		data = start
	}
	reply, err := NewHarnessRpcSuccess(cmd.Id, cmd.Type, data)
	if err != nil {
		return err
	}
	// Attach before acknowledging. A prompt sent immediately after
	// success already has the person's listener on its run.
	attached := map[Id]func(){}
	if sshJoinedRun(self.codec.link) == (Id{}) && opts.Level != "status" && self.harness.ui != nil {
		for _, row := range rows.Agents {
			if _, selected := next[row.Id]; selected && attached[row.Run] == nil {
				attached[row.Run] = self.harness.ui.AttachPerson(row.Run)
			}
		}
	}
	if !self.allowed(ctx) {
		for _, detach := range attached {
			detach()
		}
		return ErrHarnessRpcRefused
	}
	if err := self.codec.WriteResponse(reply); err != nil {
		for _, detach := range attached {
			detach()
		}
		return err
	}
	self.tailed = make(chan struct{})
	go self.tail(life, view, next, attached)
	return nil
}

// A gap is a failed subscription, never silently resumed at newer data.
// The journal wake is sampled before enumerating agents to include a
// newly launched root even when the initial roster was empty.
func (self *harnessWatchSender) tail(ctx context.Context, view *harnessViewLog, next map[Id]uint64, attached map[Id]func()) {
	defer func() {
		if !self.left.Load() {
			self.codec.Close()
		}
		close(self.tailed)
	}()
	// The other device sees only that its link ended, and this one's log why.
	failed := func(why string, err error) {
		if ctx.Err() == nil && self.codec.endedErr() == nil && self.harness.log != nil {
			self.harness.log.Warningf("[harness]the events for another device's view end: %s: %v", why, err)
		}
	}
	defer func() {
		for _, detach := range attached {
			detach()
		}
	}()
	for self.allowed(ctx) {
		view.stateLock.Lock()
		changed := view.changed
		view.stateLock.Unlock()
		rows, err := self.harness.manageAgentRows(nil)
		if err != nil {
			failed("the agents could not be listed", err)
			return
		}
		active := map[Id]bool{}
		for _, row := range rows {
			if len(self.options.Agents) != 0 && !slices.Contains(self.options.Agents, row.Id.String()) {
				continue
			}
			active[row.Run] = true
			if sshJoinedRun(self.codec.link) == (Id{}) && self.options.Level != "status" && attached[row.Run] == nil && self.harness.ui != nil {
				attached[row.Run] = self.harness.ui.AttachPerson(row.Run)
			}
			if _, known := next[row.Id]; !known {
				next[row.Id] = 0
			}
		}
		for run, detach := range attached {
			if !active[run] {
				detach()
				delete(attached, run)
			}
		}
		for id, after := range next {
			read := view.read(id, after, max(1, self.codec.settings.DaemonViewReplyEventCount), self.codec.settings.DaemonViewReplyByteCount)
			if read.gap {
				failed("some were dropped before they were read", nil)
				return
			}
			for _, raw := range read.events {
				var event HarnessEvent
				if err := json.Unmarshal(raw, &event); err != nil || event.Agent != id.String() || event.Seq <= after {
					failed("one was kept wrong", err)
					return
				}
				if event.Type == HarnessEventWorkUpdate {
					if !self.workCurrent(ctx, id, &event) {
						continue
					}
				}
				send := harnessRemoteEvent(&event, self.options.Level == "status")
				if send == nil || sshJoinedRun(self.codec.link) != (Id{}) && send.UiRequest() != nil {
					continue
				}
				if !self.allowed(ctx) {
					failed("it may not see them any more", ErrHarnessRpcRefused)
					return
				}
				if err := self.codec.WriteEvent(send); err != nil {
					failed("one could not be sent", err)
					return
				}
			}
			next[id] = read.next
			if read.closed {
				delete(next, id)
			}
			if len(read.events) > 0 {
				changed = nil
			}
		}
		if changed == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
	}
	failed("it may not see them any more", ErrHarnessRpcRefused)
}

// Check the same open agent and run before forwarding work state.
func (self *harnessWatchSender) workCurrent(ctx context.Context, id Id, event *HarnessEvent) bool {
	update := event.WorkUpdate()
	if update == nil || !self.allowed(ctx) {
		return false
	}
	_, err := self.harness.workAgent(id, update.RunId)
	return err == nil
}
