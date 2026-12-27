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
		select {
		case <-pending.done:
			// answered, though its asker may not have said so yet
			continue
		default:
		}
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
	backlogs := map[Id][]harnessEventJournalRead{}
	start := &harnessWatchStarted{Starts: map[string]uint64{}}
	isJoined := sshJoinedRun(self.codec.link) != (Id{})
	follow := func(id Id, after uint64) {
		from, lost, follows := view.resume(id, after, self.harness.stamper.seqOf(id), opts.Level == "status")
		if lost && follows {
			if opts.Level != "status" && !isJoined && self.harness.ui != nil {
				if before, waits := self.harness.ui.relayedSince(id, view.oldestAfter(id)); waits {
					from = min(before, from)
				}
			}
			// a status watch takes nothing else, and one that takes everything is spared what a working agent did
			if before, works, kept := view.workAfter(id); kept && (!works || opts.Level == "status") {
				from = min(before, from)
			}
		}
		if follows {
			next[id] = from
		}
		switch {
		case lost:
			start.Lost = append(start.Lost, id.String())
			if follows {
				start.Starts[id.String()] = from
			}
		case follows:
			// the cursor as it was given, also where the tail skips dropped events that a status watch is never shown:
			// the caller refuses one that moved where nothing is said to be lost
			start.Starts[id.String()] = after
		}
	}
	for _, row := range rows.Agents {
		name := row.Id.String()
		if len(opts.Agents) > 0 && !slices.Contains(opts.Agents, name) {
			continue
		}
		seq := self.harness.stamper.seqOf(row.Id)
		after, specified := opts.From[name]
		// from 0 a watch has the oldest kept, also beside one that is taken up again, whose cursor says what is gone for it
		if opts.resume != "" && (specified || opts.resume == harnessWatchResumeAll) && !(specified && after == 0 && opts.Level != "status") {
			view.open(row.Id, seq)
			follow(row.Id, after)
			continue
		}
		if specified {
			begun, ok := view.beginWatch(row.Id, seq, after)
			if !ok {
				return refuse()
			}
			next[row.Id], start.Starts[name] = begun.next, begun.after
			if 0 < len(begun.backlog) {
				backlogs[row.Id] = begun.backlog
			}
			continue
		}
		if opts.Level == "status" || isJoined {
			view.open(row.Id, seq)
		} else {
			// asked after seq was read: what is raised since comes as an event
			seq = view.beginNow(row.Id, seq, self.harness.ui.waitingRelayed(row.Run))
		}
		next[row.Id], start.Starts[name] = seq, seq
	}
	if opts.resume == "" && len(opts.Agents) > 0 && len(opts.Agents) != len(next) {
		return refuse()
	}
	for name, after := range opts.From {
		id, _ := harnessWatchId(name)
		if _, open := next[id]; open || slices.Contains(start.Lost, name) {
			continue
		}
		// A watch of every agent keeps its place in one that closed since, and nothing is sent for one it has all of. The
		// caller may read it as long as it may read any, which is asked again here. Else one that closed, one of another
		// harness and one that never was get the same answer.
		if !self.allowed(ctx) || opts.resume == "" && !view.endedAt(id, after) {
			return refuse()
		}
		if opts.resume != "" {
			// it ended since, and what is left of it, its end with it, is still read
			follow(id, after)
		}
	}
	if !self.allowed(ctx) {
		return refuse()
	}
	life, cancel := context.WithCancel(ctx)
	self.cancel, self.options = cancel, opts
	reply, err := NewHarnessRpcSuccess(cmd.Id, cmd.Type, start)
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
	// events are all that a link has of the plan, and one that changed before any view was there made none
	for id := range next {
		if agent, open := self.harness.agentOf(id); open {
			agent.tellWork()
		}
	}
	self.tailed = make(chan struct{})
	go self.tail(life, view, next, backlogs, attached)
	return nil
}

// The dialogs of the run that wait on the person and may cross to another device. One that was answered waits no more, also
// before its asker has said so.
func (self *HarnessUiBroker) waitingRelayed(runId Id) []*HarnessUiRequest {
	if self == nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	requests := []*HarnessUiRequest{}
	for _, pending := range self.idPendings {
		if pending.runId != runId {
			continue
		}
		select {
		case <-pending.done:
			continue
		default:
		}
		if request := harnessRelayedDialog(pending.request); request != nil {
			requests = append(requests, request)
		}
	}
	return requests
}

// A gap is a failed subscription, never silently resumed at newer data.
// The journal wake is sampled before enumerating agents to include a
// newly launched root even when the initial roster was empty.
// What was kept as the watch began goes first, whatever the journal has dropped since. A slow link holds that until it is
// sent, beside what the view log counts: for all the agents asked from 0 together at most DaemonViewTotalByteCount, less
// with each event sent, and one reply's worth of it encoded at a time.
func (self *harnessWatchSender) tail(ctx context.Context, view *harnessViewLog, next map[Id]uint64, backlogs map[Id][]harnessEventJournalRead, attached map[Id]func()) {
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
	eventCount, byteCount := max(1, self.codec.settings.DaemonViewReplyEventCount), self.codec.settings.DaemonViewReplyByteCount
	for self.allowed(ctx) {
		view.stateLock.Lock()
		changed := view.changedWithLock()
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
			var read *harnessViewRead
			if backlog := backlogs[id]; 0 < len(backlog) {
				taken, rest := harnessEventJournalTake(backlog, eventCount, byteCount)
				backlogs[id] = rest
				read = &harnessViewRead{events: harnessEventJournalEncode(taken), next: after}
				after = 0
			} else {
				delete(backlogs, id)
				read = view.read(id, after, eventCount, byteCount)
			}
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
				if send == nil {
					continue
				}
				isDialog, isDialogEnd := send.Type == HarnessEventUiRequest, send.Type == HarnessEventUiResponse
				if (isDialog || isDialogEnd) && sshJoinedRun(self.codec.link) != (Id{}) || isDialogEnd && !self.codec.takesDialogEnds() {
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
