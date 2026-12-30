//go:build !ios_extension && !sidecar_http && !js

// One run and subscription on a purpose-bound link.
package sidecar

import "context"

// Only the selected child can be followed or stopped.
func harnessChildCommand(cmd *HarnessRpcCommand, origin *HarnessOrigin, id Id) bool {
	if cmd == nil || !sshSameLaunchRun(cmd.Origin, origin) || cmd.Id == "" || len(cmd.fields) != 1 {
		return false
	}
	switch cmd.Type {
	case HarnessRpcAbort:
		return cmd.Agent() == id.String()
	case HarnessRpcManageSubscribe:
		var agents []string
		return cmd.Decode("agents", &agents) && len(agents) == 1 && agents[0] == id.String()
	}
	return false
}

// A plain reply stays distinct from a verified placement outcome.
func (self *harnessAgent) childCompletion(ctx context.Context, check func(context.Context, *harnessAgent, string) (string, error)) (*harnessChildCompletion, error) {
	result := &harnessChildCompletion{Agent: self.id, Run: self.run.Id()}
	self.stateLock.Lock()
	idle := self.idle
	self.stateLock.Unlock()
	select {
	case <-idle:
	default:
		result.Held = self.heldUp()
		return result, nil
	}
	self.stateLock.Lock()
	closed, reason, answer := self.closed, self.lastStopReason, self.lastMessage
	self.stateLock.Unlock()
	if closed || reason != HarnessStopEnded || answer == nil || answer.Role() != HarnessPiRoleAssistant || answer.StopReason() != HarnessPiStopStop {
		return nil, ErrHarnessRpcRefused
	}
	text := answer.Text()
	if text == "" || len(text) > self.harness.settings.ResultCapByteCount {
		return nil, ErrHarnessRpcRefused
	}
	if check != nil {
		var err error
		text, err = check(ctx, nil, text)
		if err != nil || text == "" || len(text) > self.harness.settings.ResultCapByteCount {
			return nil, ErrHarnessRpcRefused
		}
	}
	marks, err := self.run.Marks()
	if err != nil || marks & ^harnessMarkAll != 0 {
		return nil, ErrHarnessRpcRefused
	}
	if outcome, ok := any(self).(interface{ remoteChildOutcome() bool }); ok {
		result.Checked = outcome.remoteChildOutcome()
	}
	// Read after the text: what the run took in for the text tainted it before its model had it, and a taint stays, so
	// none that the text can come of is missing here.
	tainted := self.run.Tainted()
	result.Ended, result.Marks, result.Tainted, result.Text, result.Open = true, marks, &tainted, text, self.leavesActs()
	return result, ctx.Err()
}

// Hold registration until the parent has journaled its child link,
// signalled by the first single-agent subscription. Channel loss ends
// the run even while the parent is waiting on a response.
func (self *Harness) serveRemoteChild(ctx context.Context, args *HarnessRemoteSessionArgs) (refused error) {
	// The parent's device learns only that it was refused, and this one's log why.
	step, asked := "the link", ctx
	defer func() {
		if refused != nil && asked.Err() == nil && self.log != nil {
			self.log.Infof("[harness]an agent for another device's run ended: %s: %v", step, refused)
		}
	}()
	if args == nil || args.enclaveEntry != (self.profile() == HarnessProfileEnclave) {
		return ErrHarnessRpcRefused
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	remote, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcReceiver, HarnessRpcModeManage)
	if err != nil {
		return err
	}
	defer remote.Close()
	header := remote.codec.Header()
	if !remote.runLaunch || !remote.allowed(ctx) {
		return ErrHarnessRpcRefused
	}
	cmd, err := remote.codec.ReadCommand()
	if err != nil {
		return err
	}
	offer, err := harnessOfferedChild(cmd)
	if err != nil || !sshSameLaunchRun(cmd.Origin, header.Origin) || !remote.allowed(ctx) {
		return ErrHarnessRpcRefused
	}
	if code := self.askedRefusal(ctx, offer, header.Origin); code != "" {
		return offer.refuse(remote, cmd, code, ErrHarnessRpcRefused)
	}
	if !offer.Deadline.IsZero() {
		stop := self.clock.AfterFunc(offer.Deadline.Sub(self.clock.Now()), cancel)
		defer stop()
	}
	step = "the parent's program"
	group, err := self.childProgram(ctx, offer, header.Origin, remote.peer)
	if err != nil {
		return offer.refuse(remote, cmd, HarnessRemoteSubagentRefused, err)
	}
	current := func() bool {
		return remote.allowed(ctx) && self.appliedChildReach(ctx, offer) && self.childAncestry(ctx, offer, header.Origin, remote.peer) && self.childGroupCurrent(ctx, offer, header.Origin, remote.peer, group) && remote.allowed(ctx)
	}
	step = "the parent as it is now"
	if !current() {
		refused := ErrHarnessRpcRefused
		if err := self.childAncestryRefusal(ctx, offer, header.Origin, remote.peer); err != nil {
			refused = err
		}
		return offer.refuse(remote, cmd, HarnessRemoteSubagentRefused, refused)
	}
	step = "its start"
	start := &harnessAgentStart{depth: offer.Depth, remoteParent: offer.ParentName, marks: offer.Marks,
		link: &HarnessPiLink{To: "parent", AgentId: *header.Origin.AgentId, RunId: *header.Origin.RunId, Place: "device:" + remote.peer.String(), NodeId: offer.Leaf}}
	if header.Origin.Tainted {
		start.taintReasons = []RunTaintReason{RunTaintUntrustedData}
	}
	check, err := offer.reader(self, start)
	if err != nil {
		return err
	}
	start.remoteGroup = group
	spec := &HarnessAgentSpec{Deadline: offer.Deadline, Name: offer.Name, Model: offer.Model, Profile: self.profile(), Tools: offer.Tools,
		Parent: header.Origin.AgentId, Budget: offer.Budget, MaxTurnCount: offer.Turns, Program: group}
	if offer.Asker != nil {
		// a connected harness's subagent: its record names who asked, and its calls are charged to that session's agent
		spec.Asker = offer.Asker.clone()
		spec.BillingAgentId = spec.Asker.AgentId
	}
	child, err := self.startAgent(ctx, spec, start)
	if err != nil {
		return offer.refuse(remote, cmd, HarnessRemoteSubagentRefused, err)
	}
	defer child.Close()
	defer child.Abort()

	registration := &harnessChildRegistration{Agent: child.id, Run: child.run.Id(), Name: child.cardName(), Card: child.cardId()}
	if !registration.valid() || !current() {
		return ErrHarnessRpcRefused
	}
	response, err := NewHarnessRpcSuccess(cmd.Id, cmd.Type, registration)
	if err != nil {
		return err
	}
	if err := remote.codec.WriteResponse(response); err != nil {
		return err
	}
	asker := child.watchAsked(offer)
	defer asker.close()
	step = "its work"
	started := false
	for {
		cmd, err := remote.codec.ReadCommand()
		if err != nil {
			return err
		}
		said, ok := asker.said(cmd)
		if !ok || !harnessChildCommand(cmd, header.Origin, child.id) || !current() {
			return ErrHarnessRpcRefused
		}
		if cmd.Type == HarnessRpcAbort {
			child.Abort()
			response, err := NewHarnessRpcSuccess(cmd.Id, cmd.Type, nil)
			if err != nil {
				return err
			}
			return remote.codec.WriteResponse(response)
		}
		if !started {
			if err := child.PromptAs(ctx, header.Origin, offer.Instructions, nil); err != nil {
				return err
			}
			started = true
		}
		if err := asker.steer(ctx, header.Origin, said); err != nil {
			return err
		}
		completion, err := child.childCompletion(ctx, check)
		if asker != nil {
			completion, err = asker.completion(ctx, completion, err)
		}
		if err != nil {
			return err
		}
		response, err := NewHarnessRpcSuccess(cmd.Id, cmd.Type, completion)
		if err != nil || !current() {
			return ErrHarnessRpcRefused
		}
		if err := remote.codec.WriteResponse(response); err != nil {
			return err
		}
		if completion.Ended {
			return nil
		}
	}
}
