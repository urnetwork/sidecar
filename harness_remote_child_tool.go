//go:build !ios_extension && !sidecar_http && !js

// Only agent_launch can request a listed enclave or device. The
// scheduler supplies its independently verified device to launchRemote.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// The launch connection itself verifies availability. Discovery never
// authorizes an operation and cannot upgrade the run to a person.
func (self *Harness) launchOnRemote(ctx context.Context, caller *harnessAgent, spec *HarnessLaunchSpec) (*harnessAgentOut, error) {
	network, ok := self.network.(*harnessSidecarNetwork)
	if !ok || network == nil || network.sidecar == nil || caller == nil || spec == nil || caller.harness != self {
		return nil, ErrHarnessToolOff
	}
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.Run() != caller.run || call.AgentId() != caller.id || call.ToolName() != HarnessToolAgentLaunch {
		return nil, ErrHarnessRpcRefused
	}
	// ur daemon works for connected harnesses too. What one of them starts elsewhere is harness_run's, each start with the
	// person's approval, so its agent and its helper here start none past that. No app has such an agent.
	if network.sidecar.registeredMemberReplica() == nil && (caller.driver != nil || caller.sessionElsewhere) {
		return nil, ErrHarnessRpcRefused
	}
	// An omitted child deadline inherits only the time still available
	// before its parent's wrap-up, including an active item cutoff.
	if spec.Deadline.IsZero() {
		wrap, current := caller.remoteChildWrapAt(self.clock.Now())
		if !current {
			return nil, ErrHarnessRpcRefused
		}
		bounded := *spec
		bounded.Deadline = wrap
		spec = &bounded
	}
	// An agent that starts several in one answer moves the configuration and
	// writes this device's keys, so its next start may meet either under way.
	_, targets, _, err := network.sidecar.remoteHarnessTargets(ctx, spec.Where)
	if err != nil {
		return nil, err
	}
	selected, present := targets[spec.Where]
	if !present || selected.EnclaveId == (Id{}) && selected.DeviceId == (Id{}) || selected.Name != spec.Where || selected.writer == (Id{}) {
		return nil, ErrHarnessRpcRefused
	}
	child, err := self.launchRemote(ctx, caller, selected, spec)
	if err != nil {
		return nil, err
	}
	// The child's end is still to wake this run, as a child's here is.
	arrived := caller.awaitWaking()
	child.onDone(func() {
		defer arrived()
		if err := caller.hearRemoteChild(child); err != nil && !errors.Is(err, ErrHarnessAgentClosed) && caller.lifeCtx.Err() == nil {
			self.log.Warningf("[harness]a remote child's end did not reach its parent: %v", err)
		}
	})
	return child.agentResult("launched"), nil
}

// The tool result carries a verified location and never event data.
func (self *HarnessRemoteChild) agentResult(status string) *harnessAgentOut {
	return &harnessAgentOut{Agent: self.registration.Agent.String(), Name: self.registration.Name, Run: self.registration.Run.String(),
		Model: self.offer.Model, Where: self.target.Name, Status: status}
}

// Tells this agent that a child it launched on another host ended, as tellParent does for a child here (D-PAR-6). A
// child its parent stopped, or that went with its parent's own stop, was answered there.
func (self *harnessAgent) hearRemoteChild(child *HarnessRemoteChild) error {
	if !self.harness.settings.PushChildAnswers || !self.controls.PushChildAnswers.enabled(true) || child.wasStopped() {
		return nil
	}
	ctx := self.lifeCtx
	if ctx == nil || ctx.Err() != nil {
		return nil
	}
	child.tellLock.Lock()
	defer child.tellLock.Unlock()
	if child.told {
		return nil
	}
	heading := "Child answer"
	out, origin := remoteChildEnd(ctx, child)
	if origin == nil {
		heading, origin = harnessChildNoAnswer, HarnessRunOrigin(self.run.Id(), self.id, self.run.Tainted())
	}
	text, err := harnessJsonOf(out)
	if err != nil {
		return err
	}
	return self.deliverWake(ctx, &harnessQueued{wake: true, origin: origin, text: fmt.Sprintf("%s\n%s", heading, text), remote: child})
}

// agent_wait returned how the child ended, so the message that says the same is taken back, or never sent.
func (self *HarnessRemoteChild) takeBack(parent *harnessAgent) {
	self.tellLock.Lock()
	defer self.tellLock.Unlock()
	self.told = true
	taken := func() bool {
		parent.stateLock.Lock()
		defer parent.stateLock.Unlock()
		before := len(parent.steering)
		parent.steering = slices.DeleteFunc(parent.steering, func(item *harnessQueued) bool { return item.remote == self })
		return len(parent.steering) != before
	}()
	if taken {
		steering, followUps := parent.queues()
		parent.emit(NewHarnessQueueUpdateEvent(steering, followUps))
	}
}

// Whether its parent ended it.
func (self *HarnessRemoteChild) wasStopped() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stopped
}
