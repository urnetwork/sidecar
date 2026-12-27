//go:build !ios_extension && !sidecar_http

// The retirement of cards whose agents ended (DESIGN-COMPUTE §20.5): nobody asks for it, so each Sidecar's client does it
// for its lifetime, once every SkillSettings.RetireCheckInterval and as soon as its network's authority is installed.
//
//	own    the cards of this sidecar's agents whose subkey AgentRevoke tombstoned (AgentsClient.RetireRevoked), at once
//	       where it is called on this Sidecar
//	idle   on an untagged consented device of the member, every card of the member's with no status for
//	       SkillSettings.RetireAfterIdle (AgentsClient.RetireIdle). None on a device whose clock is measured wrong,
//	       by its daemon (device_clock.go) or by its Sidecar's own api calls, an app's one measure (sidecar_clock.go):
//	       one running a month fast would retire every agent at work
//	again  a pass that failed is made again after SkillSettings.RetireRetryWait. One card that can't be read or written
//	       holds none of the others. A new connection has it made at once, and so has an entry of the network's log where
//	       there is no agents repo yet, or the feature is off (agents_upkeep.go)
//
// An agent that runs again after its card retired registers again (agents_register.go), and one that worked on has it stand
// again at its next status (agents_status.go), so a card retired early costs it its messages until then, never its name.

package sidecar

import (
	"context"
	"errors"
)

// Asks for a pass now: this device can reach its repos. Never blocks.
func (self *AgentsClient) wakeRetire() {
	select {
	case self.retireWake <- struct{}{}:
	default:
	}
}

// Asks for a pass now where the last one failed or found no agents. Never blocks.
func (self *AgentsClient) wakeRetireOwed() {
	if self.retireOwed.Load() {
		self.wakeRetire()
	}
}

// Retires ended agents' cards until ctx ends (see the file header).
func (self *AgentsClient) runRetire(ctx context.Context) {
	for ctx.Err() == nil {
		wait := self.settings.RetireCheckInterval
		var err error
		if !self.whileWorking(ctx, func(ctx context.Context) { err = self.retireEnded(ctx) }) {
			return
		}
		if err != nil {
			wait = min(self.settings.RetireRetryWait, wait)
		}
		due := make(chan struct{})
		stop := self.clock.AfterFunc(wait, func() { close(due) })
		select {
		case <-ctx.Done():
		case <-due:
		case <-self.retireWake:
		}
		stop()
	}
}

// One pass: the first failure of either half that another pass may not meet.
func (self *AgentsClient) retireEnded(ctx context.Context) (err error) {
	// so a change of the network during the pass asks for the next one
	self.retireOwed.Store(true)
	hasNoAgents := false
	defer func() { self.retireOwed.Store(err != nil || hasNoAgents) }()
	settled := func(err error) error {
		if errors.Is(err, ErrAgentReposOff) || errors.Is(err, ErrAgentsRepoAbsent) {
			// nothing to retire here yet
			hasNoAgents = true
			return nil
		}
		if errors.Is(err, ErrAgentsNotWriter) {
			// nothing this sidecar may retire
			return nil
		}
		return err
	}
	_, err = self.RetireRevoked(ctx)
	err = settled(err)
	if ctx.Err() != nil || self.clockWrong() {
		return err
	}
	if _, idleErr := self.RetireIdle(ctx); err == nil {
		err = settled(idleErr)
	}
	return err
}

// Whether this device's clock is measured wrong, so that no card's age is told by it.
func (self *AgentsClient) clockWrong() bool {
	return CurrentDeviceClockSkew().Wrong || (self.args.ClockSkew != nil && self.args.ClockSkew().Wrong)
}
