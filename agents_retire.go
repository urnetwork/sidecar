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
//	       holds none of the others. A network with no agents repo yet, or with the feature off, waits for the next check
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

// Retires ended agents' cards until ctx ends (see the file header).
func (self *AgentsClient) runRetire(ctx context.Context) {
	for ctx.Err() == nil {
		wait := self.settings.RetireCheckInterval
		if err := self.retireEnded(ctx); err != nil {
			wait = min(self.settings.RetireRetryWait, wait)
		}
		if ctx.Err() != nil {
			return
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
func (self *AgentsClient) retireEnded(ctx context.Context) error {
	settled := func(err error) error {
		if errors.Is(err, ErrAgentReposOff) || errors.Is(err, ErrAgentsRepoAbsent) || errors.Is(err, ErrAgentsNotWriter) {
			// nothing to retire here, or nothing this sidecar may retire
			return nil
		}
		return err
	}
	_, err := self.RetireRevoked(ctx)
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
