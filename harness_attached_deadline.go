//go:build !ios_extension && !sidecar_http

// A run sent to an attached session goes on after the call that sent it has
// answered, so the prompt's deadline stops it by itself (§35.9).
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
)

// Stops a later run once the prompt's time ends. The limit moves with the
// deadline, and a run that has already finished has nothing left to stop.
func (self *harnessAgent) limitAttachedRun(stop func(ctx context.Context) error) {
	self.watchLater(func() {
		// the timer's goroutine never waits on another device
		go func() {
			if err := stop(self.lifeCtx); err != nil && !errors.Is(err, errAttachedStale) && self.lifeCtx.Err() == nil {
				self.harness.log.Warningf("[harness]a later run in an attached session was not stopped: %v", err)
			}
		}()
	})
}

// Binds the run a later harness_run started to the sending prompt's deadline.
// The stop is the agent's own and needs no approval, as harness_run_stop.
func (self *harnessAgentsTool) limitLaterRun(call *HarnessCall, answer *AgentsToolAnswer) {
	started, ok := answer.Data.(*attachedStartResult)
	if self.spec.Name != "harness_run" || !ok || started.Run == "" || call.agent == nil || call.timer == nil {
		return
	}
	call.agent.limitAttachedRun(func(ctx context.Context) error {
		return self.tools.stopAttachedRun(ctx, self.caller(call, call.ToolCallId()+"-deadline"), started.Run)
	})
}

// Sends the stop of one run this agent started, exactly as harness_run_stop does.
func (self *AgentsTools) stopAttachedRun(ctx context.Context, caller *AgentsToolCaller, run string) error {
	args, err := json.Marshal(&AttachedTaskStop{Run: run})
	if err != nil {
		return err
	}
	_, err = self.AttachedTask(ctx, caller, "harness_run_stop", args, HarnessUntrustedText)
	return err
}
