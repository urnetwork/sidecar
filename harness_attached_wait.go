//go:build !ios_extension && !sidecar_http

// An attached session reports its progress through signed thread entries.
// Its refresh interval does not create a new wait or reset a deadline.
package sidecar

import (
	"context"
	"time"
)

// Only the waiting caller reads the session. It never leaves a watcher
// that could accept a late decision or start a replacement after return.
type harnessSessionPoll struct {
	next time.Time
	read func(context.Context) (time.Duration, error)
}

// Check for a ready result before opening a wait. The native tool uses
// its own run's meter. External adapters and the app have no native run.
func waitAttached(ctx context.Context, clock Clock, wait *HarnessWait,
	read func(context.Context) (time.Duration, error), expired func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	owner := &Harness{clock: clock}
	if call, ok := HarnessCallFromContext(ctx); ok && wait.Row == "K-40" {
		if call.agent == nil || call.agent.harness == nil || call.Run() == nil ||
			call.Run() != call.agent.Run() || call.AgentId() != call.agent.Id() || call.ToolName() != "harness_run_wait" {
			return ErrHarnessWaitInvalid
		}
		owner = call.agent.harness
		wait.AgentId, wait.RunId, wait.CallId = call.AgentId(), call.Run().Id(), call.ToolCallId()
	}
	delay, err := read(ctx)
	if err != nil || delay <= 0 {
		return err
	}
	if !owner.clock.Now().Before(wait.Deadline) {
		return expired()
	}
	wait.sessionPoll = &harnessSessionPoll{next: owner.clock.Now().Add(delay), read: read}
	return owner.Wait(ctx, wait, nil, expired)
}
