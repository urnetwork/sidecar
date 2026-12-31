//go:build !ios_extension && !sidecar_http

// A set wait reports settled agents in request order, preserving the
// caller's ordinary trust and mark propagation for every answer (§34.8).

package sidecar

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// The captured run boundary for one target. Its next prompt has its own idle channel.
type harnessAgentWaitTarget struct {
	agent *harnessAgent
	idle  <-chan struct{}
}

// Completed answers and pending ids, each in request order.
type harnessAgentWaitResult struct {
	Settled []*harnessAgentOut `json:"settled"`
	Working []string           `json:"working"`
}

// Resolve each id before releasing the parent slot. Refuse duplicate targets even under different aliases.
func harnessAgentWaitSet(ctx context.Context, tool *harnessAgentTool, call *HarnessCall, caller *harnessAgent, in *harnessAgentWaitIn, timeout time.Duration) (*HarnessToolResult, error) {
	if in.Agent != "" || len(in.Agents) == 0 || in.Mode != "all" && in.Mode != "any" {
		return nil, refusalSaying(errHarnessAgentArguments, "agent_wait takes agents with mode any or all, or one agent alone")
	}
	seen := map[Id]bool{}
	targets := make([]harnessAgentWaitTarget, len(in.Agents))
	for i, name := range in.Agents {
		target, err := tool.target(caller, name)
		if err != nil {
			return nil, err
		}
		if seen[target.id] {
			return nil, refusalSaying(errHarnessAgentArguments, "agents names one agent twice")
		}
		seen[target.id] = true
		target.stateLock.Lock()
		targets[i] = harnessAgentWaitTarget{agent: target, idle: target.idle}
		target.stateLock.Unlock()
	}
	caller.yieldWorkSlot(ctx, func() {
		harnessAwaitTargets(ctx, caller, call.ToolCallId(), targets, in.Mode, timeout)
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	result := &harnessAgentWaitResult{Settled: []*harnessAgentOut{}, Working: []string{}}
	returned := []harnessAgentWaitTarget{}
	trust := HarnessToolTrusted
	for _, target := range targets {
		select {
		case <-target.idle:
			answer, answerTrust, err := harnessWaitAnswer(ctx, caller, target.agent)
			if err != nil {
				return nil, err
			}
			if answerTrust == HarnessToolUntrusted {
				trust = answerTrust
			}
			result.Settled = append(result.Settled, answer)
			returned = append(returned, target)
		default:
			result.Working = append(result.Working, target.agent.id.String())
		}
	}
	answered, err := harnessAgentResult(result, trust)
	if err != nil {
		return nil, err
	}
	caller.takeBackAnswers(returned)
	return answered, nil
}

// Exactly the captured runs can satisfy this wait. A prompt started on a
// target afterward gets a different idle channel. Cancel remaining watches
// on the first result for any and on timeout for either mode. The set
// timeout returns partial results. Cancellation and earlier run limits
// stay distinguishable to callers that must stop all unfinished children.
func harnessAwaitTargets(ctx context.Context, caller *harnessAgent, callId string, targets []harnessAgentWaitTarget, mode string, timeout time.Duration) (time.Time, error) {
	deadline := caller.harness.clock.Now().Add(timeout)
	pending := []harnessAgentWaitTarget{}
	for _, target := range targets {
		select {
		case <-target.idle:
			if mode == "any" {
				return deadline, nil
			}
		default:
			pending = append(pending, target)
		}
	}
	if timeout <= 0 || len(pending) == 0 {
		return deadline, nil
	}
	watches, cancel := context.WithCancel(ctx)
	var group sync.WaitGroup
	defer group.Wait()
	defer cancel()
	ready := make(chan struct{})
	var remaining atomic.Int64
	remaining.Store(int64(len(pending)))
	if mode == "any" {
		remaining.Store(1)
	}
	for _, target := range pending {
		group.Go(func() {
			select {
			case <-watches.Done():
			case <-target.idle:
				if remaining.Add(-1) == 0 {
					close(ready)
				}
			}
		})
	}
	return deadline, caller.harness.Wait(ctx, &HarnessWait{Row: "K-32", Cause: HarnessWaitAgent, Holds: HarnessWaitHoldsAgent, On: "requested agents", AgentId: caller.id, RunId: caller.run.Id(), CallId: callId, Deadline: deadline}, ready, func() error { return nil })
}

// Copy a settled answer and install all of its marks before the parent may read it.
func harnessWaitAnswer(ctx context.Context, caller *harnessAgent, target *harnessAgent) (*harnessAgentOut, string, error) {
	return harnessWaitAnswerForRun(ctx, caller.run, caller, target)
}

// Install every mark on the caller's own run or on all runs bound to its terminal.
func harnessWaitAnswerForRun(ctx context.Context, run *HarnessRun, caller *harnessAgent, target *harnessAgent) (*harnessAgentOut, string, error) {
	out := &harnessAgentOut{Agent: target.id.String(), Name: target.name, Status: "settled"}
	target.stateLock.Lock()
	message, stopReason := target.lastMessage, target.lastStopReason
	out.StopMessage = target.lastDisclosureStop
	if out.StopMessage == "" && stopReason != HarnessStopEnded && target.reader == nil {
		// a run that ended otherwise names its error in its result (§7.4)
		out.StopMessage = target.lastError
	}
	out.Branches = target.lastBranches
	out.LeftOpen = harnessThreadsLeftOf(target.lastLeftOpen, caller.harness.timeZone())
	target.stateLock.Unlock()
	out.StopReason = stopReason
	if message != nil {
		out.Message = message.Text()
	}
	if marks, err := target.run.Marks(); err != nil || marks != 0 {
		if err != nil {
			marks = harnessMarkAll
		}
		if err := run.Mark(ctx, marks); err != nil {
			return nil, "", err
		}
	}
	if caller != nil && target.reader != nil && target.parent == caller {
		if stopReason != HarnessStopEnded || message == nil {
			return nil, "", errHarnessReaderAnswer
		}
		answer, err := target.readerAnswer(ctx, caller, out.Message)
		if err != nil {
			return nil, "", err
		}
		// The reader owns its branches and unfinished work. Only the checked answer reaches its parent.
		return &harnessAgentOut{Agent: out.Agent, Status: out.Status, StopReason: stopReason, Message: answer}, HarnessToolTrusted, nil
	}
	trust := HarnessToolTrusted
	for _, thread := range out.LeftOpen {
		if thread.Untrusted && thread.Kind != "problem" {
			trust = HarnessToolUntrusted
		}
	}
	if target.run.Tainted() {
		trust = HarnessToolUntrusted
	}
	return out, trust, nil
}
