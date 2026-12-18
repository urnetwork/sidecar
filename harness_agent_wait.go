//go:build !ios_extension && !sidecar_http

// A set wait reports settled agents in request order, preserving the
// caller's ordinary trust and mark propagation for every answer (§34.8).

package sidecar

import (
	"context"
	"sync"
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
		return nil, errHarnessAgentArguments
	}
	seen := map[Id]bool{}
	targets := make([]harnessAgentWaitTarget, len(in.Agents))
	for i, name := range in.Agents {
		target, err := tool.target(caller, name)
		if err != nil {
			return nil, err
		}
		if seen[target.id] {
			return nil, errHarnessAgentArguments
		}
		seen[target.id] = true
		target.stateLock.Lock()
		targets[i] = harnessAgentWaitTarget{agent: target, idle: target.idle}
		target.stateLock.Unlock()
	}
	caller.yieldWorkSlot(ctx, func() {
		harnessAwaitTargets(ctx, tool.harness, targets, in.Mode, timeout)
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	result := &harnessAgentWaitResult{Settled: []*harnessAgentOut{}, Working: []string{}}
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
		default:
			result.Working = append(result.Working, target.agent.id.String())
		}
	}
	return harnessAgentResult(result, trust)
}

// Exactly the captured runs can satisfy this wait. A prompt started on a
// target afterward gets a different idle channel. Cancel remaining watches
// on the first result for any and on timeout for either mode.
func harnessAwaitTargets(ctx context.Context, harness *Harness, targets []harnessAgentWaitTarget, mode string, timeout time.Duration) {
	deadline := harness.clock.Now().Add(timeout)
	pending := []harnessAgentWaitTarget{}
	for _, target := range targets {
		select {
		case <-target.idle:
			if mode == "any" {
				return
			}
		default:
			pending = append(pending, target)
		}
	}
	if timeout <= 0 || len(pending) == 0 {
		return
	}
	watches, cancel := context.WithCancel(ctx)
	var group sync.WaitGroup
	defer group.Wait()
	defer cancel()
	signal := make(chan struct{}, len(pending))
	for _, target := range pending {
		group.Go(func() {
			select {
			case <-watches.Done():
			case <-target.idle:
				signal <- struct{}{}
			}
		})
	}
	count := len(pending)
	if mode == "any" {
		count = 1
	}
	alarm := ClockAfterAt(harness.clock, deadline)
	for range count {
		select {
		case <-signal:
		case <-alarm:
			return
		case <-ctx.Done():
			return
		}
	}
}

// Copy a settled answer and install all of its marks before the parent may read it.
func harnessWaitAnswer(ctx context.Context, caller *harnessAgent, target *harnessAgent) (*harnessAgentOut, string, error) {
	out := &harnessAgentOut{Agent: target.id.String(), Name: target.name, Status: "settled"}
	target.stateLock.Lock()
	message, stopReason := target.lastMessage, target.lastStopReason
	out.Branches = target.lastBranches
	target.stateLock.Unlock()
	out.StopReason = stopReason
	if message != nil {
		out.Message = message.Text()
	}
	if marks, err := target.run.Marks(); err != nil || marks != 0 {
		if err != nil {
			marks = harnessMarkAll
		}
		if err := caller.run.Mark(ctx, marks); err != nil {
			return nil, "", err
		}
	}
	trust := HarnessToolTrusted
	if target.run.Tainted() {
		trust = HarnessToolUntrusted
	}
	return out, trust, nil
}
