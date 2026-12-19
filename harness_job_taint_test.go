//go:build !ios_extension && !sidecar_http && !js

// Check the input count shared by native jobs and the safety classifier.
package sidecar

import (
	"context"
	"testing"
)

// Exercise a real read twice with the same tool id. Only the already
// persisted result of the current invocation may cross without a new mark.
func TestHarnessJobInlineReadWitness(t *testing.T) {
	tool := &harnessTestTool{name: "read_job_input", tier: HarnessToolTierRead,
		execute: func(context.Context, string, []byte, func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
			return &HarnessToolResult{Trust: HarnessToolUntrusted, Text: "local synthetic input"}, nil
		}}
	world, agent := testHarnessJobWorld(t, tool, 1)
	call := &HarnessPiToolCall{Id: "same", Name: tool.name, Arguments: []byte("{}")}
	var previous *harnessCallResult
	for i := 1; i <= 2; i++ {
		result := agent.runCall(t.Context(), agent.run, call)
		if result == nil || result.isError || !result.untrusted || result.text != "local synthetic input" || !agent.run.Tainted() {
			t.Fatal("expected a marked inline tool result")
		}
		if witnessed, count := world.runs.UntrustedReads(agent.run.Id()); !witnessed || count != i {
			t.Fatalf("after %d inline reads, witnessed=%t count=%d", i, witnessed, count)
		}
		previous = result
	}
	// No execution token from a prior result, even on this same run and
	// call id, substitutes for marking a new foreground delivery.
	for i, answer := range []*harnessCallResult{previous, {untrusted: true, toolCall: call}} {
		result := agent.runJobCall(t.Context(), call, false, func(context.Context, *harnessJob) *harnessCallResult { return answer })
		if witnessed, count := world.runs.UntrustedReads(agent.run.Id()); result != answer || !witnessed || count != i+3 {
			t.Fatalf("unproven delivery %d, witnessed=%t count=%d", i, witnessed, count)
		}
	}
}

// An inline witness from a different run cannot cover this agent’s read.
func TestHarnessJobOtherRunRead(t *testing.T) {
	tool := &harnessTestTool{name: "read_job_input", tier: HarnessToolTierRead,
		execute: func(context.Context, string, []byte, func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
			return &HarnessToolResult{Trust: HarnessToolUntrusted, Text: "local synthetic input"}, nil
		}}
	world, agent := testHarnessJobWorld(t, tool, 1)
	foreign, other := testHarnessJobWorld(t, tool, 1)
	call := &HarnessPiToolCall{Id: "other", Name: tool.name, Arguments: []byte("{}")}
	result := agent.runCall(t.Context(), other.run, call)
	if result == nil || result.isError || !result.untrusted {
		t.Fatal("expected a marked result")
	}
	for run, store := range map[*HarnessRun]*RunStore{agent.run: world.runs, other.run: foreign.runs} {
		if witnessed, count := store.UntrustedReads(run.Id()); !witnessed || count != 1 || !run.Tainted() {
			t.Fatalf("missing independent read witness, witnessed=%t count=%d", witnessed, count)
		}
	}
}
