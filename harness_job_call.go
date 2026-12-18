//go:build !ios_extension && !sidecar_http

// The background flag belongs to the loop. A tool still checks its own
// original argument shape, and the record keeps exactly what the model sent.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
)

// Exclude waiters and turn-owned journal mutations from background execution.
func harnessJobEligible(name string) bool {
	switch name {
	case HarnessToolAgentWait, HarnessToolJobWait, "harness_run_wait", HarnessToolJobRead, HarnessToolJobStop:
		return false
	// These operations commit on the owning turn or already have an
	// asynchronous receipt. The call never detaches its journal mutation.
	case AgentToolWorkPlan, AgentToolWorkItems, HarnessToolAskPerson, "context_edit", "tools_load",
		harnessToolUr, HarnessToolMemoryNote, "mentor_ask", HarnessToolReportProblem:
		return false
	}
	return true
}

// Advertise the loop flag without changing a native tool's private schema.
func harnessJobSchema(tool HarnessTool) []byte {
	raw := tool.Schema()
	if !harnessJobEligible(tool.Name()) {
		return raw
	}
	var shape map[string]json.RawMessage
	if jsonv2.Unmarshal(raw, &shape) != nil || shape == nil || string(shape["type"]) != `"object"` {
		return raw
	}
	fields := map[string]json.RawMessage{}
	if properties := shape["properties"]; properties != nil {
		if jsonv2.Unmarshal(properties, &fields) != nil || fields == nil {
			return raw
		}
	}
	if fields["background"] != nil {
		return raw
	}
	fields["background"] = json.RawMessage(`{"type":"boolean"}`)
	shape["properties"], _ = json.Marshal(fields)
	encoded, _ := json.Marshal(shape)
	return encoded
}

// Remove only the reserved boolean before tier checks, key calculation and execution.
func harnessJobArguments(call *HarnessPiToolCall) ([]byte, bool, error) {
	args := call.Arguments
	if !harnessJobEligible(call.Name) || !bytes.Contains(args, []byte("background")) && !bytes.Contains(args, []byte("\\u")) {
		return args, false, nil
	}
	var fields map[string]json.RawMessage
	if err := jsonv2.Unmarshal(args, &fields); err != nil {
		return nil, false, err
	}
	raw, ok := fields["background"]
	if !ok {
		return args, false, nil
	}
	if string(raw) != "true" && string(raw) != "false" {
		return nil, false, errHarnessAgentArguments
	}
	delete(fields, "background")
	stripped, err := json.Marshal(fields)
	return stripped, string(raw) == "true", err
}

// Run a call with no external mutation claim.
func (self *harnessAgent) runCall(ctx context.Context, run *HarnessRun, call *HarnessPiToolCall) *harnessCallResult {
	return self.runClaimedCall(ctx, run, call, nil)
}

// The claim is handed to the actual invocation, never to the foreground
// observer. A later conflicting call therefore waits for Execute to return.
func (self *harnessAgent) runClaimedCall(ctx context.Context, run *HarnessRun, call *HarnessPiToolCall, release func()) *harnessCallResult {
	args, background, err := harnessJobArguments(call)
	if err != nil {
		if release != nil {
			release()
		}
		return &harnessCallResult{toolCall: call, text: errHarnessAgentArguments.Error(), isError: true, keep: true}
	}
	invoke := func(ctx context.Context, job *harnessJob) *harnessCallResult {
		if release != nil {
			defer release()
		}
		return self.invokeCall(ctx, run, call, args, job)
	}
	if !harnessJobEligible(call.Name) || self.harness.settings.JobForegroundLimit <= 0 || self.harness.settings.JobConcurrentCount <= 0 {
		return invoke(ctx, nil)
	}
	return self.runJobCall(ctx, call, background, invoke)
}
