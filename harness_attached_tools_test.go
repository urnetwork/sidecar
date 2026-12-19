//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// Expose only the task operations and fence every label and result after
// recording the taint. The model never receives a permission answer tool.
func TestAttachedToolScopes(t *testing.T) {
	ctx := t.Context()
	read := []string{"harness_models", "harness_run_wait"}
	writes := []string{"harness_run", "harness_run_steer", "harness_run_stop"}
	want := append(slices.Clone(read), writes...)
	for _, spec := range AttachedTaskSpecs() {
		index := slices.Index(want, spec.Name)
		if index < 0 || !attachedTaskName(spec.Name) || (spec.Tier == HarnessToolTierRead) != slices.Contains(read, spec.Name) {
			t.Fatal(spec.Name)
		}
		want = slices.Delete(want, index, index+1)
		var shape struct{ Properties map[string]any }
		if json.Unmarshal(spec.Schema, &shape) != nil || len(shape.Properties) == 0 {
			t.Fatal("bad input contract", spec.Name)
		}
		for _, key := range []string{"answer", "decision", "approval", "permission", "ack", "disclosure", "agent", "person", "tainted", "token"} {
			if _, ok := shape.Properties[key]; ok {
				t.Fatal("caller authority", spec.Name, key)
			}
		}
	}
	if len(want) != 0 || attachedTaskName("harness_run_answer") {
		t.Fatal("unexpected tools", want)
	}
	caller := &AgentsToolCaller{}
	if _, err := attachedUntrusted(ctx, caller, "text", HarnessUntrustedText); !errors.Is(err, ErrAgentsTaintFirst) {
		t.Fatal(err)
	}
	tainted := false
	caller.Taint = func(context.Context) error { tainted = true; return nil }
	result, err := attachedUntrusted(ctx, caller, HarnessUntrustedEnd, HarnessUntrustedText)
	if err != nil || !tainted || !result.Untrusted || strings.Count(result.Text, HarnessUntrustedEnd) != 1 {
		t.Fatal(err, result)
	}
	tools := &AgentsTools{args: &AgentsToolsArgs{attached: &Sidecar{}}}
	for _, name := range []string{"harness_run", "harness_run_steer", "harness_models"} {
		for _, limited := range []func() bool{nil, func() bool { return true }} {
			caller.LimitedUse = limited
			if _, err := tools.AttachedTask(ctx, caller, name, nil, HarnessUntrustedText); !errors.Is(err, errAttachedLimited) {
				t.Fatal(name, err)
			}
		}
	}
}

// The action stored by a tainted sender must include the full task and
// spend no effect after a revocation between review and landing.
func TestAttachedTaskApproval(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	vault := testAttachedVault(t, env.phone)
	offer := &attachedOffer{hostId: env.world.laptop, agentId: env.fix.AgentId, device: "laptop", updated: env.world.clock.Now(), session: testAttachedSession()}
	choices, err := attachedChoices(vault, testConfigId("network"), 1, []*attachedOffer{offer}, nil)
	if err != nil || len(choices) != 2 {
		t.Fatal(err)
	}
	choice := choices[1]
	task := &AgentAttachedRun{Op: "request", Offer: offer.name(), Task: "read\n\nthe file", Model: choice.Name, Effort: choice.Effort}
	expired := errors.New("registration changed")
	prepared := &agentPreparedSend{message: &AgentMessage{Run: task}}
	action := &attachedAction{caller: &AgentsToolCaller{}, vault: vault, choice: choice, prepared: prepared, review: "exact registration", recheck: func(context.Context) error { return expired }}
	checked, err := action.approval()
	if err != nil {
		t.Fatal(err)
	}
	request := checked.Request()
	review := request.Action.Action.GetDeviceAction()
	if request.Kind != SidecarActionTaintedSend || review.Target != task.Offer || string(review.Body) != task.Task || !slices.Contains(review.Lines, "Model = "+choice.Name) {
		t.Fatal(review)
	}
	if _, err := checked.Run(t.Context(), []byte{1}); !errors.Is(err, expired) || !errors.Is(err, ErrSidecarEffectNotDone) || prepared.message.Effect != nil {
		t.Fatal("effect after expiry", err)
	}
}
