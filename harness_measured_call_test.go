//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"slices"
	"strings"
	"testing"
	"testing/synctest"
)

// HSTR-4. The fake provider receives the canonical name and explicit effort, including the
// unswept TEE's own default. The prompt stays independent of the effort chosen at dispatch.
func TestHarnessSettingsSendExplicitEffort(t *testing.T) {
	world := newHarnessStrengthTestWorld(t)
	world.check.policy.setPolicy(testHarnessSettingsPolicy(t, `"measured_on":"2026-12-14","effort":"high"`), nil)
	for _, requested := range []string{"directtest-test-model-35b", "directtest-test-model-35b-off", "teetest-test-model-27b"} {
		agent := world.agent(t, requested)
		world.prompt(t, agent, "Name a color.")
	}
	calls := append(world.check.direct.called(), world.check.tee.called()...)
	if len(calls) != 3 {
		t.Fatalf("expected three calls, got %d", len(calls))
	}
	for i, want := range []InferEffort{InferEffortHigh, InferEffortOff, InferEffortOff} {
		if calls[i].Effort != want || !strings.HasSuffix(calls[i].Name, "-"+string(want)) {
			t.Fatalf("provider received %s at %s, wanted %s", calls[i].Name, calls[i].Effort, want)
		}
	}
	high, _ := harnessStrengthTestRequest(t, calls[0].Request)
	off, _ := harnessStrengthTestRequest(t, calls[1].Request)
	_, high = InferCacheSaltCut(high)
	_, off = InferCacheSaltCut(off)
	if high != off {
		t.Fatal("an effort change also changed the system prompt")
	}
}

// HSTR-6. A failed syntax-only pass never reaches the executable command, and the result retains
// the container's taint and diagnostics. This container records argv without spawning a process.
func TestHarnessSettingsSyntaxFailureStopsBeforeExecution(t *testing.T) {
	world := newTestHarnessBashWorld(t, nil, nil)
	synctest.Test(t, func(t *testing.T) {
		world.container.stderr = [][]byte{[]byte("syntax error")}
		finished := make(chan testHarnessBashSettled, 1)
		go func() {
			call := NewHarnessCall(&HarnessCallArgs{Run: world.run, AgentName: "builder", Profile: HarnessProfileEnclave, ToolCallId: "check", ToolName: harnessToolBash})
			call.commandSyntax = true
			ran, err := harnessRunToolCall(t.Context(), call, world.spec, world.tool, []byte(`{"command":"if true; then"}`), nil)
			if err != nil {
				finished <- testHarnessBashSettled{err: err}
				return
			}
			finished <- testHarnessBashSettled{result: ran.result}
		}()
		synctest.Wait()
		invocations, processes := world.container.started()
		if len(invocations) != 1 || !slices.Equal(invocations[0].Argv, []string{"/bin/bash", "-n", "-c", "if true; then"}) {
			t.Fatalf("syntax check %+v", invocations)
		}
		processes[0].exit(2)
		result := <-finished
		invocations, _ = world.container.started()
		if result.err != nil || len(invocations) != 1 || !world.run.Tainted() || !strings.Contains(result.result.Text, "syntax error") || result.result.Trust != HarnessToolUntrusted {
			t.Fatalf("syntax failure: %d invocations, %+v", len(invocations), result)
		}
	})
}

// HSTR-8. An agent can decline to delegate under either strength, including when a tool ceiling
// omits the launch tool. The tool's own description carries the same guidance.
func TestHarnessStrengthExplainsWhenToDelegate(t *testing.T) {
	for _, text := range []string{harnessAgentLaunchDescription, harnessStrengthSkillText(HarnessStrengthWeak, ""), harnessStrengthSkillText(HarnessStrengthStrong, "")} {
		if !strings.Contains(strings.Join(strings.Fields(text), " "), harnessDelegation) {
			t.Errorf("missing delegation rule in %q", text)
		}
	}
}
