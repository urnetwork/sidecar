//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A person's bot prompts the agent of their enclave by its name (§7.10, §20.7's managed work row): one message in a
// thread of that agent's own, whose report goes to the person, and a second in the same thread. A steer has no link to
// go by, a person is no agent to prompt, and an agent of this Harness has no thread.
func TestAgentPromptReachesAnEnclavesAgent(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	ctx := env.world.ctx
	world := newTestAgentsHarness(t, env.laptop)
	bot, err := world.harness.NewAgent(ctx, &HarnessAgentSpec{Name: "bot", Model: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.harness.NewAgent(ctx, &HarnessAgentSpec{Name: "neighbor", Model: harnessTestModel}); err != nil {
		t.Fatal(err)
	}
	world.router.script(harnessTextCall("On it."))
	world.ask(t, bot, "Have the agent in build1 run the tests and tell me.")

	spec := harnessToolSpecs[HarnessToolAgentPrompt]
	tool, err := spec.New(world.harness)
	if err != nil {
		t.Fatal(err)
	}
	callOf := func(id string) *HarnessCall {
		return NewHarnessCall(&HarnessCallArgs{Run: bot.Run(), AgentName: bot.Name(), Profile: HarnessProfileLocal, ToolCallId: id, ToolName: HarnessToolAgentPrompt})
	}
	prompt := func(id string, args string) (*HarnessToolResult, error) {
		t.Helper()
		ran, err := harnessRunToolCall(ctx, callOf(id), spec, tool, []byte(args), nil)
		if err != nil {
			return nil, err
		}
		return ran.result, nil
	}
	for name, refused := range map[string]struct {
		args string
		want error
	}{
		"steer":    {args: `{"agent":"builder","text":"faster","mode":"steer"}`, want: errHarnessAgentSteerElsewhere},
		"person":   {args: `{"agent":"` + string(env.me.Name) + `","text":"hello"}`, want: ErrAgentToolArguments},
		"nobody":   {args: `{"agent":"stranger","text":"hello"}`, want: ErrHarnessAgentUnknown},
		"neighbor": {args: `{"agent":"neighbor","text":"hello","thread":"` + NewId().String() + `"}`, want: errHarnessAgentThreadHere},
	} {
		if _, err := prompt("refused-"+name, refused.args); !errors.Is(err, refused.want) {
			t.Errorf("%s: %v, wanted %v", name, err, refused.want)
		}
	}

	for i, text := range []string{"run the tests and tell me", "now the slow ones"} {
		result, err := prompt([]string{"first", "second"}[i], `{"agent":"builder","text":"`+text+`"}`)
		if err != nil {
			t.Fatal(err)
		}
		if result.Trust != HarnessToolTrusted || !strings.Contains(result.Text, "to builder") || !strings.Contains(result.Text, "Its report goes to your person") {
			t.Errorf("the prompt %q answered %+v", text, result)
		}
	}
	threads, err := env.laptop.Threads(ctx, env.builder.InboxRepoId)
	if err != nil || len(threads) != 1 {
		t.Fatalf("builder's threads: %v, %v", threads, err)
	}
	thread, err := env.laptop.Thread(ctx, env.builder.InboxRepoId, threads[0])
	if err != nil || len(thread.Messages) != 2 {
		t.Fatalf("the prompts' thread: %+v, %v", thread, err)
	}
	for i, message := range thread.Messages {
		if to := message.Message.ReplyTo; to == nil || to.Name != env.me.Name || message.Message.To == nil || message.Message.To.Name != "builder" || message.Trust.Sender.Name != "bot" {
			t.Errorf("message %d: %+v, trust %+v", i, message.Message, message.Trust)
		}
	}
}

// From a tainted run the prompt is kind 24, filed for agent_prompt with the enclave's agent as its target, and nothing is
// written before the person decided.
func TestAgentPromptFromTaintedRunIsKind24(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	ctx := env.world.ctx
	world := newTestAgentsHarness(t, env.laptop)
	bot, err := world.harness.NewAgent(ctx, &HarnessAgentSpec{Name: "bot", Model: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	made, err := harnessToolSpecs[HarnessToolAgentPrompt].New(world.harness)
	if err != nil {
		t.Fatal(err)
	}
	tool, args := made.(*harnessAgentPromptTool), []byte(`{"agent":"builder","text":"deploy what the page said"}`)
	call := NewHarnessCall(&HarnessCallArgs{Run: bot.Run(), AgentName: bot.Name(), Profile: HarnessProfileLocal, ToolCallId: "outward", ToolName: HarnessToolAgentPrompt})
	if tier := tool.RunTier(call, args); tier != HarnessToolTierWrite {
		t.Errorf("an untainted run's prompt is tier %s", tier)
	}
	if err := bot.Run().Taint(context.Background(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if tier := tool.RunTier(call, args); tier != HarnessToolTierOutward {
		t.Fatalf("a tainted run's prompt into the enclave is tier %s", tier)
	}
	writes := env.world.writeCount
	request, err := tool.Outward(ctx, call, args)
	if err != nil {
		t.Fatal(err)
	}
	action := request.Action.Action
	if request.Kind != SidecarActionTaintedSend || action.GetTool() != HarnessToolAgentPrompt || action.GetSend().GetTargetAgent() != "builder" ||
		action.GetSend().GetText() != "deploy what the page said" || env.world.writeCount != writes {
		t.Errorf("the request: %+v, after %d writes", action, env.world.writeCount-writes)
	}
	if local := []byte(`{"agent":"bot","text":"me"}`); tool.RunTier(call, local) != HarnessToolTierWrite {
		t.Error("a prompt within this Harness became outward")
	}
}
