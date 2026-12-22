//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The task tools as values (harness_attached_task.go): the one owner check of a task, on the signed threads of two of
// a member's devices; the name an asker's tasks were signed with, where another device's agent holds its label; and the
// progress an asker reads, in a subagent's words with nothing to answer a prompt with.

package sidecar

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// Sends the laptop's agent from's task to its fix agent, and answers its thread.
func testAttachedTaskFrom(t *testing.T, env *testAgentThreadEnv, from string) string {
	t.Helper()
	ctx := t.Context()
	prepared, err := env.laptop.prepareSend(ctx, &AgentSendArgs{From: AgentName(from), To: "fix"}, false, AgentMessageKindRun)
	if err != nil {
		t.Fatal(err)
	}
	prepared.message.Run = &AgentAttachedRun{Op: "request", Offer: agentCardIdText(env.world.laptop) + "/session",
		Model: "harness/claude/claude-opus-5-5", Effort: "max", Task: "read"}
	id, err := NewAgentMessageId()
	if err != nil {
		t.Fatal(err)
	}
	sent, err := env.laptop.landPrepared(ctx, prepared, id)
	if err != nil {
		t.Fatal(err)
	}
	return attachedSentRun(sent)
}

// A task is read, steered and stopped only by the agent of the very device that signed it. Another agent there, and the
// same name on another device of the person's, are told apart from a stale task by the caller of this package alone:
// the refusal reads the same. A thread of no one's is absent.
func TestAttachedTaskHasOneOwnerCheck(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	ctx := t.Context()
	run := testAttachedTaskFrom(t, env, "orchestrator")
	laptop, phone := testAttachedVault(t, env.laptop), testAttachedVault(t, env.phone)
	tools := &AgentsTools{}
	card, err := tools.taskProgress(ctx, laptop, "orchestrator", run, 0)
	if err != nil || card.Id != run {
		t.Fatal("the asker's own task", card, err)
	}
	if _, err := laptop.agentTask(ctx, run, "orchestrator"); err != nil {
		t.Fatal("the asker's own task to steer", err)
	}
	for _, other := range []struct {
		vault *attachedVault
		from  AgentName
	}{{vault: laptop, from: "fix"}, {vault: phone, from: "orchestrator"}, {vault: phone, from: "fix"}} {
		_, waitErr := tools.taskProgress(ctx, other.vault, other.from, run, 0)
		_, actErr := other.vault.agentTask(ctx, run, other.from)
		for _, err := range []error{waitErr, actErr} {
			if !errors.Is(err, ErrAttachedTaskOther) || !errors.Is(err, errAttachedStale) || err.Error() != errAttachedStale.Error() {
				t.Fatal("another agent's task", other.from, err)
			}
		}
	}
	absent := strings.Repeat("f", len(run))
	if _, err := tools.taskProgress(ctx, laptop, "orchestrator", absent, 0); !errors.Is(err, ErrAgentThreadAbsent) || errors.Is(err, ErrAttachedTaskOther) {
		t.Fatal("no one's task", err)
	}
	if _, err := laptop.agentTask(ctx, absent, "orchestrator"); !errors.Is(err, ErrAgentThreadAbsent) {
		t.Fatal("no one's task to steer", err)
	}
	// ended, it is still its asker's to read, and no one's to steer
	if _, err := testAttachedVault(t, env.phone).current(ctx, run); !errors.Is(err, errAttachedStale) || errors.Is(err, ErrAttachedTaskOther) {
		t.Fatal("the app's own check", err)
	}
}

// A session labeled builder on the laptop, where the phone's agent holds the name builder, acts as builder-2. Its task
// is found under that name without registering anything, and the phone's builder reads none of it.
func TestAttachedTaskAskerFindsItsSuffixedName(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	ctx := t.Context()
	if _, err := env.phone.Register(ctx, &AgentRegisterArgs{Name: "builder", Harness: "ur 1.0", Model: "local-gemma"}); err != nil {
		t.Fatal(err)
	}
	tools := &AgentsTools{}
	caller := &AgentsToolCaller{Agent: "builder", NameFixed: true}
	if from, err := tools.taskAsker(ctx, env.laptop, caller); err != nil || from != "builder" {
		t.Fatal("before it registers", from, err)
	}
	if name, err := tools.agent(ctx, env.laptop, caller); err != nil || name != "builder-2" {
		t.Fatal("its registered name", name, err)
	}
	run := testAttachedTaskFrom(t, env, "builder-2")
	from, err := tools.taskAsker(ctx, env.laptop, caller)
	if err != nil || from != "builder-2" {
		t.Fatal("the name it signs with", from, err)
	}
	if _, err := tools.taskProgress(ctx, testAttachedVault(t, env.laptop), from, run, 0); err != nil {
		t.Fatal("its own task", err)
	}
	from, err = tools.taskAsker(ctx, env.phone, caller)
	if err != nil || from != "builder" {
		t.Fatal("the phone's own name", from, err)
	}
	if _, err := tools.taskProgress(ctx, testAttachedVault(t, env.phone), from, run, 0); !errors.Is(err, ErrAttachedTaskOther) {
		t.Fatal("another device's builder read the task", err)
	}
	if _, err := tools.taskAsker(ctx, env.laptop, &AgentsToolCaller{}); !errors.Is(err, ErrAgentsNotWriter) {
		t.Fatal("a session with no agent", err)
	}
}

// Every state of a card has one word of a subagent's progress. A prompt says where it waits, and neither its id nor its
// text is in the answer.
func TestAttachedTaskProgressSaysASubagentsWords(t *testing.T) {
	for _, state := range []struct {
		card *attachedCard
		want AttachedTaskProgress
	}{
		{card: &attachedCard{State: "queued", Position: 2, Reason: "starts when that session next finishes a turn"},
			want: AttachedTaskProgress{HarnessSubagentProgress: &HarnessSubagentProgress{State: AttachedTaskQueued}, Position: 2, Reason: "starts when that session next finishes a turn"}},
		{card: &attachedCard{State: "started", Position: 2, Reason: "hook", Tool: "shell", LastWords: "reading"},
			want: AttachedTaskProgress{HarnessSubagentProgress: &HarnessSubagentProgress{State: HarnessSubagentWorking, Tools: []string{"shell"}, Message: "reading"}}},
		{card: &attachedCard{State: "waiting", Reason: "hook", relayed: true},
			want: AttachedTaskProgress{HarnessSubagentProgress: &HarnessSubagentProgress{State: HarnessSubagentWaiting, Prompt: &HarnessSubagentPrompt{At: HarnessSubagentPromptAtDevices}}}},
		{card: &attachedCard{State: "waiting", Prompt: &attachedPrompt{Id: "secret-prompt", Text: "secret-text"}},
			want: AttachedTaskProgress{HarnessSubagentProgress: &HarnessSubagentProgress{State: HarnessSubagentWaiting, Prompt: &HarnessSubagentPrompt{At: AttachedTaskPromptAtHarness}}}},
		{card: &attachedCard{State: "finished", Result: "done", Stopped: "end_turn", Reason: "plan limit"},
			want: AttachedTaskProgress{HarnessSubagentProgress: &HarnessSubagentProgress{State: HarnessSubagentDone, Result: "done", StopReason: "end_turn"}, Reason: "plan limit"}},
		{card: &attachedCard{State: "stopped", Stopped: "withdrawn"},
			want: AttachedTaskProgress{HarnessSubagentProgress: &HarnessSubagentProgress{State: HarnessSubagentStopped, StopReason: "withdrawn"}}},
		{card: &attachedCard{State: "failed", Reason: "refused: not now"},
			want: AttachedTaskProgress{HarnessSubagentProgress: &HarnessSubagentProgress{State: AttachedTaskFailed}, Reason: "refused: not now"}},
	} {
		got, err := json.Marshal(state.card.progress())
		if err != nil {
			t.Fatal(err)
		}
		want, err := json.Marshal(&state.want)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) || strings.Contains(string(got), "secret-") {
			t.Errorf("%s reads %s, not %s", state.card.State, got, want)
		}
	}
}

// A model as said names a harness's model whole, by its id or by its family, never by a part of either; a named harness
// keeps its own sessions' choices alone.
func TestHarnessModelNamedAsSaid(t *testing.T) {
	model := "harness/claude/claude-opus-5-5"
	for _, said := range []string{model, "claude-opus-5-5", "Claude Opus 5.5", "opus 5.5"} {
		if !HarnessModelNamed(model, said) {
			t.Error("not named by", said)
		}
	}
	for _, said := range []string{"", "opus", "opus 5", "claude", "harness/codex/claude-opus-5-5"} {
		if HarnessModelNamed(model, said) {
			t.Error("named by", said)
		}
	}
	// another company's harness runs the same model under the same id
	for _, said := range []string{"claude-opus-5-5", "Opus 5.5"} {
		if !HarnessModelNamed("harness/copilot/claude-opus-5-5", said) {
			t.Error("Copilot's not named by", said)
		}
	}
	if HarnessModelNamed("harness/copilot/claude-opus-5-5", "opus 5") {
		t.Error("Copilot's named by another version")
	}
	if HarnessModelNamed("server:granted", "granted") {
		t.Error("a model server's model named as a harness's")
	}
	choices := []*AttachedModelChoice{{Binary: "claude"}, {Binary: "codex"}, {Binary: "claude"}}
	if named := attachedHarnessChoices(choices, "claude"); !slices.Equal(named, []*AttachedModelChoice{choices[0], choices[2]}) {
		t.Error("claude's", named)
	}
	if all := attachedHarnessChoices(choices, ""); len(all) != 3 {
		t.Error("every harness's", all)
	}
}
