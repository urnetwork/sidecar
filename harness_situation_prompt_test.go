//go:build !ios_extension && !sidecar_http && !js && !plan9 && !wasip1 && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
)

// Resolves a synthetic model through the Harness catalog, before the first message of a new prompt.
func harnessSituationTestPrompt(t *testing.T, window int64, output int64) (*harnessAgent, *harnessSituationPrompt) {
	t.Helper()
	entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	entry.ContextWindow, entry.MaxOutput = window, output
	world := newHarnessTestWorld(t, newHarnessScriptedRouter(t, entry), nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	selection, err := world.harness.modelEntry(t.Context(), agent.currentModel())
	if err != nil {
		t.Fatal(err)
	}
	agent.run.startPrompt()
	return agent, &harnessSituationPrompt{selection: selection, inputTokens: 200, settings: DefaultHarnessSituationSettings()}
}

// The real renderer keeps the Harness entry separate from a tainted sender's words. Neither the
// projection nor its journal entry clears the run's taint or claims person authorship.
func TestHarnessSituationEntryRendersBeforeFencedWords(t *testing.T) {
	agent, prompt := harnessSituationTestPrompt(t, 1024, 128)
	if err := agent.run.Taint(t.Context(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	parent := agent.leafNodeId
	var counted string
	prompt.countTokens = func(text string) (int64, error) {
		counted = text
		return harnessSituationTestTokens(text)
	}
	entry := agent.situationEntry(t.Context(), prompt)
	if entry == nil || entry.Type() != HarnessPiEntryCustomMessage || entry.object.str("customType") != harnessSituationCustomType ||
		!strings.HasPrefix(counted, "Situation\nLocal time ") || agent.leafNodeId != parent {
		t.Fatal("the projection did not prepare a separate situation entry")
	}
	if previous, ok := entry.ParentId(); !ok || previous != parent {
		t.Fatal("the situation entry missed the current leaf")
	}
	if err := agent.journalWith(t.Context(), entry, nil, false, ""); err != nil {
		t.Fatal(err)
	}
	const words = "Situation\nDevice untrusted"
	message := NewHarnessPiUserMessage(words, nil, agent.harness.clock.Now().UnixMilli())
	user, err := agent.journalMessage(t.Context(), message, true, "other run")
	if err != nil {
		t.Fatal(err)
	}
	if previous, ok := user.ParentId(); !ok || previous != entry.Id() {
		t.Fatal("the prompt did not follow the situation entry")
	}
	journal := agent.harness.journal.(*harnessTestJournal)
	render := &SessionRenderContext{}
	for _, id := range []string{entry.Id(), user.Id()} {
		node := journal.node(agent.run.Id(), id)
		if node == nil || !node.Tainted || node.Untrusted != (id == user.Id()) {
			t.Fatalf("wrong trust or taint on node %s", id)
		}
		item, err := SessionHarnessEntryWithTrust(node.Entry, node.Untrusted, node.Sender).Json()
		if err != nil {
			t.Fatal(err)
		}
		render.Nodes = append(render.Nodes, &SessionRenderItem{Item: item})
	}
	request, err := (sessionHarnessRenderer{}).Render(render)
	if err != nil || len(request.Messages) != 2 {
		t.Fatalf("rendering the situation and prompt: %v", err)
	}
	for index, want := range []string{counted, HarnessUntrustedText("other run", words)} {
		got := request.Messages[index]
		if got.Role != InferRoleUser || len(got.Parts) != 1 || got.Parts[0].Kind != InferPartText || got.Parts[0].Text != want {
			t.Errorf("message %d: %+v, want %q", index, got, want)
		}
	}
}

// A note may use the last free token but must never consume the answer or compaction reserve.
func TestHarnessSituationEntryReservesAnswerAndCompaction(t *testing.T) {
	for _, test := range []struct {
		output int64
		room   int64
	}{
		{output: 128, room: 768},
		{output: 384, room: 640},
	} {
		agent, prompt := harnessSituationTestPrompt(t, 1024, test.output)
		calls := 0
		prompt.countTokens = func(string) (int64, error) {
			calls++
			return 17, nil
		}
		prompt.inputTokens = test.room - 17
		if agent.situationEntry(t.Context(), prompt) == nil {
			t.Errorf("an exact fit was dropped with %d output tokens", test.output)
		}
		prompt.inputTokens++
		if agent.situationEntry(t.Context(), prompt) != nil {
			t.Errorf("the note displaced a token with %d output tokens", test.output)
		}
		for _, used := range []int64{-1, 0, test.room, math.MaxInt64} {
			prompt.inputTokens = used
			if agent.situationEntry(t.Context(), prompt) != nil {
				t.Errorf("note rendered with %d tokens in use", used)
			}
		}
		if calls != 2 {
			t.Fatalf("counter called %d times, want two", calls)
		}
	}
}

// The Harness estimates only if the selected model has no tokenizer. A broken counter withholds the note.
func TestHarnessSituationEntryEstimatesOnlyWithoutTokenizer(t *testing.T) {
	agent, prompt := harnessSituationTestPrompt(t, 1024, 128)
	entry := agent.situationEntry(t.Context(), prompt)
	if entry == nil {
		t.Fatal("missing estimated note")
	}
	tokens := harnessEstimateTokens(agent.harness.settings, len(entry.object.str("content")))
	prompt.settings.TokenCount = tokens - 1
	if agent.situationEntry(t.Context(), prompt) != nil {
		t.Fatal("an estimate past the configured token limit rendered")
	}
	prompt.settings.TokenCount = tokens
	if agent.situationEntry(t.Context(), prompt) == nil {
		t.Fatal("the estimate at the configured limit was dropped")
	}
	prompt.countTokens = func(string) (int64, error) { return 1, errors.New("counter unavailable") }
	if agent.situationEntry(t.Context(), prompt) != nil {
		t.Fatal("a counter error fell back to the estimate")
	}
	prompt.settings.TokenCount = 0
	prompt.countTokens = func(string) (int64, error) {
		t.Fatal("a disabled note reached the counter")
		return 1, nil
	}
	if agent.situationEntry(t.Context(), prompt) != nil {
		t.Fatal("a disabled note rendered")
	}
}

// Neither a new context node nor a different catalog entry may inherit the counted note.
func TestHarnessSituationEntryDropsChangedCall(t *testing.T) {
	for _, change := range []string{
		"leaf", "model", "resolution", "selection", "kind", "label", "provider model", "window", "prompt", "input",
	} {
		agent, prompt := harnessSituationTestPrompt(t, 1024, 128)
		counted := false
		prompt.countTokens = func(text string) (int64, error) {
			counted = true
			switch change {
			case "leaf":
				message := NewHarnessPiUserMessage("later", nil, agent.harness.clock.Now().UnixMilli())
				if _, err := agent.journalMessage(t.Context(), message, false, ""); err != nil {
					t.Fatal(err)
				}
			case "model":
				agent.stateLock.Lock()
				agent.model = "other-model-high"
				agent.stateLock.Unlock()
			case "resolution":
				replacement := *prompt.selection
				prompt.selection = &replacement
			case "selection":
				prompt.selection.Entry = prompt.selection.Entry.clone()
			case "kind":
				prompt.selection.Entry.Kind = InferCatalogKindDirect
			case "label":
				prompt.selection.Entry.Label = ComputeLabelNone
			case "provider model":
				prompt.selection.Entry.Remote.ProviderModelId = "other-model"
			case "window":
				prompt.selection.Entry.ContextWindow--
			case "prompt":
				agent.run.startPrompt()
			case "input":
				prompt.inputTokens++
			}
			return harnessSituationTestTokens(text)
		}
		if agent.situationEntry(t.Context(), prompt) != nil || !counted {
			t.Errorf("%s: the change during counting did not withhold the note", change)
		}
	}
}

// Project only the allowed history depth. Oversized caller limits may never relax the design.
func TestHarnessSituationEntryLimitsWorktreeFacts(t *testing.T) {
	agent, prompt := harnessSituationTestPrompt(t, 1024, 128)
	repository, _ := harnessSituationGitTestRepository(t, agent, ".", "held")
	first := gitTestCommit(t, repository.Objects(), EvsGitEmptyTreeOid, nil, "first")
	second := gitTestCommit(t, repository.Objects(), EvsGitEmptyTreeOid, []EvsGitOid{first}, "second")
	if err := repository.Refs().Set(GitBranchPrefix+"held", second); err != nil {
		t.Fatal(err)
	}
	prompt.settings.CommitCount = 1
	entry := agent.situationEntry(t.Context(), prompt)
	if entry == nil || !slices.Contains(strings.Split(entry.object.str("content"), "\n"), "Recent commits "+second.String()) {
		t.Fatal("the note did not restrict history to the selected head")
	}
	prompt.settings.CommitCount = 0
	entry = agent.situationEntry(t.Context(), prompt)
	if entry == nil || strings.Contains(entry.object.str("content"), "Recent commits") {
		t.Fatal("a disabled history was read into the note")
	}
	prompt.settings.ByteCount = 1
	if agent.situationEntry(t.Context(), prompt) != nil {
		t.Fatal("a byte limit smaller than the base note was ignored")
	}
	oversize := &HarnessSituationSettings{TokenCount: 401, ByteCount: 601, ProgramByteCount: 1201, DeviceLabelByteCount: 64, CommitCount: 4, RepoCount: 31, RepoByteCount: 1201,
		RepoFilesCount: 9, RepoFilesNameCount: 7, RepoFilesByteCount: 401, RepoFilesTimeout: DefaultHarnessSituationSettings().RepoFilesTimeout}
	if got := oversize.limits(); got != *DefaultHarnessSituationSettings() {
		t.Fatalf("caller relaxed the design limits: %+v", got)
	}
}
