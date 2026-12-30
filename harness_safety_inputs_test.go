//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What counts as an untrusted input of a run.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// What a tool that tainted its run gives the model, its page or its error, is one of the run's inputs, and the read is
// covered from its taint on, so the run holds every input while the call is still under way. The person's words are kept
// beside them. A read a call left behind after its end is covered by nothing.
func TestHarnessSafetyInputsOfToolCalls(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(20*time.Second))
	defer cancel()
	const prompt, page, refusal = "Read the guide on docs.example.", "The guide opens at nine.", "the page answered: come back at ten"
	reading, finish := make(chan struct{}), make(chan struct{})
	var left context.Context
	tool := &harnessTestTool{name: "read_page", tier: HarnessToolTierRead}
	tool.execute = func(ctx context.Context, id string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		call, _ := HarnessCallFromContext(ctx)
		if err := call.Run().Taint(ctx, RunTaintUntrustedData); err != nil {
			return nil, err
		}
		if id == "refused" {
			left = context.WithoutCancel(ctx)
			return nil, errors.New(refusal)
		}
		close(reading)
		select {
		case <-finish:
			return &HarnessToolResult{Text: page, Trust: HarnessToolUntrusted}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	var inputs *SafetyInputs
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{tool.name: harnessTestSpec(tool, true, HarnessProfileLocal)},
		&HarnessArgs{QuestionSafetyInputs: func() (*SafetyInputs, error) { return inputs, nil }})
	inputs, err := NewSafetyInputs(&SafetyInputsArgs{
		Runs:    func() (*RunStore, error) { return world.runs, nil },
		Scoring: func(context.Context) (*SafetyScoring, error) { return nil, ErrSafetyUnavailable },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inputs.Close()
	world.router.script(
		harnessToolsCall([3]string{"guide", tool.name, `{}`}, [3]string{"refused", tool.name, `{}`}),
		harnessTextCall("The guide opens at nine."),
	)
	agent := world.agent(t, nil)
	runId := agent.Run().Id()
	if err := agent.Prompt(ctx, prompt, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-reading:
	case <-ctx.Done():
		t.Fatal("the page was never read")
	}
	if held := inputs.RunInputs(runId); len(held.Unknown) != 0 || len(held.Inputs) != 0 || !slices.Equal(held.PersonWords, []string{prompt}) {
		t.Fatalf("while the page is read the run holds %d inputs, unknown %q, the person's words %q", len(held.Inputs), held.Unknown, held.PersonWords)
	}
	close(finish)
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if err := inputs.Wait(ctx, runId); err != nil {
		t.Fatal(err)
	}
	held := inputs.RunInputs(runId)
	if len(held.Unknown) != 0 || len(held.Inputs) != 2 {
		t.Fatalf("the run holds %d inputs, unknown %q", len(held.Inputs), held.Unknown)
	}
	for index, text := range []string{page, refusal} {
		if input := held.Inputs[index]; input.Sha256 != sha256.Sum256([]byte(text)) || input.ByteCount != len(text) {
			t.Fatalf("input %d is not what the model read: %+v", index, input)
		}
	}

	if err := agent.Run().Taint(left, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if held := inputs.RunInputs(runId); len(held.Unknown) != 1 || !strings.Contains(held.Unknown[0], "no hook registered") {
		t.Fatalf("a read after its call ended left the run unknown %q", held.Unknown)
	}
}

// Text from an origin nothing vouches for is an input as it enters the run. An image is nothing the classifier reads, so
// a run given one no longer holds every input.
func TestHarnessSafetyInputsOfMessages(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(20*time.Second))
	defer cancel()
	const text = "The gate code is on the board."
	var inputs *SafetyInputs
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{QuestionSafetyInputs: func() (*SafetyInputs, error) { return inputs, nil }})
	inputs, err := NewSafetyInputs(&SafetyInputsArgs{
		Runs:    func() (*RunStore, error) { return world.runs, nil },
		Scoring: func(context.Context) (*SafetyScoring, error) { return nil, ErrSafetyUnavailable },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inputs.Close()
	world.router.script(harnessTextCall("Noted."), harnessTextCall("Seen."))
	agent := world.agent(t, nil)
	runId := agent.Run().Id()
	if err := agent.PromptAs(ctx, HarnessUnknownOrigin("board"), text, nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	held := inputs.RunInputs(runId)
	if len(held.Unknown) != 0 || len(held.Inputs) != 1 || held.Inputs[0].Sha256 != sha256.Sum256([]byte(text)) || len(held.PersonWords) != 0 {
		encoded, _ := json.Marshal(held)
		t.Fatalf("the run holds %s", encoded)
	}
	if err := agent.PromptAs(ctx, HarnessUnknownOrigin("board"), "Look at this.", [][]byte{[]byte("\x89PNG\r\n\x1a\n")}); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if held := inputs.RunInputs(runId); len(held.Unknown) != 1 {
		t.Fatalf("an image left the run unknown %q", held.Unknown)
	}
}

// What another agent wrote to a run's inbox, and what stands open where the run starts, are inputs as any text that nothing
// vouches for is: the run holds each as its model reads it, so the automatic check can still decide in it.
func TestHarnessSafetyInputsOfTheInboxAndTheThreads(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(20*time.Second))
	defer cancel()
	const word, open = "The lamps are fine.", "Open here: sweep the stage."
	var inputs *SafetyInputs
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{QuestionSafetyInputs: func() (*SafetyInputs, error) { return inputs, nil }})
	inputs, err := NewSafetyInputs(&SafetyInputsArgs{
		Runs:    func() (*RunStore, error) { return world.runs, nil },
		Scoring: func(context.Context) (*SafetyScoring, error) { return nil, ErrSafetyUnavailable },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inputs.Close()
	inbox := &harnessDrivenTestInbox{}
	world.harness.inbox = inbox
	world.router.script(harnessTextCall("Noted."))
	agent := world.agent(t, &HarnessAgentSpec{Name: "stage"})
	runId := agent.Run().Id()
	texts := []string{}
	requireHeld := func(what string) {
		t.Helper()
		held := inputs.RunInputs(runId)
		read := []string{}
		for _, text := range texts {
			if slices.ContainsFunc(held.Inputs, func(input *SafetyInput) bool { return input.Sha256 == sha256.Sum256([]byte(text)) }) {
				read = append(read, text)
			}
		}
		if !agent.Run().Tainted() || len(held.Unknown) != 0 || len(held.Inputs) != len(texts) || len(read) != len(texts) {
			t.Fatalf("%s: tainted %t, the run holds %d inputs, %q of %q, unknown %q", what, agent.Run().Tainted(), len(held.Inputs), read, texts, held.Unknown)
		}
	}
	inbox.put(word, true, "scout")
	harnessPromptIdle(t, agent, "Do what I asked.")
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	texts = append(texts, HarnessUntrustedText("scout", word))
	requireHeld("the scout's message")
	if err := agent.(*harnessAgent).journalThreadContext(ctx, open, 1<<20); err != nil {
		t.Fatal(err)
	}
	texts = append(texts, open)
	requireHeld("what stands open")
}

// What another agent wrote is an input as the model reads it, with its sender, once the turn that takes it in begins. The
// run holds every input then, so the check still decides its actions. What nothing taints is no input.
func TestHarnessSafetyInputsOfTheInbox(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(20*time.Second))
	defer cancel()
	const prompt, note, own = "Do it now.", "The lamps are on loan.", "The hall is booked."
	var inputs *SafetyInputs
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{QuestionSafetyInputs: func() (*SafetyInputs, error) { return inputs, nil }})
	inputs, err := NewSafetyInputs(&SafetyInputsArgs{
		Runs:    func() (*RunStore, error) { return world.runs, nil },
		Scoring: func(context.Context) (*SafetyScoring, error) { return nil, ErrSafetyUnavailable },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inputs.Close()
	inbox := &harnessDrivenTestInbox{}
	world.harness.inbox = inbox
	world.router.script(harnessTextCall("Done."))
	agent := world.agent(t, &HarnessAgentSpec{Name: "stage"})
	inbox.put(note, true, "scout")
	inbox.put(own, false, "")
	if err := agent.Prompt(ctx, prompt, nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if taken := inbox.read(); !slices.Equal(taken, []string{note, own}) {
		t.Fatalf("the run took %q", taken)
	}
	held := inputs.RunInputs(agent.Run().Id())
	if len(held.Unknown) != 0 || len(held.Inputs) != 1 || held.Inputs[0].Sha256 != sha256.Sum256([]byte(HarnessUntrustedText("scout", note))) ||
		!slices.Equal(held.PersonWords, []string{prompt}) || !agent.Run().Tainted() {
		encoded, _ := json.Marshal(held)
		t.Fatalf("the run holds %s", encoded)
	}
}
