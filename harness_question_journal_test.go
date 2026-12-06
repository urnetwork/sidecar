//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHarnessAskPersonDurableWinnerAcrossReopen(t *testing.T) {
	backend, _ := newTestOsBackend(t)
	instance, _, _ := newTestRunStoreOn(t, backend)
	openStore := func() (SidecarStore, error) {
		return instance.Store(&testNetworkId).Directory("harness", "harness")
	}
	openRuns := &harnessStoreOpenRuns{store: openStore}
	tools := testHarnessAskTools()
	var sideEffects atomic.Int64
	tools["write_sibling"] = harnessLoopTool("write_sibling", HarnessToolSequential, HarnessToolTierWrite,
		func(context.Context, []byte) (*HarnessToolResult, error) {
			sideEffects.Add(1)
			return &HarnessToolResult{Text: "wrote", Trust: HarnessToolTrusted}, nil
		})
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{OpenRuns: openRuns})
	agent := world.agent(t, &HarnessAgentSpec{Name: "question-keeper"})
	t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
	world.router.script(harnessToolsCall([3]string{"ask", HarnessToolAskPerson, testHarnessAskArguments},
		[3]string{"sibling", "write_sibling", `{}`}))
	world.journal.gate = func(node *HarnessJournalNode) error {
		if message := node.Entry.Message(); message != nil && message.Role() == HarnessPiRoleToolResult {
			return errors.New("test interruption before the ordinary tool result commits")
		}
		return nil
	}
	log := harnessCollect(t, agent)
	harnessPromptIdle(t, agent, "Prepare the report.")
	events := log.until(t, HarnessEventQuestion)
	request := events[len(events)-1].Question()
	if request == nil {
		t.Fatal("missing question")
	}
	if err := world.harness.AnswerQuestion(NewId(), agent.Run().Id(), &HarnessQuestionResponse{Id: request.Id}); !errors.Is(err, ErrHarnessQuestionNotPending) {
		t.Fatalf("answer from another agent: %v", err)
	}
	if err := world.harness.AnswerQuestion(agent.Id(), NewId(), &HarnessQuestionResponse{Id: request.Id}); !errors.Is(err, ErrHarnessQuestionNotPending) {
		t.Fatalf("answer from another run: %v", err)
	}
	type attempt struct {
		text string
		err  error
	}
	start := make(chan struct{})
	answered := make(chan attempt, 2)
	for _, text := range []string{"  first proposal  ", " second proposal "} {
		go func() {
			<-start
			err := world.harness.AnswerQuestion(agent.Id(), agent.Run().Id(), &HarnessQuestionResponse{Id: request.Id,
				Answers: []HarnessQuestionAnswer{{Question: 0, Other: &text}}})
			answered <- attempt{text: text, err: err}
		}()
	}
	close(start)
	var winner string
	for range 2 {
		a := <-answered
		if a.err == nil && winner == "" {
			winner = a.text
		} else if !errors.Is(a.err, ErrHarnessQuestionNotPending) {
			t.Fatalf("there must be exactly one winner: %+v after %q", a, winner)
		}
	}
	if winner == "" {
		t.Fatal("no durable winner")
	}
	events = log.until(t, HarnessEventQuestionAnswered)
	resolution := events[len(events)-1].QuestionAnswered()
	if resolution == nil || resolution.Source != HarnessQuestionPerson || *resolution.Answers[0].Other != winner {
		t.Fatalf("published answer: %+v, winner %q", resolution, winner)
	}
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if sideEffects.Load() != 0 || len(world.router.made()) != 1 {
		t.Fatal("the interrupted turn continued")
	}
	world.journal.stateLock.Lock()
	world.journal.gate = nil
	world.journal.stateLock.Unlock()

	// The next Harness reads the sealed answer and the assistant call, with
	// neither the former coordinator nor a journaled ordinary tool result.
	newOpenRuns := &harnessStoreOpenRuns{store: openStore}
	restarted, err := NewHarness(&HarnessArgs{
		Router: world.router, Clock: world.clock, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Tools: tools, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
		OpenRuns: newOpenRuns, RunReader: &harnessTestRunReader{journal: world.journal},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	world.router.script(harnessTextCall("Continued with the saved answer."))
	reopened, err := restarted.Reopen(t.Context())
	if len(reopened) != 1 || err != nil || reopened[0].Id() != agent.Id() || reopened[0].Run().Id() != agent.Run().Id() {
		t.Fatalf("reopened: %d, %v", len(reopened), err)
	}
	if len(restarted.PendingQuestions(agent.Id(), agent.Run().Id())) != 0 ||
		!errors.Is(restarted.AnswerQuestion(agent.Id(), agent.Run().Id(), &HarnessQuestionResponse{Id: request.Id}), ErrHarnessQuestionNotPending) {
		t.Fatal("a sealed winner became pending after reopen")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := reopened[0].WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	requests := world.router.made()
	if len(requests) != 2 || sideEffects.Load() != 0 || reopened[0].Run().PromptCount() != 1 {
		t.Fatalf("requests=%d sibling writes=%d prompts=%d", len(requests), sideEffects.Load(), reopened[0].Run().PromptCount())
	}
	if text := testHarnessAskToolText(t, requests[1], "ask"); !strings.Contains(text, `"other":"`+winner+`"`) {
		t.Fatalf("continued with the wrong answer: %s", text)
	}
	if text := testHarnessAskToolText(t, requests[1], "sibling"); !strings.Contains(text, "restarted before the result was recorded") {
		t.Fatalf("sibling recovery: %s", text)
	}
	durable, err := newHarnessQuestionJournal(newOpenRuns).load(agent.Run().Id(), 1)
	if err != nil || len(durable.Records) != 1 || durable.Records[0].Resolution.Id != request.Id ||
		*durable.Records[0].Resolution.Answers[0].Other != winner {
		t.Fatalf("the sealed journal changed the winner: %+v, %v", durable, err)
	}
}
