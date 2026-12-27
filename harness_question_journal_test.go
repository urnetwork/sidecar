//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"google.golang.org/protobuf/proto"
)

func TestHarnessAskPersonDurableWinnerAcrossReopen(t *testing.T) {
	backend, _ := newTestOsBackend(t)
	instance, _, _ := newTestRunStoreOn(t, backend)
	openStore := func() (SidecarStore, error) {
		return instance.Store(&testNetworkId).Directory("harness", "harness")
	}
	openRuns := &harnessStoreOpenRuns{store: openStore}
	tools := testHarnessAskTools()
	var followingWrites atomic.Int64
	tools["write_after_answer"] = harnessLoopTool("write_after_answer", HarnessToolSequential, HarnessToolTierWrite,
		func(context.Context, []byte) (*HarnessToolResult, error) {
			followingWrites.Add(1)
			return &HarnessToolResult{Text: "Wrote the report.", Trust: HarnessToolTrusted}, nil
		})
	liveSafety := newTestSafetyInputs(t, DefaultSafetySettings(), false).inputs
	world := newHarnessAskAndWaitWorld(t, nil, tools, &HarnessArgs{OpenRuns: openRuns, QuestionSafetyInputs: func() (*SafetyInputs, error) {
		return liveSafety, nil
	}})
	agent := world.agent(t, &HarnessAgentSpec{Name: "question-keeper"})
	t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
	world.router.script(harnessToolsCall([3]string{"ask", HarnessToolAskPerson, testHarnessAskArguments},
		[3]string{"following-write", "write_after_answer", `{}`}))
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
	if len(world.router.made()) != 1 || followingWrites.Load() != 0 {
		t.Fatal("the interrupted turn continued")
	}
	if words := liveSafety.RunInputs(agent.Run().Id()).PersonWords; !slices.Equal(words, []string{"Prepare the report.", winner}) {
		t.Fatalf("live person words: %q", words)
	}
	world.journal.stateLock.Lock()
	world.journal.gate = nil
	world.journal.stateLock.Unlock()

	// The next Harness reads the sealed answer and the assistant call, with
	// neither the former coordinator nor a journaled ordinary tool result.
	newOpenRuns := &harnessStoreOpenRuns{store: openStore}
	restoredSafety := newTestSafetyInputs(t, DefaultSafetySettings(), false).inputs
	foreground := &harnessTestForeground{}
	restarted, err := NewHarness(&HarnessArgs{
		Router: world.router, Clock: world.clock, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Tools: tools, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(), Foreground: foreground,
		OpenRuns: newOpenRuns, RunReader: &harnessTestRunReader{journal: world.journal},
		QuestionSafetyInputs: func() (*SafetyInputs, error) { return restoredSafety, nil },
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
	restored := reopened[0].(*harnessAgent)
	if err := restored.WaitForIdle(ctx); err != nil || restored.lastStopReason != HarnessStopBackgrounded ||
		followingWrites.Load() != 0 || len(world.router.made()) != 1 {
		t.Fatalf("backgrounded recovery did not park its batch: %v", err)
	}
	foreground.set(true)
	if err := restored.Resume(ctx); err != nil {
		t.Fatal(err)
	}
	if err := reopened[0].WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	requests := world.router.made()
	if len(requests) != 2 || followingWrites.Load() != 1 || reopened[0].(*harnessAgent).questionPrompt != agent.(*harnessAgent).questionPrompt {
		t.Fatalf("requests=%d, original signed prompt changed: %t", len(requests), reopened[0].(*harnessAgent).questionPrompt != agent.(*harnessAgent).questionPrompt)
	}
	if text := testHarnessAskToolText(t, requests[1], "ask"); !strings.Contains(text, `"other":"`+winner+`"`) {
		t.Fatalf("continued with the wrong answer: %s", text)
	}
	if words := restoredSafety.RunInputs(agent.Run().Id()).PersonWords; !slices.Equal(words, []string{"Prepare the report.", winner}) {
		t.Fatalf("restored person words: %q", words)
	}
	durable, err := newHarnessQuestionJournal(newOpenRuns, DefaultHarnessSettings()).load(agent.Run().Id(), agent.(*harnessAgent).questionPrompt)
	if err != nil || len(durable.Records) != 1 || durable.Records[0].Resolution.Id != request.Id ||
		*durable.Records[0].Resolution.Answers[0].Other != winner {
		t.Fatalf("the sealed journal changed the winner: %+v, %v", durable, err)
	}
}

func TestHarnessAskPersonAbortRecoveredQuestionPreventsSecondReplay(t *testing.T) {
	for _, abortEvent := range []HarnessEventType{"", HarnessEventAgentStart, HarnessEventToolExecutionStart} {
		testHarnessAbortRecoveredQuestion(t, abortEvent, true, false)
	}
	testHarnessAbortRecoveredQuestion(t, HarnessEventToolExecutionStart, false, false)
}

// A restart takes a run with an open question up again. One that was stopped while the app was away stays stopped, also
// after the app was ended and opened again.
func TestHarnessAskPersonAbortPausedRecoveredQuestion(t *testing.T) {
	testHarnessAbortRecoveredQuestionWhilePaused(t, "", true, false, true)
}

func TestHarnessAskPersonAbortDuringRecoveredForegroundCheck(t *testing.T) {
	testHarnessAbortRecoveredQuestion(t, "", true, true)
}

type harnessQuestionForegroundFunc func() bool

func (self harnessQuestionForegroundFunc) Foreground() bool {
	return self()
}

func testHarnessAbortRecoveredQuestion(t *testing.T, abortEvent HarnessEventType, personWon bool, abortDuringForeground bool) {
	t.Helper()
	testHarnessAbortRecoveredQuestionWhilePaused(t, abortEvent, personWon, abortDuringForeground, false)
}

func testHarnessAbortRecoveredQuestionWhilePaused(t *testing.T, abortEvent HarnessEventType, personWon bool, abortDuringForeground bool, abortPaused bool) {
	t.Helper()
	backend, _ := newTestOsBackend(t)
	instance, _, _ := newTestRunStoreOn(t, backend)
	var interrupted atomic.Bool
	newOpenRuns := func() *harnessStoreOpenRuns {
		return &harnessStoreOpenRuns{store: func() (SidecarStore, error) {
			store, err := instance.Store(&testNetworkId).Directory("harness", "harness")
			if err != nil {
				return nil, err
			}
			return &harnessQuestionFailingStore{SidecarStore: store, fail: &interrupted}, nil
		}}
	}
	tools := testHarnessAskTools()
	var writes atomic.Int64
	tools["write_after_recovered_answer"] = harnessLoopTool("write_after_recovered_answer", HarnessToolSequential, HarnessToolTierWrite,
		func(context.Context, []byte) (*HarnessToolResult, error) {
			writes.Add(1)
			return &HarnessToolResult{Text: "Wrote.", Trust: HarnessToolTrusted}, nil
		})
	world := newHarnessAskAndWaitWorld(t, nil, tools, &HarnessArgs{OpenRuns: newOpenRuns()})
	agent := world.agent(t, nil).(*harnessAgent)
	runId := agent.run.Id()
	t.Cleanup(world.harness.UiBroker().AttachPerson(runId))
	world.journal.gate = func(node *HarnessJournalNode) error {
		if interrupted.Load() && harnessQuestionStoppedEntry(node.Entry) {
			return errors.New("the stop note could not be recorded before the interruption")
		}
		if message := node.Entry.Message(); message != nil && message.Role() == HarnessPiRoleToolResult {
			return errors.New("interrupted before recording the answer as a tool result")
		}
		return nil
	}
	log := harnessCollect(t, agent)
	const askId = "interrupt-recovered-ask"
	world.router.script(harnessToolsCall([3]string{askId, HarnessToolAskPerson, testHarnessAskArguments},
		[3]string{"waiting-write", "write_after_recovered_answer", `{}`}))
	harnessPromptIdle(t, agent, "Prepare the report.")
	events := log.until(t, HarnessEventQuestion)
	request := events[len(events)-1].Question()
	if request == nil {
		t.Fatal("missing original question")
	}
	if personWon {
		if err := world.harness.AnswerQuestion(agent.id, runId, &HarnessQuestionResponse{Id: request.Id,
			Answers: []HarnessQuestionAnswer{{Question: 0, Choices: []int{1}}}}); err != nil {
			t.Fatal(err)
		}
	} else {
		// Terminate the original turn while neither stop can persist. The
		// open registry and original pending question survive the interruption.
		interrupted.Store(true)
		agent.lifeCancel()
	}
	log.until(t, HarnessEventAgentSettled)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	interrupted.Store(false)
	world.journal.stateLock.Lock()
	world.journal.gate = nil
	world.journal.stateLock.Unlock()
	reader := &harnessTestRunReader{journal: world.journal}
	newHost := func(observer func(Id, *HarnessEvent), foreground HarnessForeground) *Harness {
		settings := DefaultHarnessSettings()
		settings.AgentConcurrentCount = 1
		harness, err := NewHarness(&HarnessArgs{Settings: settings, Router: world.router, Clock: world.clock, Journal: world.journal,
			Skill: world.skill, Runs: world.runs, Tools: tools, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
			OpenRuns: newOpenRuns(), RunReader: reader, Observer: observer, Foreground: foreground})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(harness.Close)
		return harness
	}
	var firstRecovery *Harness
	var stopped atomic.Bool
	var foreground HarnessForeground
	foregroundEntered := make(chan struct{})
	foregroundReleased := make(chan struct{})
	releaseForeground := sync.OnceFunc(func() { close(foregroundReleased) })
	defer releaseForeground()
	if abortDuringForeground {
		enterForeground := sync.OnceFunc(func() { close(foregroundEntered) })
		foreground = harnessQuestionForegroundFunc(func() bool {
			enterForeground()
			<-foregroundReleased
			return false
		})
	}
	if abortPaused {
		foreground = &harnessTestForeground{}
	}
	firstRecovery = newHost(func(agentId Id, event *HarnessEvent) {
		if event.Type != abortEvent || abortEvent == HarnessEventToolExecutionStart && event.fields.str("toolCallId") != askId {
			return
		}
		if recovering, ok := firstRecovery.agentOf(agentId); ok {
			stopped.Store(true)
			recovering.Abort()
		}
	}, foreground)
	if abortEvent == "" && !abortDuringForeground && !abortPaused {
		firstRecovery.workSlots <- struct{}{}
		defer func() { <-firstRecovery.workSlots }()
	}
	reopened, err := firstRecovery.Reopen(ctx)
	if len(reopened) != 1 || err != nil {
		t.Fatalf("first reopen during %q: %d, %v", abortEvent, len(reopened), err)
	}
	if abortDuringForeground {
		select {
		case <-foregroundEntered:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if abortPaused {
		paused := reopened[0].(*harnessAgent)
		if err := paused.WaitForIdle(ctx); err != nil || paused.lastStopReason != HarnessStopBackgrounded {
			t.Fatalf("the recovered run did not pause: %s, %v", paused.lastStopReason, err)
		}
	}
	if abortEvent == "" {
		stopped.Store(true)
		reopened[0].Abort()
	}
	releaseForeground()
	recovering := reopened[0].(*harnessAgent)
	if err := recovering.WaitForIdle(ctx); err != nil || !stopped.Load() || recovering.lastStopReason != HarnessStopAborted || recovering.paused != nil {
		t.Fatalf("first replay during %q did not abort: %v", abortEvent, err)
	}
	// Leave a model response available so a replay regression can run through a write.
	world.router.script(harnessTextCall("An unexpected second replay."))
	secondRecovery := newHost(nil, nil)
	reopened, err = secondRecovery.Reopen(ctx)
	if len(reopened) != 1 || err != nil {
		t.Fatalf("second reopen during %q: %d, %v", abortEvent, len(reopened), err)
	}
	if err := reopened[0].WaitForIdle(ctx); err != nil || writes.Load() != 0 || len(world.router.made()) != 1 ||
		len(secondRecovery.PendingQuestions(agent.id, runId)) != 0 {
		t.Fatalf("second reopen after %q replayed the question or its sibling: %v, %d writes", abortEvent, err, writes.Load())
	}
	nodes, err := reader.Nodes(ctx, runId)
	if err != nil || personWon && !slices.ContainsFunc(nodes, func(node *HarnessJournalNode) bool { return harnessQuestionStoppedEntry(node.Entry) }) ||
		slices.ContainsFunc(nodes, func(node *HarnessJournalNode) bool {
			message := node.Entry.Message()
			return message != nil && message.Role() == HarnessPiRoleToolResult
		}) {
		t.Fatalf("abort during %q lost the stop or persisted an ordinary result: %v", abortEvent, err)
	}
	document, err := secondRecovery.questions.journal.load(runId, agent.questionPrompt)
	wantSource := HarnessQuestionCanceled
	if personWon {
		wantSource = HarnessQuestionPerson
	}
	if err != nil || len(document.Records) != 1 || document.Records[0].Resolution == nil || document.Records[0].Resolution.Source != wantSource ||
		document.Records[0].Resolution.Id != request.Id {
		t.Fatalf("abort during %q did not durably retain %s: %v", abortEvent, wantSource, err)
	}
}

type harnessQuestionFailingStore struct {
	SidecarStore
	fail    *atomic.Bool
	attempt chan struct{}
}

func (self *harnessQuestionFailingStore) Directory(name, class string) (SidecarStore, error) {
	store, err := self.SidecarStore.Directory(name, class)
	if err != nil || name != "questions" {
		return store, err
	}
	return &harnessQuestionFailingStore{SidecarStore: store, fail: self.fail, attempt: self.attempt}, nil
}

func (self *harnessQuestionFailingStore) Create(name string) (SidecarStoreWriter, error) {
	writer, err := self.SidecarStore.Create(name)
	if err != nil {
		return nil, err
	}
	return &harnessQuestionFailingWriter{SidecarStoreWriter: writer, fail: self.fail, attempt: self.attempt}, nil
}

// Fails the seal of a question alone. The rest is written, as the folder that a reopened run goes on in.
type harnessQuestionSealStore struct {
	SidecarStore
	questions *harnessQuestionFailingStore
}

func (self *harnessQuestionSealStore) Directory(name, class string) (SidecarStore, error) {
	if name == "questions" {
		return self.questions.Directory(name, class)
	}
	return self.SidecarStore.Directory(name, class)
}

type harnessQuestionFailingWriter struct {
	SidecarStoreWriter
	fail    *atomic.Bool
	attempt chan struct{}
}

func (self *harnessQuestionFailingWriter) Commit() error {
	if !self.fail.Load() {
		return self.SidecarStoreWriter.Commit()
	}
	select {
	case self.attempt <- struct{}{}:
	default:
	}
	return ErrSidecarStoreFailed
}

func TestHarnessAskPersonFailedTimeoutCommitLeavesDurableWait(t *testing.T) {
	backend, _ := newTestOsBackend(t)
	instance, _, _ := newTestRunStoreOn(t, backend)
	var fail atomic.Bool
	t.Cleanup(func() { fail.Store(false) })
	attempt := make(chan struct{}, 1)
	openRunStore := func() (SidecarStore, error) {
		store, err := instance.Store(&testNetworkId).Directory("harness", "harness")
		if err != nil {
			return nil, err
		}
		return &harnessQuestionFailingStore{SidecarStore: store, fail: &fail, attempt: attempt}, nil
	}
	settings := DefaultHarnessSettings()
	settings.QuestionTimeout = time.Second
	openRuns := &harnessStoreOpenRuns{store: openRunStore}
	tools := testHarnessAskTools()
	var siblingCalls atomic.Int64
	tools["write_sibling"] = harnessLoopTool("write_sibling", HarnessToolSequential, HarnessToolTierWrite,
		func(context.Context, []byte) (*HarnessToolResult, error) {
			siblingCalls.Add(1)
			return &HarnessToolResult{Text: "Wrote the report.", Trust: HarnessToolTrusted}, nil
		})
	world := newHarnessAskAndWaitWorld(t, nil, tools, &HarnessArgs{Settings: settings, OpenRuns: openRuns})
	agent := world.agent(t, nil)
	t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"persist-timeout", HarnessToolAskPerson, testHarnessAskArguments},
		[3]string{"later-write", "write_sibling", `{}`}), harnessTextCall("Continued."))
	harnessPromptIdle(t, agent, "Prepare the report.")
	log.until(t, HarnessEventQuestion)
	fail.Store(true)
	world.clock.Advance(settings.QuestionTimeout)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	select {
	case <-attempt:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := world.clock.AwaitTimers(ctx, 2); err != nil {
		t.Fatal(err)
	}
	prompt := agent.(*harnessAgent).questionPrompt
	durable, err := newHarnessQuestionJournal(openRuns, settings).load(agent.Run().Id(), prompt)
	if err != nil || len(durable.Records) != 1 || durable.Records[0].Resolution != nil ||
		len(world.harness.PendingQuestions(agent.Id(), agent.Run().Id())) != 1 || len(world.router.made()) != 1 {
		t.Fatalf("failed timeout write settled the wait: %+v, %v", durable, err)
	}
	nodes, err := (&harnessTestRunReader{journal: world.journal}).Nodes(ctx, agent.Run().Id())
	if err != nil || slices.ContainsFunc(nodes, func(node *HarnessJournalNode) bool {
		message := node.Entry.Message()
		return message != nil && message.Role() == HarnessPiRoleToolResult
	}) {
		t.Fatalf("the ordinary result was written before the answer: %v", err)
	}
	probe := &harnessAgent{id: agent.Id(), run: agent.Run(), toolSet: agent.(*harnessAgent).toolSet}
	if err := world.harness.questions.restore(ctx, probe, nodes, nodes); err != nil || probe.paused == nil ||
		len(probe.paused.remaining) != 2 || probe.paused.remaining[1].Id != "later-write" || siblingCalls.Load() != 0 {
		t.Fatalf("an unentered sibling was lost during pending recovery: %v", err)
	}
	fail.Store(false)
	world.clock.Advance(max(settings.RetryBase, time.Second))
	events := log.until(t, HarnessEventQuestionAnswered)
	if answer := events[len(events)-1].QuestionAnswered(); answer == nil || answer.Source != HarnessQuestionTimeout {
		t.Fatalf("retried timeout: %+v", answer)
	}
	log.until(t, HarnessEventAgentSettled)
	if siblingCalls.Load() != 1 {
		t.Fatalf("following write ran %d times", siblingCalls.Load())
	}
}

// Public reopen recovers ordinary Ask history and refuses null assistant blocks.
func TestHarnessAskPersonRestoreChecksArchivedBlocks(t *testing.T) {
	for _, fixture := range []struct {
		name      string
		malformed bool
	}{
		{name: "ordinary"},
		{name: "malformed", malformed: true},
	} {
		func() {
			// a failure names its fixture: Fatal ends the loop through this deferral
			defer func() {
				if t.Failed() {
					t.Logf("fixture %s", fixture.name)
				}
			}()
			instance, _, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
			openStore := func() (SidecarStore, error) {
				return instance.Store(&testNetworkId).Directory("harness", "harness")
			}
			openRuns := &harnessStoreOpenRuns{store: openStore}
			tools := testHarnessAskTools()
			world := newHarnessAskAndWaitWorld(t, nil, tools, &HarnessArgs{OpenRuns: openRuns})
			agent := world.agent(t, nil).(*harnessAgent)
			runId := agent.run.Id()
			now := world.clock.Now()
			const bashOutput = "report prepared\n"
			opaqueContent := json.RawMessage(`[null]`)
			bash := &HarnessPiMessage{}
			bash.object.set("role", HarnessPiRoleBashExecution)
			bash.object.set("command", "printf 'report prepared\\n'")
			bash.object.set("output", bashOutput)
			bash.object.setRaw("content", opaqueContent)
			bash.object.set("timestamp", now.UnixMilli())
			bashEntry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), agent.systemNodeId, now, bash)
			prompt := NewHarnessPiUserMessage("Prepare the report.", nil, now.UnixMilli())
			prompt.object.set(harnessQuestionStartsPrompt, true)
			promptEntry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), bashEntry.Id(), now, prompt)
			const callId = "archived-ask"
			call := &HarnessPiToolCall{Id: callId, Name: HarnessToolAskPerson, Arguments: []byte(testHarnessAskArguments)}
			blocks := []*HarnessPiBlock{NewHarnessPiToolCallBlock(call)}
			if fixture.malformed {
				blocks = append(blocks, nil)
			}
			assistant := NewHarnessPiAssistantMessage(&HarnessPiAssistant{
				Content: blocks, Model: harnessTestModel, StopReason: HarnessPiStopToolUse, TimestampMs: now.UnixMilli(),
			})
			assistant.object.set(harnessQuestionPromptIdMember, promptEntry.Id())
			assistantEntry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), promptEntry.Id(), now, assistant)
			for _, entry := range []*HarnessPiEntry{bashEntry, promptEntry, assistantEntry} {
				if err := world.journal.Journal(t.Context(), &HarnessJournalNode{RunId: runId, AgentId: agent.id, Entry: entry}); err != nil {
					t.Fatal(err)
				}
			}
			position := harnessQuestionPromptPosition{Entry: world.journal.questionEntryIdentity(t.Context(), runId, promptEntry.Id()), Order: 1}
			turn := world.journal.questionEntryIdentity(t.Context(), runId, assistantEntry.Id())
			if !position.Entry.valid() || !turn.valid() {
				t.Fatal("the test journal did not establish the prompt and assistant identities")
			}
			questions, err := decodeHarnessQuestions(call.Arguments)
			if err != nil {
				t.Fatal(err)
			}
			request := HarnessQuestionRequest{
				Id: NewId(), AgentId: agent.id, RunId: runId, Questions: questions, AskedAt: now, Attended: true,
			}
			broker := world.harness.questions
			document := &harnessQuestionPrompt{Version: harnessQuestionJournalVersion, Prompt: position,
				Records: []harnessQuestionRecord{{Turn: turn, TurnCount: 1, CallId: callId, Request: request}},
			}
			if err := broker.journal.save(runId, document); err != nil {
				t.Fatal(err)
			}
			reader := &harnessTestRunReader{journal: world.journal}
			if fixture.malformed {
				nodes, err := reader.Nodes(t.Context(), runId)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := agent.run.replayWork(t.Context(), nodes, 0, world.harness.workSettings()); !errors.Is(err, ErrHarnessWorkHistory) {
					t.Fatalf("Work replay of malformed history gave %v", err)
				}
				probe := &harnessAgent{id: agent.id, run: agent.run, toolSet: agent.toolSet}
				if err := broker.restore(t.Context(), probe, nodes, nodes); !errors.Is(err, ErrHarnessQuestionInvalid) || probe.paused != nil {
					t.Fatalf("the Ask broker accepted malformed history: %v", err)
				}
			}
			restarted, err := NewHarness(&HarnessArgs{
				Router: world.router, Clock: world.clock, Journal: world.journal, Skill: world.skill, Runs: world.runs,
				Tools: tools, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(), Foreground: &harnessTestForeground{},
				OpenRuns: &harnessStoreOpenRuns{store: openStore}, RunReader: reader,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(restarted.Close)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			reopened, err := restarted.Reopen(ctx)
			if fixture.malformed {
				if !errors.Is(err, ErrHarnessReopenUnread) || len(reopened) != 0 {
					t.Fatalf("malformed history reopened %d runs: %v", len(reopened), err)
				}
				held, err := openRuns.List()
				if err != nil || len(held) != 1 || held[0].RunId != runId || len(world.router.made()) != 0 {
					t.Fatalf("refused history changed the saved run or dispatched inference: %v", err)
				}
				return
			}
			if err != nil || len(reopened) != 1 || reopened[0].Run().Id() != runId {
				t.Fatalf("valid history reopened %d runs: %v", len(reopened), err)
			}
			restored := reopened[0].(*harnessAgent)
			if err := restored.WaitForIdle(ctx); err != nil || len(world.router.made()) != 0 {
				t.Fatalf("the backgrounded run did not settle without inference: %v", err)
			}
			if !slices.ContainsFunc(restored.contextNodes, func(node *harnessContextNode) bool {
				message := node.entry.Message()
				return node.entry.Id() == bashEntry.Id() && message != nil && message.Role() == HarnessPiRoleBashExecution &&
					message.Text() == bashOutput && bytes.Equal(message.Field("content"), opaqueContent)
			}) {
				t.Fatal("reopen lost the archived Bash output or opaque content")
			}
			if restored.paused == nil || restored.paused.recoveredQuestion == nil || restored.paused.recoveredQuestion.Request.Id != request.Id ||
				len(restored.paused.remaining) != 1 || restored.paused.remaining[0].Id != callId {
				t.Fatal("ordinary history did not restore the original pending question")
			}
		}()
	}
}

// The native history reader restores held text and checks content used as Pi blocks.
func TestHarnessAskPersonReopenChecksNativeParts(t *testing.T) {
	for _, fixture := range []struct {
		name      string
		role      HarnessPiRole
		partField string
		malformed bool
	}{
		{name: "held", role: HarnessPiRoleAssistant},
		{name: "malformed", role: HarnessPiRoleAssistant, malformed: true},
		{name: "malformed_user", role: HarnessPiRoleUser, malformed: true},
		{name: "malformed_tool_result", role: HarnessPiRoleToolResult, malformed: true},
		{name: "opaque_bash", role: HarnessPiRoleBashExecution, partField: "output"},
		{name: "opaque_system", role: HarnessPiRoleSystem, partField: "metadataText"},
		{name: "opaque_branch_summary", role: HarnessPiRoleBranchSummary, partField: "summary"},
		{name: "opaque_compaction_summary", role: HarnessPiRoleCompactionSummary, partField: "summary"},
		{name: "opaque_custom", role: HarnessPiRoleCustom, partField: "details"},
		{name: "opaque_future_role", role: "futureNotice", partField: "metadataText"},
	} {
		func() {
			// a failure names its fixture: Fatal ends the loop through this deferral
			defer func() {
				if t.Failed() {
					t.Logf("fixture %s", fixture.name)
				}
			}()
			runId, writerId, nodeId := NewId(), NewId(), NewId()
			now := time.UnixMilli(1)
			content := []byte("Restored record text.")
			digest := sha256.Sum256(content)
			pointer := "/message/content/0/text"
			if fixture.partField != "" {
				pointer = "/message/" + fixture.partField
			}
			part := &protocol.SessionPart{
				Pointer: pointer, Sha256: digest[:], Size: uint64(len(content)),
				BlobEntryIds: [][]byte{NewId().Bytes(), NewId().Bytes()},
			}
			reference, err := sessionPartRefText(part)
			if err != nil {
				t.Fatal(err)
			}
			opaqueContent := json.RawMessage(`[null]`)
			archived := &HarnessPiMessage{}
			archived.object.set("role", fixture.role)
			archived.object.set("timestamp", now.UnixMilli())
			if fixture.partField != "" {
				archived.object.setRaw("content", opaqueContent)
				archived.object.setRaw(fixture.partField, reference)
			} else {
				text := NewHarnessPiTextBlock("")
				text.object.setRaw("text", reference)
				blocks := []*HarnessPiBlock{text}
				if fixture.role == HarnessPiRoleAssistant {
					blocks = append(blocks, NewHarnessPiToolCallBlock(&HarnessPiToolCall{
						Id: "work", Name: AgentToolWorkPlan, Arguments: []byte("{}"),
					}))
					archived.object.set("stopReason", HarnessPiStopToolUse)
				}
				if fixture.malformed {
					blocks = append(blocks, nil)
				}
				archived.object.set("content", blocks)
			}
			entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", now, archived)
			item, err := entry.Json()
			if err != nil {
				t.Fatal(err)
			}
			item, err = CanonicalJson(item)
			if err != nil {
				t.Fatal(err)
			}
			itemHash := sessionItemSha256(item)
			chain := sessionChainSha256(nil, itemHash[:])
			body := &protocol.SessionEntryBody{
				NodeId: nodeId.Bytes(), Type: uint32(SessionNodeMessage), Item: item, ItemSha256: itemHash[:],
				ChainSha256: chain[:], Parts: []*protocol.SessionPart{part},
			}
			view := &SessionRunView{RunId: runId, Nodes: []*SessionReadNode{{
				EntryId: NewId(), WriterSidecarId: writerId, Seq: 1, State: RecordEntryLive, Source: RecordSourceObserved,
				Body: body, PartBytes: map[string][]byte{part.GetPointer(): content},
			}}}
			nodes, err := harnessNodesFromSessionView(view, writerId)
			if fixture.malformed {
				if !errors.Is(err, ErrHarnessReopenUnread) || len(nodes) != 0 {
					t.Fatalf("malformed multipart history read %d nodes: %v", len(nodes), err)
				}
				return
			}
			if err != nil || len(nodes) != 1 || nodes[0].recorded == nil {
				t.Fatalf("the held entry lost its archive: %v", err)
			}
			message := nodes[0].Entry.Message()
			if message == nil || message.Role() != fixture.role {
				t.Fatalf("the restored entry lost its %q message", fixture.role)
			}
			if fixture.partField != "" {
				if nodes[0].recorded.workEntry != nil || message.object.str(fixture.partField) != string(content) ||
					!bytes.Equal(message.Field("content"), opaqueContent) {
					t.Fatal("the restored message lost its held text or opaque content")
				}
				return
			}
			if nodes[0].recorded.workEntry != body || message.Text() != string(content) {
				t.Fatal("the restored Work entry lost its held text")
			}
		}()
	}
}

func TestHarnessAskPersonRecoveryRejectsMismatchedOrDuplicateResults(t *testing.T) {
	world := newHarnessAskAndWaitWorld(t, nil, testHarnessAskTools(), nil)
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"mismatch", HarnessToolAskPerson, testHarnessAskArguments}), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "Prepare the report.")
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	broker := world.harness.questions
	prompt, err := broker.journal.load(agent.run.Id(), agent.questionPrompt)
	if err != nil || len(prompt.Records) != 1 {
		t.Fatalf("sealed question: %+v, %v", prompt, err)
	}
	var batch, result *HarnessJournalNode
	nodes, err := (&harnessTestRunReader{journal: world.journal}).Nodes(t.Context(), agent.run.Id())
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range nodes {
		if node.Entry.Id() == prompt.Records[0].Turn.Key {
			batch = node
		}
		if message := node.Entry.Message(); message != nil && message.Role() == HarnessPiRoleToolResult && message.ToolCallId() == "mismatch" {
			result = node
		}
	}
	if batch == nil || result == nil {
		t.Fatal("original call or result missing")
	}
	tail := map[string]*HarnessJournalNode{batch.Entry.Id(): batch, result.Entry.Id(): result}
	forged := result.Entry.Message()
	forged.object.set("details", &HarnessQuestionResolution{Id: NewId()})
	if err := broker.resumeQuestionBatch(t.Context(), agent, prompt, batch, batch.Entry.Message(), []*HarnessPiMessage{forged}, tail, result, nodes); !errors.Is(err, ErrHarnessQuestionInvalid) {
		t.Fatalf("a result with the right call id and a wrong answer was accepted: %v", err)
	}
	malformed := result.Entry.Message()
	malformed.object.set("content", []*HarnessPiBlock{nil})
	if err := broker.resumeQuestionBatch(t.Context(), agent, prompt, batch, batch.Entry.Message(), []*HarnessPiMessage{malformed}, tail, result, nodes); !errors.Is(err, ErrHarnessQuestionInvalid) {
		t.Fatalf("a result with a malformed block was accepted: %v", err)
	}
	duplicate := append(slices.Clone(nodes), result)
	if err := broker.resumeQuestionBatch(t.Context(), agent, prompt, batch, batch.Entry.Message(), []*HarnessPiMessage{result.Entry.Message()}, tail, result, duplicate); !errors.Is(err, ErrHarnessQuestionInvalid) {
		t.Fatalf("a duplicated result was accepted: %v", err)
	}
}

func TestHarnessAskPersonRecoveryIgnoresInvalidStopNotes(t *testing.T) {
	world := newHarnessAskAndWaitWorld(t, nil, testHarnessAskTools(), nil)
	agent := world.agent(t, nil).(*harnessAgent)
	runId := agent.run.Id()
	t.Cleanup(world.harness.UiBroker().AttachPerson(runId))
	world.router.script(harnessToolsCall([3]string{"stop-note-binding", HarnessToolAskPerson, testHarnessAskArguments}),
		harnessTextCall("Continued."))
	log := harnessCollect(t, agent)
	harnessPromptIdle(t, agent, "Prepare the report.")
	events := log.until(t, HarnessEventQuestion)
	request := events[len(events)-1].Question()
	if request == nil {
		t.Fatal("missing question")
	}
	broker := world.harness.questions
	document, err := broker.journal.load(runId, agent.questionPrompt)
	if err != nil || len(document.Records) != 1 {
		t.Fatalf("sealed question: %+v, %v", document, err)
	}
	turn := document.Records[0].Turn
	path, err := world.journal.questionPath(runId, turn.Key)
	if err != nil {
		t.Fatal(err)
	}
	genuine := harnessQuestionStopWitness{RunId: runId, AgentId: agent.id, Question: request.Id, Prompt: document.Prompt.Entry, Turn: turn}
	proof := harnessQuestionStopProof{witness: genuine, parents: map[string]harnessQuestionEntryIdentity{turn.Key: turn}}
	key := harnessQuestionStopKey(request.Id, 0)
	makeEntry := func(key string, witness harnessQuestionStopWitness) *HarnessPiEntry {
		data, err := json.Marshal(witness)
		if err != nil {
			t.Fatal(err)
		}
		return NewHarnessPiCustomEntry(key, turn.Key, world.clock.Now(), harnessQuestionStopType, data)
	}
	witnessBody := func(entry *HarnessPiEntry) *protocol.SessionEntryBody {
		encoded, err := entry.Json()
		if err != nil {
			t.Fatal(err)
		}
		item := sessionItemSha256(encoded)
		chain := sessionChainSha256(turn.ChainSha256[:], item[:])
		id := NewId()
		return &protocol.SessionEntryBody{NodeId: id[:], ParentNodeId: turn.NodeId[:], Type: uint32(SessionNodeCustom),
			ItemSha256: item[:], ChainSha256: chain[:], Item: encoded}
	}
	valid := makeEntry(key, genuine)
	if !proof.matchesBody(valid, witnessBody(valid)) {
		t.Fatal("a correctly scoped note did not match")
	}
	wrongPrompt, wrongTurn, wrongRun, wrongAgent, wrongQuestion := genuine, genuine, genuine, genuine, genuine
	wrongPrompt.Prompt.NodeId, wrongTurn.Turn.NodeId = NewId(), NewId()
	wrongRun.RunId, wrongAgent.AgentId, wrongQuestion.Question = NewId(), NewId(), NewId()
	for name, candidate := range map[string]*HarnessPiEntry{
		"prompt":   makeEntry(key, wrongPrompt),
		"turn":     makeEntry(key, wrongTurn),
		"run":      makeEntry(key, wrongRun),
		"agent":    makeEntry(key, wrongAgent),
		"question": makeEntry(key, wrongQuestion),
		"key":      makeEntry(NewHarnessPiEntryId(), genuine),
		"hook":     SessionHarnessEntryWithTrust(valid, true, "test-hook"),
	} {
		if proof.matchesBody(candidate, witnessBody(candidate)) {
			t.Errorf("the %s note passed the signed scope check", name)
		}
	}
	wrongParent := witnessBody(valid)
	parentId := NewId()
	wrongParent.ParentNodeId = parentId[:]
	if proof.matchesBody(valid, wrongParent) {
		t.Fatal("a note with another signed parent passed")
	}
	wrongItem := witnessBody(valid)
	wrongItem.Item = append(bytes.Clone(wrongItem.Item), ' ')
	if proof.matchesBody(valid, wrongItem) {
		t.Fatal("a note with altered item bytes passed")
	}
	malformed := &HarnessJournalNode{RunId: runId, AgentId: agent.id, Entry: makeEntry(key, wrongPrompt)}
	if err := world.journal.Journal(t.Context(), malformed); err != nil {
		t.Fatal(err)
	}
	hook := &HarnessJournalNode{RunId: runId, AgentId: agent.id, untrustedAccounting: true,
		Entry: NewHarnessPiMessageEntry(NewHarnessPiEntryId(), turn.Key, world.clock.Now(),
			NewHarnessPiAssistantMessage(&HarnessPiAssistant{StopReason: HarnessPiStopAborted}))}
	if err := world.journal.Journal(t.Context(), hook); err != nil {
		t.Fatal(err)
	}
	probe := &harnessAgent{id: agent.id, run: agent.run, toolSet: agent.toolSet}
	if err := broker.restore(t.Context(), probe, path, append(slices.Clone(path), malformed, hook)); err != nil || probe.paused == nil ||
		len(probe.paused.remaining) != 1 || probe.paused.remaining[0].Id != "stop-note-binding" {
		t.Fatalf("the malformed note or unchecked assistant abort suppressed the pending question: %v", err)
	}
	personAnswer := &HarnessQuestionResponse{Id: request.Id, Answers: []HarnessQuestionAnswer{{Question: 0, Choices: []int{0}}}}
	if err := world.harness.AnswerQuestion(agent.id, runId, personAnswer); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
}

func TestHarnessAskPersonReopenDoesNotContinueACompletedOrLaterPrompt(t *testing.T) {
	backend, _ := newTestOsBackend(t)
	instance, _, _ := newTestRunStoreOn(t, backend)
	openRuns := &harnessStoreOpenRuns{store: func() (SidecarStore, error) {
		return instance.Store(&testNetworkId).Directory("harness", "harness")
	}}
	tools := testHarnessAskTools()
	world := newHarnessAskAndWaitWorld(t, nil, tools, &HarnessArgs{OpenRuns: openRuns})
	first := world.agent(t, &HarnessAgentSpec{Name: "failed-next-call"})
	second := world.agent(t, &HarnessAgentSpec{Name: "later-prompt"})
	for _, agent := range []HarnessAgent{first, second} {
		log := harnessCollect(t, agent)
		world.router.script(harnessToolsCall([3]string{"earlier-question", HarnessToolAskPerson, testHarnessAskArguments}),
			&harnessScriptedCall{events: []*InferEvent{{Kind: InferEventStart}, {Kind: InferEventError,
				Error: &InferError{Code: InferErrorModelRefused, Message: "no further work was admitted"}}}})
		harnessPromptIdle(t, agent, "First prompt.")
		log.until(t, HarnessEventAgentSettled)
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	world.router.script(harnessTextCall("A later prompt that has no questions."))
	harnessPromptIdle(t, second, "Later prompt.")
	if err := second.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	before := len(world.router.made())
	restarted, err := NewHarness(&HarnessArgs{
		Router: world.router, Clock: world.clock, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Tools: tools, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
		OpenRuns: openRuns, RunReader: &harnessTestRunReader{journal: world.journal},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	reopened, err := restarted.Reopen(t.Context())
	if len(reopened) != 2 || err != nil || len(world.router.made()) != before {
		t.Fatalf("reopen after terminal attempts: %d, %v", len(reopened), err)
	}
	for _, agent := range reopened {
		if agent.Running() {
			t.Fatal("reopen started a settled turn")
		}
		if agent.Id() == second.Id() && agent.(*harnessAgent).questionPrompt != second.(*harnessAgent).questionPrompt {
			t.Fatal("the recovered prompt reverted to the last one that asked a question")
		}
	}
}

func TestHarnessAskPersonNativeUnsealedAndPendingEntries(t *testing.T) {
	instance, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	localStore := instance.Store(&testNetworkId)
	recordStore, err := localStore.Directory(recordComponentName, recordComponentName)
	if err != nil {
		t.Fatal(err)
	}
	sessionStore, err := localStore.Directory(sessionComponentName, sessionComponentName)
	if err != nil {
		t.Fatal(err)
	}
	ingest := DefaultSidecarSettings().Ingest
	spool, err := NewSpool(localStore, ingest)
	if err != nil {
		t.Fatal(err)
	}
	clock := newHarnessTestClock()
	var locked atomic.Bool
	record := newTestRecordBodyWorld().recordWith(t, recordStore, func(args *SidecarRecordArgs) {
		args.Clock, args.Runs, args.Spool = clock, sessionGatewayRunStore{runs: runs}, spool
		sign := args.Sign
		args.Sign = func(purpose string, kind bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
			if locked.Load() {
				return nil, ErrSidecarStoreLocked
			}
			return sign(purpose, kind, body, agentId)
		}
	})
	sessions, err := NewSessionJournal(&SessionJournalArgs{Record: record, Store: sessionStore,
		Redactor: spool.Redactor(), Clock: clock, Ingest: ingest})
	if err != nil {
		t.Fatal(err)
	}
	journal := newHarnessSessionJournal(func() (harnessSessionStore, error) { return sessions, nil })
	runId, agentId := NewId(), NewId()
	if err := runs.Create(t.Context(), &RunFile{RunId: runId, Harness: HarnessRunHarnessName}); err != nil {
		t.Fatal(err)
	}
	promptKey, assistantKey := NewHarnessPiEntryId(), NewHarnessPiEntryId()
	now := clock.Now()
	prompt := &HarnessJournalNode{RunId: runId, AgentId: agentId, Entry: NewHarnessPiMessageEntry(promptKey, "", now,
		NewHarnessPiUserMessage("The original question prompt.", nil, now.UnixMilli()))}
	if err := journal.Journal(t.Context(), prompt); err != nil {
		t.Fatal(err)
	}
	sealed := journal.runs[runId].keyNodes[promptKey].journaled
	if !harnessSealedSessionEntry(sealed.Entry) || !journal.questionEntryIdentity(t.Context(), runId, promptKey).valid() {
		t.Fatal("the live writer did not sign the prompt fixture")
	}
	locked.Store(true)
	assistant := &HarnessJournalNode{RunId: runId, AgentId: agentId, Entry: NewHarnessPiMessageEntry(assistantKey, promptKey, now,
		NewHarnessPiAssistantMessage(&HarnessPiAssistant{Content: []*HarnessPiBlock{NewHarnessPiToolCallBlock(&HarnessPiToolCall{
			Id: "spooled-ask", Name: HarnessToolAskPerson, Arguments: []byte(testHarnessAskArguments),
		})}, StopReason: HarnessPiStopToolUse, TimestampMs: now.UnixMilli()}))}
	if err := journal.Journal(t.Context(), assistant); err != nil {
		t.Fatal(err)
	}
	spooled := journal.runs[runId].keyNodes[assistantKey].journaled
	if spooled.Entry != nil || journal.questionEntryIdentity(t.Context(), runId, assistantKey).valid() {
		t.Fatal("an unsealed native entry authorized the question")
	}
	prompt.recordSequence = sealed.Entry.Seq
	prompt.recorded = &sessionRecordedNode{NodeId: sealed.NodeId, ItemSha256: sealed.ItemSha256, ChainSha256: sealed.ChainSha256}
	if clear, _ := journal.questionContinuationClear(t.Context(), prompt, nil); clear {
		t.Fatal("unsealed spool was taken as absence of later work")
	}
	locked.Store(false)
	if err := record.DrainSpool(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !journal.questionEntryIdentity(t.Context(), runId, assistantKey).valid() {
		t.Fatal("the same native entry stayed unavailable after it was signed")
	}
	if clear, err := journal.questionContinuationClear(t.Context(), prompt, nil); clear || err != nil {
		t.Fatalf("a later local pending entry was missed: clear=%t %v", clear, err)
	}
}

func TestHarnessAskPersonNativeStopRequiresSignedAgentAndAllowsCollision(t *testing.T) {
	backend, _ := newTestOsBackend(t)
	instance, runs, _ := newTestRunStoreOn(t, backend)
	localStore := instance.Store(&testNetworkId)
	recordStore, err := localStore.Directory(recordComponentName, recordComponentName)
	if err != nil {
		t.Fatal(err)
	}
	sessionStore, err := localStore.Directory(sessionComponentName, sessionComponentName)
	if err != nil {
		t.Fatal(err)
	}
	clock := newHarnessTestClock()
	ingest := DefaultSidecarSettings().Ingest
	spool, err := NewSpool(localStore, ingest)
	if err != nil {
		t.Fatal(err)
	}
	recordWorld := newTestRecordBodyWorld()
	streams := &harnessQuestionRecordStreams{timeMillis: clock.Now().UnixMilli()}
	record := recordWorld.recordWith(t, recordStore, func(args *SidecarRecordArgs) {
		args.Clock, args.Runs, args.Streams, args.Spool = clock, sessionGatewayRunStore{runs: runs}, streams, spool
	})
	var failIndex atomic.Bool
	index := &harnessQuestionFailingStore{SidecarStore: sessionStore, fail: &failIndex}
	sessionArgs := &SessionJournalArgs{Record: record, Store: index, Redactor: spool.Redactor(), Clock: clock, Ingest: ingest}
	sessions, err := NewSessionJournal(sessionArgs)
	if err != nil {
		t.Fatal(err)
	}
	journal := newHarnessSessionJournal(func() (harnessSessionStore, error) { return sessions, nil })
	ctx := t.Context()
	runId, agentId, wrongAgentId := NewId(), NewId(), NewId()
	run, err := NewHarnessRun(ctx, &HarnessRunArgs{RunId: runId, AgentId: agentId, Runs: runs})
	if err != nil {
		t.Fatal(err)
	}
	now := clock.Now()
	write := func(agentId Id, entry *HarnessPiEntry) *HarnessJournalNode {
		node := &HarnessJournalNode{RunId: runId, AgentId: agentId, Entry: entry}
		if err := journal.Journal(ctx, node); err != nil {
			t.Fatal(err)
		}
		return node
	}
	user := NewHarnessPiUserMessage("Prepare the report.", nil, now.UnixMilli())
	user.object.set(harnessQuestionStartsPrompt, true)
	prompt := write(agentId, NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", now, user))
	const (
		firstPrefixId  = "first-native-read"
		secondPrefixId = "second-native-read"
		prefixTool     = "read_native"
		callId         = "native-stop"
	)
	assistant := NewHarnessPiAssistantMessage(&HarnessPiAssistant{Content: []*HarnessPiBlock{
		NewHarnessPiToolCallBlock(&HarnessPiToolCall{Id: firstPrefixId, Name: prefixTool, Arguments: []byte(`{}`)}),
		NewHarnessPiToolCallBlock(&HarnessPiToolCall{Id: secondPrefixId, Name: prefixTool, Arguments: []byte(`{}`)}),
		NewHarnessPiToolCallBlock(&HarnessPiToolCall{Id: callId, Name: HarnessToolAskPerson, Arguments: []byte(testHarnessAskArguments)}),
	}, StopReason: HarnessPiStopToolUse, TimestampMs: now.UnixMilli()})
	assistant.object.set(harnessQuestionPromptIdMember, prompt.Entry.Id())
	turn := write(agentId, NewHarnessPiMessageEntry(NewHarnessPiEntryId(), prompt.Entry.Id(), now, assistant))
	turnKey := turn.Entry.Id()
	prefixEntry := func(parentKey, callId string) *HarnessPiEntry {
		return NewHarnessPiMessageEntry(NewHarnessPiEntryId(), parentKey, now, NewHarnessPiToolResultMessage(callId, prefixTool,
			[]*HarnessPiBlock{NewHarnessPiTextBlock("Read.")}, nil, false, now.UnixMilli()))
	}
	first := write(agentId, prefixEntry(turnKey, firstPrefixId))
	tail := write(agentId, prefixEntry(first.Entry.Id(), secondPrefixId))
	tailKey := tail.Entry.Id()
	sealed := journal.runs[runId].keyNodes[tailKey].journaled
	tail.recordSequence = sealed.Entry.Seq
	tail.recorded = &sessionRecordedNode{NodeId: sealed.NodeId, ItemSha256: sealed.ItemSha256, ChainSha256: sealed.ChainSha256}
	flush := func() {
		if err := record.Flush(ctx); err != nil {
			t.Fatal(err)
		}
	}
	flush()
	baseline, err := record.SessionReader().Open(ctx, sealed.Entry.LogId, runId)
	if err != nil {
		t.Fatal(err)
	}
	verifiedTail, ok := baseline.Node(tail.recorded.NodeId)
	if !ok || verifiedTail.Invalid != nil || verifiedTail.Seq != tail.recordSequence || !tail.recorded.matches(verifiedTail.Body) {
		t.Fatal("the real signed tail and its body must be held before testing later pending entries")
	}
	witness := harnessQuestionStopWitness{RunId: runId, AgentId: agentId, Question: NewId(),
		Prompt: journal.questionEntryIdentity(ctx, runId, prompt.Entry.Id()), Turn: journal.questionEntryIdentity(ctx, runId, turnKey)}
	proof := &harnessQuestionStopProof{witness: witness,
		parents: map[string]harnessQuestionEntryIdentity{tailKey: journal.questionEntryIdentity(ctx, runId, tailKey)}}
	data, err := json.Marshal(witness)
	if err != nil {
		t.Fatal(err)
	}
	baseKey := harnessQuestionStopKey(witness.Question, 0)
	write(wrongAgentId, NewHarnessPiCustomEntry(baseKey, tailKey, now, harnessQuestionStopType, data))
	decoy := journal.runs[runId].keyNodes[baseKey].journaled
	write(wrongAgentId, NewHarnessPiMessageEntry(NewHarnessPiEntryId(), tailKey, now,
		NewHarnessPiAssistantMessage(&HarnessPiAssistant{StopReason: HarnessPiStopAborted, TimestampMs: now.UnixMilli()})))
	if clear, err := journal.questionContinuationClear(ctx, tail, proof); !clear || err != nil {
		t.Fatalf("a pending note with the wrong signed agent suppressed the question: %t, %v", clear, err)
	}
	flush()
	if clear, err := journal.questionContinuationClear(ctx, tail, proof); !clear || err != nil {
		t.Fatalf("a vaulted note with the wrong signed agent suppressed the question: %t, %v", clear, err)
	}
	header, ok := record.Reader().Entry(decoy.Entry.LogId, decoy.Entry.EntryId)
	if !ok || !bytes.Equal(header.Header.Header.GetAgentId(), wrongAgentId[:]) {
		t.Fatal("the vaulted collision did not have the deliberately wrong signed agent")
	}
	harness := &Harness{journal: journal, settings: DefaultHarnessSettings()}
	agent := &harnessAgent{harness: harness, id: agentId, run: run, leafNodeId: tailKey}
	openRuns := &harnessStoreOpenRuns{store: func() (SidecarStore, error) {
		return localStore.Directory("harness", "harness")
	}}
	broker := newHarnessQuestions(harness, openRuns, nil)
	questions, err := decodeHarnessQuestions([]byte(testHarnessAskArguments))
	if err != nil {
		t.Fatal(err)
	}
	request := HarnessQuestionRequest{Id: witness.Question, RunId: runId, AgentId: agentId, Questions: questions, Attended: true, AskedAt: now}
	position := harnessQuestionPromptPosition{Entry: witness.Prompt, Order: 1}
	if err := broker.journal.save(runId, &harnessQuestionPrompt{Version: harnessQuestionJournalVersion, Prompt: position,
		Records: []harnessQuestionRecord{{Turn: witness.Turn, TurnCount: 1, CallId: callId, Request: request}}}); err != nil {
		t.Fatal(err)
	}
	wait := &harnessQuestionWait{request: request, prompt: position, turn: witness.Turn, callId: callId}
	stopKey := harnessQuestionStopKey(witness.Question, 1)
	failIndex.Store(true)
	err = broker.journalQuestionStop(ctx, &harnessWorkContext{agent: agent}, wait, now)
	failIndex.Store(false)
	if !errors.Is(err, ErrSidecarStoreFailed) {
		t.Fatalf("the stop did not encounter the injected session index failure: %v", err)
	}
	if _, _, indexed := sessions.Node(runId, stopKey); indexed {
		t.Fatal("the stop has a session index despite the injected failure")
	}
	for range 2 {
		if err := broker.journalQuestionStop(ctx, &harnessWorkContext{agent: agent}, wait, now); err != nil {
			t.Fatal(err)
		}
	}
	if clear, err := journal.questionContinuationClear(ctx, tail, proof); clear || err != nil {
		t.Fatalf("the valid pending stop after a collision was lost: %t, %v", clear, err)
	}
	flush()
	if clear, err := journal.questionContinuationClear(ctx, tail, proof); clear || err != nil {
		t.Fatalf("the valid vaulted stop after a collision was lost: %t, %v", clear, err)
	}
	readVault := func() *SessionRunView {
		view, err := record.SessionReader().Open(ctx, decoy.Entry.LogId, runId)
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	view := readVault()
	validStops := 0
	var stopBody *protocol.SessionEntryBody
	for _, node := range view.Nodes {
		entry := sessionContinueEntryOf(node.Body.GetItem())
		if harnessQuestionStoppedEntry(entry) && entry.Id() == stopKey {
			validStops++
			stopBody = node.Body
		}
	}
	if validStops != 1 {
		t.Fatalf("retries wrote %d stops after the collision", validStops)
	}
	reopenJournal := func(nodes []*HarnessJournalNode) (*harnessSessionJournal, error) {
		restoredSessions, err := NewSessionJournal(sessionArgs)
		if err != nil {
			t.Fatal(err)
		}
		restored := newHarnessSessionJournal(func() (harnessSessionStore, error) { return restoredSessions, nil })
		keyNodes := make(map[string]*HarnessJournalNode, len(nodes))
		for _, node := range nodes {
			keyNodes[node.Entry.Id()] = node
		}
		restoredBroker := newHarnessQuestions(&Harness{journal: restored, settings: DefaultHarnessSettings()}, openRuns, nil)
		return restored, restored.Reopened(restoredBroker.reopenContext(ctx, agent, keyNodes), runId, nodes)
	}
	readNodes := func(view *SessionRunView) []*HarnessJournalNode {
		nodes, err := harnessNodesFromSessionView(view, record.writer.sidecarId)
		if err != nil {
			t.Fatal(err)
		}
		return nodes
	}
	restored, err := reopenJournal(readNodes(view))
	if err != nil {
		t.Fatalf("the signed stop's missing index prevented reopening the run: %v", err)
	}
	path, err := restored.questionPath(runId, tailKey)
	if err != nil || len(path) != 4 || path[len(path)-1].Entry.Id() != tailKey {
		t.Fatalf("the reopened model path changed: %d nodes, %v", len(path), err)
	}
	if clear, err := restored.questionContinuationClear(ctx, path[len(path)-1], proof); clear || err != nil {
		t.Fatalf("the reopened journal lost the signed stop: %t, %v", clear, err)
	}
	writeMissingIndex := func(agentId Id, parentKey string, witness harnessQuestionStopWitness) string {
		data, err := json.Marshal(witness)
		if err != nil {
			t.Fatal(err)
		}
		key := harnessQuestionStopKey(witness.Question, witness.Slot)
		entry := NewHarnessPiCustomEntry(key, parentKey, now, harnessQuestionStopType, data)
		failIndex.Store(true)
		err = journal.Journal(ctx, &HarnessJournalNode{RunId: runId, AgentId: agentId, Entry: entry})
		failIndex.Store(false)
		if !errors.Is(err, ErrSidecarStoreFailed) {
			t.Fatalf("expected a signed leaf with no index: %v", err)
		}
		return key
	}
	witness.Slot = 2
	wrongAgentStop := writeMissingIndex(wrongAgentId, tailKey, witness)
	witness.Slot = 3
	wrongPrompt := witness
	wrongPrompt.Prompt.NodeId = NewId()
	wrongPromptStop := writeMissingIndex(agentId, tailKey, wrongPrompt)

	otherBranch := write(agentId, NewHarnessPiCustomEntry(NewHarnessPiEntryId(), prompt.Entry.Id(), now, "another-branch", nil))
	wrongBranchPrefix := prefixEntry(turnKey, firstPrefixId)
	sessionRun, sessionNode, err := SessionNodeOfHarness(&HarnessJournalNode{RunId: runId, AgentId: agentId, Entry: wrongBranchPrefix}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sessionNode.ParentKey = otherBranch.Entry.Id()
	signedPrefix, err := sessions.Journal(ctx, sessionRun, sessionNode)
	if err != nil || len(signedPrefix) != 1 {
		t.Fatalf("the mismatched prefix did not sign: %v", err)
	}
	branchTail := write(agentId, prefixEntry(wrongBranchPrefix.Id(), secondPrefixId))
	witness.Slot = 4
	wrongBranchStop := writeMissingIndex(agentId, branchTail.Entry.Id(), witness)

	wrongAgentPrefix := write(wrongAgentId, prefixEntry(turnKey, firstPrefixId))
	agentTail := write(agentId, prefixEntry(wrongAgentPrefix.Entry.Id(), secondPrefixId))
	witness.Slot = 5
	wrongIntermediateAgentStop := writeMissingIndex(agentId, agentTail.Entry.Id(), witness)

	flush()
	vault := readVault()
	observedPrefix, ok := vault.Node(signedPrefix[0].NodeId)
	otherParent := journal.questionEntryIdentity(ctx, runId, otherBranch.Entry.Id()).NodeId
	if !ok || observedPrefix.Invalid != nil || !bytes.Equal(observedPrefix.Body.GetParentNodeId(), otherParent[:]) {
		t.Fatal("the verified prefix did not have its deliberate alternate signed parent")
	}
	logicalPrefix := sessionContinueEntryOf(observedPrefix.Body.GetItem())
	if logicalPrefix == nil {
		t.Fatal("missing Pi prefix entry")
	}
	if parentKey, ok := logicalPrefix.ParentId(); !ok || parentKey != turnKey {
		t.Fatal("the prefix did not claim the original assistant as its Pi parent")
	}
	foreignRef := journal.runs[runId].keyNodes[wrongAgentPrefix.Entry.Id()].journaled.Entry
	foreignHeader, ok := record.Reader().Entry(vault.LogId, foreignRef.EntryId)
	if !ok || !bytes.Equal(foreignHeader.Header.Header.GetAgentId(), wrongAgentId[:]) {
		t.Fatal("the intermediate result did not have its deliberate wrong signed agent")
	}
	nodes := readNodes(vault)
	rejectedKeys := []string{wrongAgentStop, wrongPromptStop, wrongBranchStop, wrongIntermediateAgentStop}
	for _, rejectedKey := range rejectedKeys {
		branch := slices.DeleteFunc(slices.Clone(nodes), func(node *HarnessJournalNode) bool {
			key := node.Entry.Id()
			return key != rejectedKey && slices.Contains(rejectedKeys, key)
		})
		if _, err := reopenJournal(branch); !errors.Is(err, ErrHarnessReopenUnread) {
			t.Fatalf("invalid signed stop %s excused its missing index: %v", rejectedKey, err)
		}
	}

	withoutRejected := func(nodes []*HarnessJournalNode) []*HarnessJournalNode {
		return slices.DeleteFunc(slices.Clone(nodes), func(node *HarnessJournalNode) bool {
			return slices.Contains(rejectedKeys, node.Entry.Id())
		})
	}
	heldNodes := withoutRejected(nodes)
	if _, err := reopenJournal(heldNodes); err != nil {
		t.Fatalf("the detached control did not reopen before the child was signed: %v", err)
	}

	// Simulate a child written while the control's index was available, followed
	// by loss of only that index. The Pi tree names a different parent.
	indexKey := sessionJournalRunDirectory(runId) + sessionJournalNodePrefix + hex.EncodeToString([]byte(stopKey))
	if err := sessions.writeState(indexKey, &sessionJournalNodeState{Version: sessionJournalStateVersion, Key: stopKey,
		NodeId: Id(stopBody.GetNodeId()), ItemSha256: stopBody.GetItemSha256(), ChainSha256: stopBody.GetChainSha256()}); err != nil {
		t.Fatal(err)
	}
	withParent, err := NewSessionJournal(sessionArgs)
	if err != nil {
		t.Fatal(err)
	}
	child := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), tailKey, now,
		NewHarnessPiUserMessage("The Pi item names another parent.", nil, now.UnixMilli()))
	childRun, childNode, err := SessionNodeOfHarness(&HarnessJournalNode{RunId: runId, AgentId: agentId, Entry: child}, nil)
	if err != nil {
		t.Fatal(err)
	}
	childNode.ParentKey = stopKey
	childNode.FromHarness = true
	signedChildren, err := withParent.Journal(ctx, childRun, childNode)
	if err != nil || len(signedChildren) != 1 || signedChildren[0].Entry == nil {
		t.Fatalf("the physical child did not sign: %v", err)
	}
	if err := sessionStore.Remove(indexKey); err != nil {
		t.Fatal(err)
	}
	withoutParent, err := NewSessionJournal(sessionArgs)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, indexed := withoutParent.Node(runId, stopKey); indexed {
		t.Fatal("the control's index was still present")
	}
	if _, _, indexed := withoutParent.Node(runId, child.Id()); !indexed {
		t.Fatal("the child's own index did not survive")
	}
	if _, err := reopenJournal(heldNodes); !errors.Is(err, ErrHarnessReopenUnread) {
		t.Fatalf("the pending physical child excused the stop's missing index: %v", err)
	}
	flush()
	childRef := signedChildren[0].Entry
	if _, visible := record.Reader().Entry(childRef.LogId, childRef.EntryId); visible {
		t.Fatal("the acknowledged child was already visible before the local reader synced")
	}
	pending, err := record.writer.chain.Pending(childRef.LogId)
	if err != nil {
		t.Fatal(err)
	}
	stillPending := slices.ContainsFunc(pending, func(entry *RecordSealedEntry) bool { return entry.EntryId == childRef.EntryId })
	for _, entry := range pending {
		entry.Clear()
	}
	if stillPending {
		t.Fatal("the child did not leave the pending queue after being acknowledged")
	}
	if _, err := reopenJournal(heldNodes); !errors.Is(err, ErrHarnessReopenUnread) {
		t.Fatalf("the acknowledgement-to-sync gap excused the stop's missing index: %v", err)
	}
	vault = readVault()
	heldChild, ok := vault.Node(signedChildren[0].NodeId)
	if !ok || heldChild.Invalid != nil || !bytes.Equal(heldChild.Body.GetParentNodeId(), stopBody.GetNodeId()) {
		t.Fatal("the verified child did not name the stop as its signed parent")
	}
	piChild := sessionContinueEntryOf(heldChild.Body.GetItem())
	if piChild == nil {
		t.Fatal("missing Pi child entry")
	}
	if parentKey, ok := piChild.ParentId(); !ok || parentKey != tailKey {
		t.Fatal("the verified child's Pi parent was expected to differ from its signed parent")
	}
	if _, err := reopenJournal(withoutRejected(readNodes(vault))); !errors.Is(err, ErrHarnessReopenUnread) {
		t.Fatalf("the vaulted physical child excused the stop's missing index: %v", err)
	}
}

// A writer chain whose entries don't join proves no child absent: a fork the chain found, in whichever order the two
// were read, gives no snapshot, and leaves cached with no fork noted are held to each other's signed hashes.
func TestHarnessAskPersonRejectsDisconnectedCachedWriterChain(t *testing.T) {
	world := newTestRecordBodyWorld()
	writerId := world.writerId
	store := testRecordStore(t)
	reader := NewRecordReader(&RecordReaderArgs{SidecarId: writerId, Store: store})
	writer := &recordWriter{sidecarId: writerId, chain: NewRecordChainStore(store, writerId)}
	sign := testRecordSigner(writerId, world.key)
	for _, c := range []struct {
		connected bool
		// the seqs in the order read
		order []uint64
		// the leaves are put in the cache with no verdict on their links
		unnoted bool
	}{
		{connected: true, order: []uint64{1, 2}},
		{connected: true, order: []uint64{2, 1}},
		{order: []uint64{1, 2}},
		{order: []uint64{2, 1}},
		{order: []uint64{2, 1}, unnoted: true},
	} {
		logId := NewId()
		makeEntry := func(seq uint64, previous [sha256.Size]byte) *RecordReadEntry {
			entryId := NewId()
			encoded, err := proto.Marshal(&protocol.RecordHeader{EntryId: entryId[:], LogId: logId[:], WriterSidecarId: writerId[:],
				Seq: seq, PrevSha256: previous[:], Kind: uint32(RecordKindNote), Source: uint32(RecordSourceObserved),
				BodyCommitment: make([]byte, sha256.Size)})
			if err != nil {
				t.Fatal(err)
			}
			signed, err := sign(RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER, encoded, nil)
			if err != nil {
				t.Fatal(err)
			}
			signedBytes, err := proto.Marshal(signed)
			if err != nil {
				t.Fatal(err)
			}
			header, _, err := recordSignedHeader(signedBytes)
			if err != nil {
				t.Fatal(err)
			}
			return &RecordReadEntry{LogId: logId, EntryId: entryId, Header: header, SignedBytes: signedBytes,
				Leaf: header.LeafHash(), State: RecordEntryLive}
		}
		first := makeEntry(1, [sha256.Size]byte{})
		previous := first.Leaf
		if !c.connected {
			previous = sha256.Sum256([]byte("A different predecessor was signed."))
		}
		second := makeEntry(2, previous)
		log := reader.readLog(logId)
		chain := newRecordReadChain()
		for index, seq := range c.order {
			entry := map[uint64]*RecordReadEntry{1: first, 2: second}[seq]
			log.leafEntries[entry.Leaf] = entry
			if c.unnoted {
				chain.seqLeafs[seq] = entry.Leaf
				chain.head = uint64(len(chain.seqLeafs))
				continue
			}
			verdict := chain.add(seq, [sha256.Size]byte(entry.Header.Header.GetPrevSha256()), entry.Leaf)
			if verdict.forked != (!c.connected && index == 1) {
				t.Fatalf("read in the order %v, seq %d forked %t", c.order, seq, verdict.forked)
			}
			if verdict.forked {
				entry.State = RecordEntryForked
			}
		}
		log.writerChains[writerId] = chain
		log.complete = true
		log.searchRevision = 1
		head, revision, complete := reader.questionWriterHead(logId, writerId)
		if !c.connected && !c.unnoted {
			if complete {
				t.Errorf("read in the order %v, a forked chain gave a head to prove an absence with: %+v", c.order, head)
			}
			continue
		}
		if !complete || head.Seq != 2 || head.Leaf != second.Leaf {
			t.Fatalf("the cache did not appear complete at the successor: %+v", head)
		}
		if _, err := writer.chain.Adopt(logId, head); err != nil {
			t.Fatal(err)
		}
		snapshot := &harnessQuestionReopenVault{record: &SidecarRecord{reader: reader, writer: writer},
			view: &SessionRunView{LogId: logId, RunId: NewId()}, revision: revision, readerHead: head,
			writerState: sessionWorkProofState{head: head}}
		if proved := snapshot.signedParentNodeIds(t.Context()) != nil; proved != c.connected {
			t.Fatalf("child absence proof = %t with connected cached leaves = %t", proved, c.connected)
		}
	}
}

// Replays the real signed entry files and slot rows produced by the local writer.
type harnessQuestionRecordStreams struct {
	RecordStreamsUnavailable
	stateLock  sync.Mutex
	pushes     []*RecordStreamPush
	timeMillis int64
}

func (self *harnessQuestionRecordStreams) Append(_ context.Context, _ Id, push *RecordStreamPush) (*RecordStreamCommit, error) {
	copyPush := *push
	copyPush.Entries = nil
	copyPush.SlotRows = nil
	copyPush.Bodies = nil
	for _, entry := range push.Entries {
		content, err := RecordStreamBytes(entry.Entry)
		if err != nil {
			return nil, err
		}
		copyPush.Entries = append(copyPush.Entries, &RecordStreamEntry{Path: entry.Path, Entry: BlobOf(content)})
	}
	for _, row := range push.SlotRows {
		copyPush.SlotRows = append(copyPush.SlotRows, &RecordSlotRow{KeyIndex: row.KeyIndex, Row: bytes.Clone(row.Row)})
	}
	for _, body := range push.Bodies {
		content, err := RecordStreamBytes(body.Body)
		if err != nil {
			return nil, err
		}
		copyPush.Bodies = append(copyPush.Bodies, &RecordStreamBody{Path: body.Path, Body: BlobOf(content)})
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.pushes = append(self.pushes, &copyPush)
	return &RecordStreamCommit{Version: uint64(len(self.pushes)), TimeMillis: self.timeMillis}, nil
}

func (self *harnessQuestionRecordStreams) Streams(_ context.Context, _ Id) ([]*RecordStreamHead, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.pushes) == 0 {
		return nil, nil
	}
	return []*RecordStreamHead{{SidecarId: self.pushes[0].WriterSidecarId, Version: uint64(len(self.pushes))}}, nil
}

func (self *harnessQuestionRecordStreams) ReadStream(_ context.Context, _ Id, writerId Id, after uint64) ([]*RecordStreamVersion, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var versions []*RecordStreamVersion
	for i, push := range self.pushes {
		version := uint64(i + 1)
		if version <= after || push.WriterSidecarId != writerId {
			continue
		}
		held := &RecordStreamVersion{Version: version, PushId: push.PushId, TimeMillis: self.timeMillis, AuthPin: push.AuthPin, SlotId: push.SlotId}
		for _, entry := range push.Entries {
			content, err := RecordStreamBytes(entry.Entry)
			if err != nil {
				return nil, err
			}
			held.Entries = append(held.Entries, &RecordStreamEntry{Path: entry.Path, Entry: BlobOf(content)})
		}
		for _, body := range push.Bodies {
			held.Bodies = append(held.Bodies, &RecordStreamBodyFile{Path: body.Path, PaddedByteCount: EvsPadme(uint64(body.Body.Size()))})
		}
		versions = append(versions, held)
	}
	return versions, nil
}

func (self *harnessQuestionRecordStreams) ReadSlot(_ context.Context, _ Id, slotId Id) (*RecordSlot, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, push := range self.pushes {
		if push.SlotId == slotId {
			slot := &RecordSlot{SlotId: slotId}
			for _, row := range push.SlotRows {
				slot.Rows = append(slot.Rows, &RecordSlotRow{KeyIndex: row.KeyIndex, Row: bytes.Clone(row.Row)})
			}
			return slot, nil
		}
	}
	return nil, errors.New("the slot is not held")
}

func (self *harnessQuestionRecordStreams) ReadBody(_ context.Context, _ Id, writerId Id, version uint64, path string) (*Blob, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if version == 0 || version > uint64(len(self.pushes)) || self.pushes[version-1].WriterSidecarId != writerId {
		return nil, errors.New("the body version is not held")
	}
	for _, body := range self.pushes[version-1].Bodies {
		if body.Path == path {
			content, err := RecordStreamBytes(body.Body)
			if err != nil {
				return nil, err
			}
			return BlobOf(content), nil
		}
	}
	return nil, errors.New("the sealed body is not held")
}

func (self *harnessQuestionRecordStreams) ReadErasures(_ context.Context, _ Id, _ uint64) ([]*RecordStreamErasure, error) {
	return nil, nil
}

func TestHarnessAskPersonAbortPreservesStopAfterSealFailure(t *testing.T) {
	backend, _ := newTestOsBackend(t)
	instance, _, _ := newTestRunStoreOn(t, backend)
	var failSeal, failStop atomic.Bool
	attempt := make(chan struct{}, 1)
	openRuns := &harnessStoreOpenRuns{store: func() (SidecarStore, error) {
		store, err := instance.Store(&testNetworkId).Directory("harness", "harness")
		if err != nil {
			return nil, err
		}
		return &harnessQuestionSealStore{SidecarStore: store,
			questions: &harnessQuestionFailingStore{SidecarStore: store, fail: &failSeal, attempt: make(chan struct{}, 1)}}, nil
	}}
	tools := testHarnessAskTools()
	var followingWrites atomic.Int64
	tools["write_after_abort"] = harnessLoopTool("write_after_abort", HarnessToolSequential, HarnessToolTierWrite,
		func(context.Context, []byte) (*HarnessToolResult, error) {
			followingWrites.Add(1)
			return &HarnessToolResult{Text: "Wrote the report.", Trust: HarnessToolTrusted}, nil
		})
	world := newHarnessAskAndWaitWorld(t, nil, tools, &HarnessArgs{OpenRuns: openRuns})
	agent := world.agent(t, nil)
	t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
	world.journal.gate = func(node *HarnessJournalNode) error {
		if failStop.Load() && harnessQuestionStoppedEntry(node.Entry) {
			select {
			case attempt <- struct{}{}:
			default:
			}
			return errors.New("the independent stop note did not append")
		}
		return nil
	}
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"stopped-ask", HarnessToolAskPerson, testHarnessAskArguments},
		[3]string{"following-write", "write_after_abort", `{}`}))
	harnessPromptIdle(t, agent, "Draft a report.")
	events := log.until(t, HarnessEventQuestion)
	request := events[len(events)-1].Question()
	if request == nil {
		t.Fatal("missing question")
	}
	nativeAgent := agent.(*harnessAgent)
	document, err := world.harness.questions.journal.load(agent.Run().Id(), nativeAgent.questionPrompt)
	if err != nil || len(document.Records) != 1 {
		t.Fatalf("sealed question: %+v, %v", document, err)
	}
	wrongStopKey := harnessQuestionStopKey(request.Id, 0)
	if err := world.journal.Journal(t.Context(), &HarnessJournalNode{RunId: agent.Run().Id(), AgentId: NewId(),
		Entry: NewHarnessPiCustomEntry(wrongStopKey, document.Records[0].Turn.Key, world.clock.Now(), harnessQuestionStopType, []byte(`{}`))}); err != nil {
		t.Fatal(err)
	}
	failSeal.Store(true)
	failStop.Store(true)
	agent.Abort()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	select {
	case <-attempt:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if !agent.Running() || len(world.harness.PendingQuestions(agent.Id(), agent.Run().Id())) != 0 || followingWrites.Load() != 0 {
		t.Fatal("a stopped wait accepted input or allowed progress before it persisted")
	}
	if err := world.clock.AwaitTimers(ctx, 2); err != nil {
		t.Fatal(err)
	}
	failStop.Store(false)
	world.clock.Advance(max(DefaultHarnessSettings().RetryBase, time.Second))
	events = log.until(t, HarnessEventAgentSettled)
	if harnessStopReason(events[len(events)-1]) != HarnessStopAborted || followingWrites.Load() != 0 {
		t.Fatal("the stopped turn ran a sibling")
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	reader := &harnessTestRunReader{journal: world.journal}
	nodes, err := reader.Nodes(ctx, agent.Run().Id())
	if err != nil || !slices.ContainsFunc(nodes, func(node *HarnessJournalNode) bool {
		return harnessQuestionStoppedEntry(node.Entry) && node.Entry.Id() == harnessQuestionStopKey(request.Id, 1)
	}) ||
		slices.ContainsFunc(nodes, func(node *HarnessJournalNode) bool {
			message := node.Entry.Message()
			return message != nil && message.Role() == HarnessPiRoleToolResult
		}) {
		t.Fatalf("the canceled-context journal lacks the stop after the collision or has a synthetic result: %v", err)
	}
	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Clock: world.clock, Journal: world.journal, Skill: world.skill,
		Runs: world.runs, Tools: tools, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(), OpenRuns: openRuns, RunReader: reader})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	reopened, err := restarted.Reopen(ctx)
	if len(reopened) != 1 || err != nil || reopened[0].Running() || len(world.router.made()) != 1 {
		t.Fatalf("an explicitly stopped turn restarted: %d, %v", len(reopened), err)
	}
}

// Opens a question journal on a fresh device's sealed run registry.
func testHarnessQuestionStoreJournal(t *testing.T, settings *HarnessSettings) *harnessQuestionJournal {
	t.Helper()
	backend, _ := newTestOsBackend(t)
	instance, _, _ := newTestRunStoreOn(t, backend)
	return newHarnessQuestionJournal(&harnessStoreOpenRuns{store: func() (SidecarStore, error) {
		return instance.Store(&testNetworkId).Directory("harness", "harness")
	}}, settings)
}

// A checked identity for the test's signed entries, distinct per name.
func testHarnessQuestionIdentity(name string) harnessQuestionEntryIdentity {
	return harnessQuestionEntryIdentity{Key: name, NodeId: NewId(), ItemSha256: sha256.Sum256([]byte("item " + name)),
		ChainSha256: sha256.Sum256([]byte("chain " + name))}
}

// One stored call per name: the small question of testHarnessAskArguments, or the largest call §33.5 allows, every
// character one JSON writes as six bytes and each question answered with the longest Other text, from a call id as
// long as the settings allow.
func testHarnessQuestionRecords(t *testing.T, settings *HarnessSettings, runId Id, largest bool, names ...string) []harnessQuestionRecord {
	t.Helper()
	now := time.Date(2026, 12, 15, 16, 0, 0, 0, time.UTC)
	escaped := func(byteCount int, last string) string {
		return strings.Repeat("<", byteCount-len(last)) + last
	}
	agentId := NewId()
	records := make([]harnessQuestionRecord, 0, len(names))
	for i, name := range names {
		questions, err := decodeHarnessQuestions([]byte(testHarnessAskArguments))
		if err != nil {
			t.Fatal(err)
		}
		callId := name
		if largest {
			recommended := 0
			questions = make([]HarnessQuestion, 4)
			for j := range questions {
				options := make([]HarnessQuestionOption, 4)
				for k := range options {
					options[k] = HarnessQuestionOption{Label: escaped(60, string(rune('a'+k))), Description: escaped(200, ""),
						Preview: escaped(2*1024, "")}
				}
				questions[j] = HarnessQuestion{Question: escaped(300, ""), Header: escaped(12, ""), Options: options,
					MultiSelect: true, Recommended: &recommended}
			}
			callId = escaped(settings.QuestionCallIdByteCount, name)
		}
		if err := validateHarnessQuestions(questions); err != nil {
			t.Fatal(err)
		}
		request := HarnessQuestionRequest{Id: NewId(), AgentId: agentId, RunId: runId, Questions: questions, AskedAt: now,
			Attended: true, Tainted: true}
		resolution := request.resolution(now, HarnessQuestionPerson)
		for j := range questions {
			other := "Mine."
			if largest {
				other = escaped(HarnessQuestionOtherByteCount, "")
			}
			resolution.Answers = append(resolution.Answers, HarnessQuestionAnswer{Question: j, Other: &other})
		}
		records = append(records, harnessQuestionRecord{Turn: testHarnessQuestionIdentity("turn " + name), TurnCount: i + 1,
			CallId: callId, Request: request, Resolution: resolution})
	}
	return records
}

// The stored document as JSON, to compare what was saved with what reads back.
func testHarnessQuestionDocumentJson(t *testing.T, document *harnessQuestionPrompt) string {
	t.Helper()
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// A prompt holds as many of the largest calls §33.5 allows as the larger strength cap admits, in the device's sealed
// store and in memory, and reads every one back, with the default caps and with a weak cap the bench raised.
func TestHarnessAskPersonLargestPromptReadsBack(t *testing.T) {
	benchSettings := DefaultHarnessSettings()
	benchSettings.QuestionWeakCallCount = 7
	for _, settings := range []*HarnessSettings{DefaultHarnessSettings(), benchSettings} {
		for _, journal := range []*harnessQuestionJournal{newHarnessQuestionJournal(nil, settings), testHarnessQuestionStoreJournal(t, settings)} {
			names := make([]string, journal.recordCount())
			for i := range names {
				names[i] = "call " + string(rune('a'+i))
			}
			runId := NewId()
			document := &harnessQuestionPrompt{Version: harnessQuestionJournalVersion,
				Prompt:  harnessQuestionPromptPosition{Entry: testHarnessQuestionIdentity("prompt"), Order: 1},
				Records: testHarnessQuestionRecords(t, settings, runId, true, names...)}
			if encoded, err := json.Marshal(document.Records[0]); err != nil || len(encoded) > settings.QuestionRecordByteCount {
				t.Fatalf("the largest call takes %d bytes, past its %d: %v", len(encoded), settings.QuestionRecordByteCount, err)
			}
			if err := journal.save(runId, document); err != nil {
				t.Fatalf("%d of the largest calls (store %t) did not save: %v", len(names), journal.open != nil, err)
			}
			loaded, err := journal.load(runId, document.Prompt)
			if err != nil || testHarnessQuestionDocumentJson(t, loaded) != testHarnessQuestionDocumentJson(t, document) {
				t.Fatalf("%d of the largest calls (store %t) did not read back: %v", len(names), journal.open != nil, err)
			}
		}
	}
}

// The journal refuses, before writing, a document it could not read back: one call past the larger strength cap, or
// calls past their bytes. The document it had stays. A stored document past the bound reads as invalid.
func TestHarnessAskPersonJournalRefusesWhatItCouldNotReadBack(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.QuestionRecordByteCount = 32 * 1024
	for _, journal := range []*harnessQuestionJournal{newHarnessQuestionJournal(nil, settings), testHarnessQuestionStoreJournal(t, settings)} {
		runId := NewId()
		position := harnessQuestionPromptPosition{Entry: testHarnessQuestionIdentity("prompt"), Order: 1}
		kept := &harnessQuestionPrompt{Version: harnessQuestionJournalVersion, Prompt: position,
			Records: testHarnessQuestionRecords(t, settings, runId, false, "kept")}
		if err := journal.save(runId, kept); err != nil {
			t.Fatal(err)
		}
		names := make([]string, journal.recordCount()+1)
		for i := range names {
			names[i] = "small " + string(rune('a'+i))
		}
		pastCap := &harnessQuestionPrompt{Version: harnessQuestionJournalVersion, Prompt: position,
			Records: testHarnessQuestionRecords(t, settings, runId, false, names...)}
		pastBytes := &harnessQuestionPrompt{Version: harnessQuestionJournalVersion, Prompt: position,
			Records: append(slices.Clone(kept.Records), testHarnessQuestionRecords(t, settings, runId, true, "large")...)}
		for _, refused := range []*harnessQuestionPrompt{pastCap, pastBytes} {
			if err := journal.save(runId, refused); !errors.Is(err, ErrHarnessQuestionInvalid) {
				t.Fatalf("saved %d calls (store %t): %v", len(refused.Records), journal.open != nil, err)
			}
			loaded, err := journal.load(runId, position)
			if err != nil || testHarnessQuestionDocumentJson(t, loaded) != testHarnessQuestionDocumentJson(t, kept) {
				t.Fatalf("a refused save (store %t) changed the stored calls: %v", journal.open != nil, err)
			}
		}

		encoded := []byte(testHarnessQuestionDocumentJson(t, pastBytes))
		name := harnessQuestionPromptName(runId, position)
		if journal.open == nil {
			journal.memory[runId][name] = encoded
		} else {
			store, err := journal.store()
			if err != nil {
				t.Fatal(err)
			}
			writer, err := store.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := writer.Write(encoded); err != nil {
				t.Fatal(err)
			}
			if err := writer.Commit(); err != nil {
				t.Fatal(err)
			}
			writer.Close()
		}
		if _, err := journal.load(runId, position); !errors.Is(err, ErrHarnessQuestionInvalid) {
			t.Fatalf("read %d stored bytes past the %d bound (store %t): %v", len(encoded), journal.byteCount(), journal.open != nil, err)
		}
	}
}

// A model call id longer than QuestionCallIdByteCount is refused before anything is asked or stored, through the
// normal tool dispatch; one within it asks.
func TestHarnessAskPersonCallIdFollowsItsBound(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.QuestionCallIdByteCount = len("ask-within")
	world := newHarnessAskAndWaitWorld(t, nil, testHarnessAskTools(), &HarnessArgs{Settings: settings})
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"ask-past-the-bound", HarnessToolAskPerson, testHarnessAskArguments}))
	world.router.script(harnessToolsCall([3]string{"ask-within", HarnessToolAskPerson, testHarnessAskArguments}))
	world.router.script(harnessTextCall("Done."))
	if err := agent.Prompt(t.Context(), "Draft the report.", nil); err != nil {
		t.Fatal(err)
	}
	var questions int
	refused := map[string]bool{}
	for _, event := range log.until(t, HarnessEventAgentSettled) {
		switch event.Type {
		case HarnessEventQuestion:
			questions++
		case HarnessEventToolExecutionEnd:
			var callId string
			event.Decode("toolCallId", &callId)
			refused[callId] = strings.Contains(string(event.Field("result")), ErrHarnessQuestionInvalid.Error())
		}
	}
	if questions != 1 || len(refused) != 2 || !refused["ask-past-the-bound"] || refused["ask-within"] {
		t.Fatalf("questions=%d, refused by call id %v", questions, refused)
	}
}
