//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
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
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{OpenRuns: openRuns, QuestionSafetyInputs: func() (*SafetyInputs, error) {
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
	if words := liveSafety.RunInputs(agent.Run().Id()).PersonWords; !slices.Equal(words, []string{winner}) {
		t.Fatalf("live person words: %q", words)
	}
	world.journal.stateLock.Lock()
	world.journal.gate = nil
	world.journal.stateLock.Unlock()

	// The next Harness reads the sealed answer and the assistant call, with
	// neither the former coordinator nor a journaled ordinary tool result.
	newOpenRuns := &harnessStoreOpenRuns{store: openStore}
	restoredSafety := newTestSafetyInputs(t, DefaultSafetySettings(), false).inputs
	restarted, err := NewHarness(&HarnessArgs{
		Router: world.router, Clock: world.clock, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Tools: tools, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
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
	if words := restoredSafety.RunInputs(agent.Run().Id()).PersonWords; !slices.Equal(words, []string{winner}) {
		t.Fatalf("restored person words: %q", words)
	}
	durable, err := newHarnessQuestionJournal(newOpenRuns).load(agent.Run().Id(), agent.(*harnessAgent).questionPrompt)
	if err != nil || len(durable.Records) != 1 || durable.Records[0].Resolution.Id != request.Id ||
		*durable.Records[0].Resolution.Answers[0].Other != winner {
		t.Fatalf("the sealed journal changed the winner: %+v, %v", durable, err)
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
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{Settings: settings, OpenRuns: openRuns})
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
	durable, err := newHarnessQuestionJournal(openRuns).load(agent.Run().Id(), prompt)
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

func TestHarnessAskPersonRecoveryRejectsMismatchedOrDuplicateResults(t *testing.T) {
	world := newHarnessTestWorld(t, nil, testHarnessAskTools(), nil)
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
	duplicate := append(slices.Clone(nodes), result)
	if err := broker.resumeQuestionBatch(t.Context(), agent, prompt, batch, batch.Entry.Message(), []*HarnessPiMessage{result.Entry.Message()}, tail, result, duplicate); !errors.Is(err, ErrHarnessQuestionInvalid) {
		t.Fatalf("a duplicated result was accepted: %v", err)
	}
}

func TestHarnessAskPersonRecoveryIgnoresInvalidStopNotes(t *testing.T) {
	world := newHarnessTestWorld(t, nil, testHarnessAskTools(), nil)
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
	key := harnessQuestionStopKey(request.Id)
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
	malformed := &HarnessJournalNode{RunId: runId, AgentId: agent.id, Entry: makeEntry(key, wrongPrompt)}
	if err := world.journal.Journal(t.Context(), malformed); err != nil {
		t.Fatal(err)
	}
	probe := &harnessAgent{id: agent.id, run: agent.run, toolSet: agent.toolSet}
	if err := broker.restore(t.Context(), probe, path, append(slices.Clone(path), malformed)); err != nil || probe.paused == nil ||
		len(probe.paused.remaining) != 1 || probe.paused.remaining[0].Id != "stop-note-binding" {
		t.Fatalf("the malformed note suppressed the genuine pending question: %v", err)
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
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{OpenRuns: openRuns})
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
		return &harnessQuestionFailingStore{SidecarStore: store, fail: &failSeal, attempt: make(chan struct{}, 1)}, nil
	}}
	tools := testHarnessAskTools()
	var followingWrites atomic.Int64
	tools["write_after_abort"] = harnessLoopTool("write_after_abort", HarnessToolSequential, HarnessToolTierWrite,
		func(context.Context, []byte) (*HarnessToolResult, error) {
			followingWrites.Add(1)
			return &HarnessToolResult{Text: "Wrote the report.", Trust: HarnessToolTrusted}, nil
		})
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{OpenRuns: openRuns})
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
	log.until(t, HarnessEventQuestion)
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
	events := log.until(t, HarnessEventAgentSettled)
	if harnessStopReason(events[len(events)-1]) != HarnessStopAborted || followingWrites.Load() != 0 {
		t.Fatal("the stopped turn ran a sibling")
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	reader := &harnessTestRunReader{journal: world.journal}
	nodes, err := reader.Nodes(ctx, agent.Run().Id())
	if err != nil || !slices.ContainsFunc(nodes, func(node *HarnessJournalNode) bool { return harnessQuestionStoppedEntry(node.Entry) }) ||
		slices.ContainsFunc(nodes, func(node *HarnessJournalNode) bool {
			message := node.Entry.Message()
			return message != nil && message.Role() == HarnessPiRoleToolResult
		}) {
		t.Fatalf("the canceled-context journal lacks a stop or has a synthetic result: %v", err)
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
