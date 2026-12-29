//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The summary a person asks for (harness.compact, DESIGN-COMPUTE §7.4): it takes as long as its model does, the person
// can stop it, and one that works or was made is not paid for again.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	testCompactPressAnswer  = "Reserve the music room."
	testCompactPressSummary = "The room is reserved."
)

// Tells when a call waits for its context's end beside something else.
type testCompactPressContext struct {
	context.Context
	waits func()
}

// See context.Context.
func (self *testCompactPressContext) Done() <-chan struct{} {
	self.waits()
	return self.Context.Done()
}

// An idle agent with one answered prompt, whose person asks the daemon for a summary that the model holds back until
// release. The daemon runs on a clock the test moves.
type testCompactPress struct {
	world   *harnessRecordTestWorld
	router  *harnessScriptedRouter
	agent   *harnessAgent
	log     *harnessEventLog
	daemon  *Daemon
	clock   *presenceActTestClock
	release func()
}

func newTestCompactPress(t *testing.T) *testCompactPress {
	t.Helper()
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh))
	world := newHarnessRecordTestWorld(t, router, nil)
	press := &testCompactPress{world: world, router: router, agent: world.agent(t, nil).(*harnessAgent), daemon: newDispatchTestDaemon(t),
		clock: newPresenceActTestClock()}
	press.daemon.clock = press.clock
	press.log = harnessCollect(t, press.agent)
	summary := harnessTextCall(testCompactPressSummary)
	summary.release = make(chan struct{})
	press.release = sync.OnceFunc(func() { close(summary.release) })
	t.Cleanup(press.release)
	router.script(harnessTextCall(testCompactPressAnswer), summary)
	harnessPromptIdle(t, press.agent, "Plan the rehearsal.")
	if err := press.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	<-router.called
	methods := newTestHarnessDaemonMethods(world.harnessTestWorld, map[int64]bool{})
	for _, name := range []string{HarnessDaemonMethodCompact, HarnessDaemonMethodPrompt} {
		// the daemon of the test hosts no network: the methods reach the world's Harness by themselves
		method := *methods[name]
		method.Network = false
		if err := press.daemon.RegisterMethod(&method); err != nil {
			t.Fatal(err)
		}
	}
	return press
}

// Asks the daemon as the person's app or terminal does, on a session that ends with done. The test's own process stands
// for theirs: no run holds it.
func (self *testCompactPress) ask(t *testing.T, method string, params any, done <-chan struct{}) <-chan *daemonRpcResponse {
	t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	line := `{"jsonrpc":"2.0","id":1,"method":"` + method + `","ur_confirmed":true,"params":` + string(encoded) + `}`
	session := &daemonSession{hello: &DaemonHello{UrLocal: 1, Mode: DaemonModeControl, Version: "synthetic-version", PeerPid: int64(os.Getpid())}, done: done}
	answered := make(chan *daemonRpcResponse, 1)
	go func() { answered <- self.daemon.dispatch([]byte(line), session, self.daemon.runBounded) }()
	return answered
}

// Asks for the summary with no session to ask again from, and answers once its model works on it.
func (self *testCompactPress) press(t *testing.T) <-chan *daemonRpcResponse {
	t.Helper()
	answered := self.ask(t, HarnessDaemonMethodCompact, &HarnessCompactParams{Agent: self.agent.id.String()}, nil)
	select {
	case <-self.router.called:
	case response := <-answered:
		t.Fatalf("the summary ended before its model was asked: %+v", response.Error)
	}
	return answered
}

// The context's node ids, and the leaf.
func (self *testCompactPress) conversation() ([]string, string) {
	self.agent.stateLock.Lock()
	defer self.agent.stateLock.Unlock()
	ids := []string{}
	for _, node := range self.agent.contextNodes {
		ids = append(ids, node.entry.Id())
	}
	return ids, self.agent.leafNodeId
}

// Whether a summary leads the context, in place of the turns it stands for.
func (self *testCompactPress) summarized() bool {
	self.agent.stateLock.Lock()
	defer self.agent.stateLock.Unlock()
	return harnessNothingSinceSummary(self.agent.contextNodes)
}

// The usage entries of the run's summaries in the record.
func (self *testCompactPress) recordedUsages(t *testing.T) int {
	t.Helper()
	count := 0
	entries, _ := self.world.record.ofKind(RecordKindSessionEntry)
	for _, entry := range entries {
		if item := harnessRecordBody(t, entry, &protocol.SessionEntryBody{}).GetItem(); bytes.Contains(item, []byte(`"type":"usage"`)) &&
			bytes.Contains(item, []byte(`"kind":"`+harnessCompactionUsageKind+`"`)) {
			count += 1
		}
	}
	return count
}

// A summary whose model works past the bound of any other request still answers its caller, once it is in place.
func TestHarnessCompactOutlastsTheRequestTimeout(t *testing.T) {
	press := newTestCompactPress(t)
	answered := press.press(t)
	press.clock.advance(2 * press.daemon.settings.Local.RequestTimeout)
	press.release()
	if response := <-answered; response.Error != nil {
		t.Fatalf("a summary whose model worked for %s: %+v", 2*press.daemon.settings.Local.RequestTimeout, response.Error)
	}
	if made := len(press.router.made()); made != 2 || !press.summarized() {
		t.Fatalf("%d model calls, the summary in place: %t", made, press.summarized())
	}
}

// The person's stop ends the summary at any time: its caller hears it, no other model call is made for it, what it cost
// is the run's and in the record, and the conversation stays as it was.
func TestHarnessCompactStopsForThePerson(t *testing.T) {
	press := newTestCompactPress(t)
	ids, leaf := press.conversation()
	charged := press.agent.runCharge()
	answered := press.press(t)
	press.clock.advance(2 * press.daemon.settings.Local.RequestTimeout)
	stop := &HarnessPromptParams{Agent: press.agent.id.String(), Mode: HarnessPromptModeAbort}
	if response := <-press.ask(t, HarnessDaemonMethodPrompt, stop, nil); response.Error != nil {
		t.Fatalf("the stop: %+v", response.Error)
	}
	if response := <-answered; response.Error == nil || response.Error.Message != errHarnessCompactionStopped.Error() {
		t.Fatalf("a stopped summary answered %s, %+v", response.Result, response.Error)
	}
	events := press.log.until(t, HarnessEventCompactionEnd)
	aborted := false
	if events[len(events)-1].Decode("aborted", &aborted); !aborted {
		t.Fatal("the stopped summary's end does not say so")
	}
	if made := len(press.router.made()); made != 2 {
		t.Fatalf("%d model calls for a prompt and a stopped summary", made)
	}
	if now, nowLeaf := press.conversation(); !slices.Equal(now, ids) || nowLeaf != leaf {
		t.Fatalf("the conversation moved from %v at %s to %v at %s", ids, leaf, now, nowLeaf)
	}
	// the record writes beside the run
	if err := press.world.recorder.wait(t.Context(), press.agent.run.Id()); err != nil {
		t.Fatal(err)
	}
	calls, _ := press.world.record.ofKind(RecordKindModelCall)
	if usages := press.recordedUsages(t); press.agent.runCharge() <= charged || usages != 1 || len(calls) != 2 {
		t.Fatalf("the stopped summary's cost: the run at %d after %d, %d usage entries, %d model calls recorded",
			press.agent.runCharge(), charged, usages, len(calls))
	}
}

// A stop that comes as the answer does is a stop all the same: the whole summary is not put into the conversation.
func TestHarnessCompactStopsBesideItsAnswer(t *testing.T) {
	press := newTestCompactPress(t)
	ids, leaf := press.conversation()
	infer := press.world.harness.router
	press.world.harness.router = &testCompactPressStoppedRouter{InferRouter: infer, stop: press.agent.Abort}
	press.release()
	if err := press.agent.Compact(t.Context(), ""); !errors.Is(err, errHarnessCompactionStopped) {
		t.Fatalf("a summary stopped beside its answer: %v", err)
	}
	if now, nowLeaf := press.conversation(); !slices.Equal(now, ids) || nowLeaf != leaf {
		t.Fatalf("the conversation moved from %v at %s to %v at %s", ids, leaf, now, nowLeaf)
	}
}

// Stops the run once a call's last event is there, so its reader has the whole answer.
type testCompactPressStoppedRouter struct {
	InferRouter
	stop func()
}

// See InferRouter.
func (self *testCompactPressStoppedRouter) Infer(ctx context.Context, request *InferRequest) (<-chan *InferEvent, error) {
	events, err := self.InferRouter.Infer(ctx, request)
	if err != nil {
		return nil, err
	}
	whole := []*InferEvent{}
	for event := range events {
		whole = append(whole, event)
	}
	self.stop()
	answer := make(chan *InferEvent, len(whole))
	for _, event := range whole {
		answer <- event
	}
	close(answer)
	return answer, nil
}

// Stops the run as the summary is written, and refuses what a stopped context asks for, as the session journal does.
type testCompactPressStoppedJournal struct {
	HarnessContextJournal
	stop func()
}

// See HarnessContextJournal.
func (self *testCompactPressStoppedJournal) Journal(ctx context.Context, node *HarnessJournalNode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := self.HarnessContextJournal.Journal(ctx, node); err != nil {
		return err
	}
	if node.Entry.Type() == HarnessPiEntryCompaction {
		self.stop()
	}
	return nil
}

// A stop that comes once the summary is being put in leaves it in whole, with the instructions that lead the agent.
func TestHarnessCompactPutsASummaryInWhole(t *testing.T) {
	const instructions = "Keep the build green."
	router := newHarnessScriptedRouter(t)
	router.script(harnessTextCall(testCompactPressAnswer), harnessTextCall(testCompactPressSummary))
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, &HarnessAgentSpec{Instructions: instructions}).(*harnessAgent)
	harnessPromptIdle(t, agent, "Plan the rehearsal.")
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(testHarnessContextText(agent), instructions) {
		t.Fatal("the instructions do not lead the agent")
	}
	world.harness.journal = &testCompactPressStoppedJournal{HarnessContextJournal: world.harness.journal, stop: agent.Abort}
	if err := agent.Compact(t.Context(), ""); err != nil {
		t.Fatalf("a stop as the summary went in: %v", err)
	}
	if text := testHarnessContextText(agent); !strings.Contains(text, instructions) || !strings.Contains(text, testCompactPressSummary) {
		t.Fatalf("the context lost the summary or the instructions: %s", text)
	}
}

// A press while a summary works joins it, also where the one who asked first is gone: a session hears at once that the
// summary works, and the daemon finishes it without the session. The model is asked once, and the second press hears the
// end. Pressed again with nothing said since, there is nothing to summarize.
func TestHarnessCompactJoinsTheOneThatWorks(t *testing.T) {
	press := newTestCompactPress(t)
	gone := make(chan struct{})
	params := &HarnessCompactParams{Agent: press.agent.id.String()}
	first, reply := <-press.ask(t, HarnessDaemonMethodCompact, params, gone), &HarnessCompactReply{}
	if first.Error != nil || json.Unmarshal(first.Result, reply) != nil || reply.Done || reply.Compaction == (Id{}) {
		t.Fatalf("the first press answered %s, %+v", first.Result, first.Error)
	}
	<-press.router.called
	press.clock.advance(2 * press.daemon.settings.Local.RequestTimeout)
	close(gone)
	joined, second := make(chan struct{}), make(chan error, 1)
	waits := sync.OnceFunc(func() { close(joined) })
	go func() {
		second <- press.agent.Compact(&testCompactPressContext{Context: t.Context(), waits: waits}, "Keep the room.")
	}()
	select {
	case <-joined:
	case err := <-second:
		t.Fatalf("the second press did not wait for the summary that works: %v", err)
	}
	press.release()
	if err := <-second; err != nil {
		t.Fatalf("the second press: %v", err)
	}
	if made := len(press.router.made()); made != 2 || !press.summarized() {
		t.Fatalf("%d model calls for a prompt and one summary, in place: %t", made, press.summarized())
	}
	params.Instructions = "Keep the room."
	response := <-press.ask(t, HarnessDaemonMethodCompact, params, nil)
	if made := len(press.router.made()); made != 2 || response.Error == nil || response.Error.Message != ErrHarnessNothingToCompact.Error() {
		t.Fatalf("a press with nothing said since made %d model calls and answered %+v", made-2, response.Error)
	}
}

// What the person writes while the summary works starts the next run once it is in place, a prompt and a text for the
// turn alike, in the order in which it came.
func TestHarnessCompactIsFollowedByWhatThePersonWrites(t *testing.T) {
	press := newTestCompactPress(t)
	// the first prompt's own
	press.log.until(t, HarnessEventAgentSettled)
	press.router.script(harnessTextCall("Both are reserved."), harnessTextCall("Nothing to add."))
	answered := press.press(t)
	texts := []string{"Reserve the hall as well.", "And ask for the piano."}
	for i, mode := range []string{HarnessPromptModePrompt, HarnessPromptModeSteer} {
		if response := <-press.ask(t, HarnessDaemonMethodPrompt, &HarnessPromptParams{Agent: press.agent.id.String(), Mode: mode, Text: texts[i]}, nil); response.Error != nil {
			t.Fatalf("a %s while the summary works: %+v", mode, response.Error)
		}
	}
	if _, followUps := press.agent.queues(); !slices.Equal(followUps, texts) || len(press.router.made()) != 2 {
		t.Fatalf("queued %q after %d model calls", followUps, len(press.router.made()))
	}
	press.release()
	if response := <-answered; response.Error != nil {
		t.Fatalf("the summary: %+v", response.Error)
	}
	press.log.until(t, HarnessEventAgentSettled)
	harnessTestIdle(t, press.agent)
	read := testHarnessContextText(press.agent)
	summary, first, second := strings.Index(read, testCompactPressSummary), strings.Index(read, texts[0]), strings.Index(read, texts[1])
	if summary < 0 || first < summary || second < first {
		t.Fatalf("the summary at %d, the texts at %d and %d of %s", summary, first, second, read)
	}
	if _, followUps := press.agent.queues(); len(followUps) != 0 {
		t.Fatalf("still queued: %q", followUps)
	}
}

// A stop of the summary starts nothing, as a stop of a run does: what the person wrote meanwhile stays queued and goes
// with what they send next.
func TestHarnessCompactStoppedKeepsWhatThePersonWrote(t *testing.T) {
	press := newTestCompactPress(t)
	// the first prompt's own
	press.log.until(t, HarnessEventAgentSettled)
	answered := press.press(t)
	ask := func(mode string, text string) {
		t.Helper()
		if response := <-press.ask(t, HarnessDaemonMethodPrompt, &HarnessPromptParams{Agent: press.agent.id.String(), Mode: mode, Text: text}, nil); response.Error != nil {
			t.Fatalf("a %s: %+v", mode, response.Error)
		}
	}
	const kept, next = "Reserve the hall as well.", "And ask for the piano."
	ask(HarnessPromptModePrompt, kept)
	ask(HarnessPromptModeAbort, "")
	if response := <-answered; response.Error == nil || response.Error.Message != errHarnessCompactionStopped.Error() {
		t.Fatalf("a stopped summary answered %s, %+v", response.Result, response.Error)
	}
	harnessTestIdle(t, press.agent)
	if _, followUps := press.agent.queues(); !slices.Equal(followUps, []string{kept}) || len(press.router.made()) != 2 || press.agent.Running() {
		t.Fatalf("queued %q after %d model calls, running %t", followUps, len(press.router.made()), press.agent.Running())
	}
	press.router.script(harnessTextCall("Both are reserved."), harnessTextCall("Nothing to add."))
	ask(HarnessPromptModePrompt, next)
	press.log.until(t, HarnessEventAgentSettled)
	harnessTestIdle(t, press.agent)
	if text := testHarnessContextText(press.agent); !strings.Contains(text, kept) || !strings.Contains(text, next) || !strings.Contains(text, testCompactPressAnswer) {
		t.Fatalf("the agent read %s", text)
	}
}

// Summaries past the share at which the next compaction folds them into one are not folded for a press with nothing said
// since: the model would be paid for what is there. The next compaction of new turns folds them.
func TestHarnessCompactFoldsNoSummariesAlone(t *testing.T) {
	world := newHarnessStrengthTestWorld(t)
	script := newHarnessToolsLoadScript(world)
	world.check.tee.script = world.check.direct.script
	agent := harnessPrefixAgent(t, world, "Keep the build green.")
	resolution, err := world.harness.modelEntry(t.Context(), harnessStrengthTestStrongModel)
	if err != nil {
		t.Fatal(err)
	}
	settings := world.harness.settings
	budget, _ := harnessCompactionThresholds(settings, resolution.Entry.ContextWindow)
	share := settings.CompactionSummaryMergeFraction
	large := strings.Repeat("the build is green again; ", int(float64(budget)*share)*settings.TokenEstimateByteCount/20)
	script.push("The build is red.")
	world.prompt(t, agent, "Look at the build.")
	script.push(large)
	if err := agent.Compact(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if lead := harnessCompactionLeadOf(settings, agent.contextNodes, budget); !lead.merge || lead.summaryCount != 1 {
		t.Fatalf("the summary does not pass the share: %+v", lead)
	}
	calls := len(world.check.tee.called())
	script.push("A summary of the summary.")
	if err := agent.Compact(t.Context(), ""); !errors.Is(err, ErrHarnessNothingToCompact) || len(world.check.tee.called()) != calls {
		t.Fatalf("a press with nothing said since made %d model calls: %v", len(world.check.tee.called())-calls, err)
	}
}
