//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// THR-1 to THR-4 and THR-13's end check at both strengths (INTEGRATION.md §11.3.24), over a scripted model: a strong run
// with a branch it left unpushed and a question in its last message gets one follow-up, files the branch, and the
// Harness files the rest, marked found; a weak run gets no follow-up and the Harness files it all; neither loops; a
// stopped run's waiting question is filed; agent_end lists what was left. And thread_file's and threads_list's rules.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A world whose agent's workspace holds a clone with branch fix-cache one commit ahead of anything pushed.
type harnessThreadTestWorld struct {
	world  *harnessTestWorld
	store  *ThreadStore
	router *harnessScriptedRouter
	agent  HarnessAgent
	clone  string
}

// Give one agent a thread store and a scripted model in the requested strength, with every tool where none is named.
func newHarnessThreadTestWorld(t *testing.T, weak bool, agentTools ...string) *harnessThreadTestWorld {
	t.Helper()
	return newHarnessThreadTestWorldOn(t, weak, &HarnessArgs{}, agentTools...)
}

// As newHarnessThreadTestWorld, over args for what the threads don't set.
func newHarnessThreadTestWorldOn(t *testing.T, weak bool, args *HarnessArgs, agentTools ...string) *harnessThreadTestWorld {
	t.Helper()
	// the catalog's entry names the mode, as the verified record would
	manifest := testInferManifest()
	manifest.Models[0].Measured = true
	manifest.Models[0].HarnessStrength = HarnessStrengthStrong
	if weak {
		manifest.Models[0].HarnessStrength = HarnessStrengthWeak
	}
	router := newHarnessScriptedRouter(t)
	router.catalog = testInferLocalCatalog(t, manifest, testInferDevice("linux/amd64", InferDeviceClassLaptop, 24, false))
	store, _ := newThreadTestStore(nil)
	tools := map[string]*HarnessToolSpec{
		AgentToolWorkPlan:     harnessToolSpecs[AgentToolWorkPlan],
		HarnessToolThreadFile: harnessToolSpecs[HarnessToolThreadFile], HarnessToolThreadsList: harnessToolSpecs[HarnessToolThreadsList],
	}
	// the router admits each call as a binding router does, so the agent runs in its entry's mode
	args.Router, args.Threads = &harnessAskModeRouter{harnessScriptedRouter: router}, store
	world := newHarnessTestWorld(t, router, tools, args)
	agent := world.agent(t, &HarnessAgentSpec{Model: "local-gemma-4-e2b-off", Tools: agentTools})
	native := agent.(*harnessAgent)
	if native.weakHarness() != weak {
		t.Fatalf("the agent's strength is weak %v, want %v", native.weakHarness(), weak)
	}
	remote := filepath.Join(t.TempDir(), "remote.git")
	threadTestGit(t, filepath.Dir(remote), "init", "-q", "--bare", "-b", "main", remote)
	clone := filepath.Join(native.workspace.HostPath(), "app")
	threadTestGit(t, native.workspace.HostPath(), "clone", "-q", remote, clone)
	threadTestWrite(t, clone, "main.txt", "main\n")
	threadTestGit(t, clone, "add", "main.txt")
	threadTestGit(t, clone, "commit", "-q", "-m", "main")
	threadTestGit(t, clone, "push", "-q", "origin", "main")
	threadTestGit(t, clone, "checkout", "-q", "-b", "fix-cache")
	threadTestWrite(t, clone, "cache.txt", "fixed\n")
	threadTestGit(t, clone, "add", "cache.txt")
	threadTestGit(t, clone, "commit", "-q", "-m", "fix the cache")
	return &harnessThreadTestWorld{world: world, store: store, router: router, agent: agent, clone: clone}
}

// The counted threads, by title.
func (self *harnessThreadTestWorld) counted(t *testing.T) map[string]*Thread {
	t.Helper()
	versions, err := self.store.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	counted := map[string]*Thread{}
	for _, version := range versions {
		if version.Thread.State.Counted() {
			counted[version.Thread.Title] = version.Thread
		}
	}
	return counted
}

// The leftOpen list an agent_end carries.
func harnessThreadTestLeftOpen(t *testing.T, events []*HarnessEvent) []*HarnessThreadView {
	t.Helper()
	for at := len(events) - 1; 0 <= at; at-- {
		if events[at].Type != HarnessEventAgentEnd {
			continue
		}
		leftOpen := []*HarnessThreadView{}
		if !events[at].Decode(harnessThreadsLeftOpenMember, &leftOpen) {
			return nil
		}
		return leftOpen
	}
	t.Fatal("no agent_end")
	return nil
}

// Whether a request's messages hold text.
func harnessThreadTestRequestHolds(request *InferRequest, text string) bool {
	encoded, err := json.Marshal(request.Messages)
	return err == nil && strings.Contains(string(encoded), text)
}

// §49.6. The end check's follow-up is answered after the run's delivery passed, and that answer has a review of its own:
// until then a later item leaves it one of the two checks.
func TestThreadEndCheckAnswerKeepsItsReview(t *testing.T) {
	world := newHarnessThreadTestWorld(t, false)
	t.Cleanup(func() { world.world.clock.Advance(time.Second) })
	native := world.agent.(*harnessAgent)
	selection, err := native.harness.modelEntry(t.Context(), native.currentModel())
	if err != nil {
		t.Fatal(err)
	}
	judged := []bool{}
	hook := testTurnStartHook(func(agent *harnessAgent) {
		if agent.reviewer != nil {
			return
		}
		agent.reviewer = &harnessDeliveryReviewer{agent: agent, model: selection, budget: &harnessReviewBudget{}, dispatch: func(ctx context.Context, request *InferRequest, expected *InferCatalogResolution, receive func(*InferEvent)) error {
			judged = append(judged, agent.reviewer.judged)
			receive(&InferEvent{Kind: InferEventText, Text: `{"pass":true,"severity":"none","criteria":["Fixed?"],"reasons":[]}`})
			receive(&InferEvent{Kind: InferEventUsage, Usage: &InferUsage{}})
			receive(&InferEvent{Kind: InferEventEnd})
			return nil
		}}
		agent.reviewer.task.Task.Request = "Fix the cache."
	})
	native.harness.turnHooks = append(native.harness.turnHooks, hook)
	world.router.script(harnessTextCall("I fixed the cache on branch fix-cache."), harnessTextCall("I leave the push to you."))
	log := harnessCollect(t, world.agent)
	if err := world.agent.Prompt(t.Context(), "Fix the cache.", nil); err != nil {
		t.Fatal(err)
	}
	events, failure := log.until(t, HarnessEventAgentSettled), ""
	events[len(events)-1].Decode("errorMessage", &failure)
	if err := world.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if calls := len(world.router.made()); calls != 2 || !slices.Equal(judged, []bool{false, false}) || failure != "" {
		t.Fatalf("%d model calls, the reviews came with the delivery behind them: %v, and the run ended with %q", calls, judged, failure)
	}
}

// §49.6, §49.12. A run whose delivery failed its review once and passed the next has used both checks. The answer to the end
// check's follow-up changes nothing, so the run ends on that delivery, and says that nobody reviewed its last answer.
func TestThreadEndCheckAnswerWithNoCheckLeft(t *testing.T) {
	const fail = `{"pass":false,"severity":"major","criteria":["Fixed?"],"reasons":[{"criterion":"Fixed?","finding":"It is not.","evidence":"the answer"}]}`
	world := newHarnessThreadTestWorld(t, false)
	t.Cleanup(func() { world.world.clock.Advance(time.Second) })
	native := world.agent.(*harnessAgent)
	selection, err := native.harness.modelEntry(t.Context(), native.currentModel())
	if err != nil {
		t.Fatal(err)
	}
	shown := []string{}
	native.harness.turnHooks = append(native.harness.turnHooks, testTurnStartHook(func(agent *harnessAgent) {
		if agent.reviewer == nil {
			agent.reviewer = &harnessDeliveryReviewer{agent: agent, model: selection, budget: &harnessReviewBudget{},
				dispatch: testReviewDispatch(&shown, fail, `{"pass":true,"severity":"none","criteria":["Fixed?"],"reasons":[]}`)}
			agent.reviewer.task.Task.Request = "Fix the cache."
		}
	}))
	world.router.script(harnessTextCall("I looked at the cache."), harnessTextCall("I fixed the cache on branch fix-cache."), harnessTextCall("I leave the push to you."))
	log := harnessCollect(t, world.agent)
	if err := world.agent.Prompt(t.Context(), "Fix the cache.", nil); err != nil {
		t.Fatal(err)
	}
	events, stop, failure := log.until(t, HarnessEventAgentSettled), "", ""
	stop = harnessStopReason(events[len(events)-1])
	events[len(events)-1].Decode("errorMessage", &failure)
	if err := world.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if calls := len(world.router.made()); calls != 3 || len(shown) != 2 || stop != HarnessStopEnded || failure != "" {
		t.Fatalf("%d model calls, %d checks, and the run ended with %s, %q", calls, len(shown), stop, failure)
	}
	if detail := native.lastCheck.detail; !strings.HasSuffix(detail, harnessReviewAnswerSpent) {
		t.Fatalf("the run says %q", detail)
	}
}

// A strong run gets one reminder before the harness files any remaining work.
func TestThreadEndCheckStrongSendsOneFollowUpThenFilesTheRest(t *testing.T) {
	world := newHarnessThreadTestWorld(t, false)
	t.Cleanup(func() { world.world.clock.Advance(time.Second) })
	// The strong agent commits its first pass before thread_file, in the same follow-up.
	const plan = `{"goal":"Fix the cache","done":"Record the remaining push","first_pass":["file"],"deadline":"in an hour","steps":[{"id":"file","title":"File the unpushed branch","state":"doing"}]}`
	filing := `{"threads":[{"kind":"work","title":"fix-cache: 1 commit not pushed","why":"the task asked for the fix, not the push","next":"push fix-cache","where":{"repository":"app","branch":"fix-cache"}}]}`
	world.router.script(
		harnessTextCall("I fixed the cache on branch fix-cache.\n\nShould I merge it into main?"),
		harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan}, [3]string{"call_1", HarnessToolThreadFile, filing}),
		harnessTextCall("Filed what I left."),
	)
	log := harnessCollect(t, world.agent)
	if err := world.agent.Prompt(context.Background(), "Fix the cache.", nil); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventAgentSettled)
	requests := world.router.made()
	if len(requests) != 3 {
		t.Fatalf("%d model calls, want 3: one follow-up, never a loop", len(requests))
	}
	followUp := "Before you finish, 2 things are left open: branch fix-cache isn't pushed, and your last message asks a question. File each with thread_file and say why it's left. Don't merge, push or delete anything for this."
	if !harnessThreadTestRequestHolds(requests[1], followUp) || harnessThreadTestRequestHolds(requests[0], "Before you finish, 2") {
		t.Fatal("the second call does not carry the follow-up")
	}
	if !harnessThreadTestRequestHolds(requests[0], "Before you finish, account for what you leave.") {
		t.Fatal("the strong harness's prompt lacks the taught paragraph")
	}
	work, err := world.world.harness.WorkState(world.agent.Id(), world.agent.Run().Id())
	if err != nil || work == nil || work.Work == nil || work.Work.Goal != "Fix the cache" {
		t.Fatalf("missing committed plan before the thread filing: %v", err)
	}
	counted := world.counted(t)
	branch := counted["fix-cache: 1 commit not pushed"]
	if branch == nil || branch.Found || branch.What != ThreadWhatUnpushed || branch.Why != "the task asked for the fix, not the push" ||
		branch.Where.Repository != world.clone || branch.Where.Oid == nil {
		t.Fatalf("the agent's filing met the scan's finding: %+v", branch)
	}
	question := counted["Should I merge it into main?"]
	if question == nil || !question.Found || question.Kind != ThreadKindQuestion || question.What != ThreadWhatProse {
		t.Fatalf("the question left in the last message: %+v", question)
	}
	if len(counted) != 2 {
		t.Fatalf("%d threads, want 2: %v", len(counted), counted)
	}
	leftOpen := harnessThreadTestLeftOpen(t, events)
	if len(leftOpen) != 2 {
		t.Fatalf("agent_end's leftOpen: %+v", leftOpen)
	}
	threadEvents := 0
	for _, event := range events {
		if event.Type == HarnessEventThread {
			threadEvents += 1
		}
	}
	if threadEvents < 2 {
		t.Fatalf("%d thread events", threadEvents)
	}
}

// The follow-up comes after an answer that needed no plan, so the filing it asks for needs none either. The first write
// of a prompt still does.
func TestThreadEndCheckFollowUpNeedsNoPlan(t *testing.T) {
	world := newHarnessThreadTestWorld(t, false)
	t.Cleanup(func() { world.world.clock.Advance(time.Second) })
	filing := func(title string) string {
		return `{"threads":[{"kind":"work","title":"` + title + `","why":"you merge it","next":"push fix-cache","where":{"repository":"app","branch":"fix-cache"}}]}`
	}
	log := harnessCollect(t, world.agent)
	world.router.script(
		harnessTextCall("The cache is on branch fix-cache."),
		harnessToolsCall([3]string{"asked", HarnessToolThreadFile, filing("fix-cache waits")}),
		harnessTextCall("Filed what I left."),
	)
	if err := world.agent.Prompt(context.Background(), "Where is the cache?", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	if requests := world.router.made(); len(requests) != 3 {
		t.Fatalf("%d model calls, want 3", len(requests))
	}
	counted := world.counted(t)
	if branch := counted["fix-cache waits"]; len(counted) != 1 || branch == nil || branch.Found || branch.Why != "you merge it" {
		t.Fatalf("the agent's filing: %+v", counted)
	}
	world.router.script(
		harnessToolsCall([3]string{"unasked", HarnessToolThreadFile, filing("fix-cache still waits")}),
		harnessTextCall("It is as it was."),
	)
	if err := world.agent.Prompt(context.Background(), "And now?", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	if requests := world.router.made(); len(requests) != 5 || !harnessThreadTestRequestHolds(requests[4], errHarnessFirstPass.Error()) {
		t.Fatalf("%d model calls, or the prompt's first write went without a plan", len(requests))
	}
	if counted := world.counted(t); counted["fix-cache waits"] == nil {
		t.Fatalf("the refused filing changed the thread: %+v", counted)
	}
}

// A strong agent launched without thread_file is not asked for that call: its open work is filed for it.
func TestThreadEndCheckFilesForAnAgentWithoutThreadFile(t *testing.T) {
	world := newHarnessThreadTestWorld(t, false, HarnessToolThreadsList)
	world.router.script(harnessTextCall("I read the cache."))
	log := harnessCollect(t, world.agent)
	if err := world.agent.Prompt(context.Background(), "Read the cache.", nil); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventAgentSettled)
	if requests := world.router.made(); len(requests) != 1 {
		t.Fatalf("%d model calls: an agent without thread_file was asked to file", len(requests))
	}
	branch := world.counted(t)["fix-cache: 1 commit not pushed"]
	if branch == nil || !branch.Found || len(harnessThreadTestLeftOpen(t, events)) != 1 {
		t.Fatalf("the Harness's own filing: %+v", branch)
	}
}

// A weak run records open work without another model turn.
func TestThreadEndCheckWeakFilesItselfWithoutAFollowUp(t *testing.T) {
	world := newHarnessThreadTestWorld(t, true)
	world.router.script(harnessTextCall("Done. Want me to push it?"))
	log, threads := harnessCollect(t, world.agent), world.store.log.(*threadTestLog)
	var events []*HarnessEvent
	threads.readsBounded(t, func() {
		if err := world.agent.Prompt(context.Background(), "Fix the cache.", nil); err != nil {
			t.Fatal(err)
		}
		events = log.until(t, HarnessEventAgentSettled)
	})
	requests := world.router.made()
	if len(requests) != 1 {
		t.Fatalf("%d model calls: a weak harness gets no follow-up", len(requests))
	}
	if harnessThreadTestRequestHolds(requests[0], "Before you finish, account for what you leave.") {
		t.Fatal("a weak harness got the taught paragraph")
	}
	counted := world.counted(t)
	branch, question := counted["fix-cache: 1 commit not pushed"], counted["Want me to push it?"]
	if branch == nil || !branch.Found || question == nil || !question.Found || len(counted) != 2 {
		t.Fatalf("the Harness's own filings: %v", counted)
	}
	if len(harnessThreadTestLeftOpen(t, events)) != 2 {
		t.Fatal("agent_end lists nothing left open")
	}
	// A new message from the person answers the question in view but leaves the branch alone.
	world.router.script(harnessTextCall("Nothing else to do."))
	threads.readsBounded(t, func() {
		harnessPromptIdle(t, world.agent, "Leave it here.")
		log.until(t, HarnessEventAgentSettled)
	})
	if next := world.counted(t); len(next) != 1 || next[branch.Title] == nil || next[branch.Title].Id != branch.Id {
		t.Fatalf("a second prompt should leave the branch alone: %v", next)
	}
	held, err := world.store.Get(t.Context(), question.Id)
	if err != nil || held.Thread.State != ThreadStateFinished || held.Thread.Close == nil ||
		held.Thread.Close.Evidence != ThreadEvidenceNextMessage || held.Thread.Close.Text != "Leave it here." {
		t.Fatalf("next message evidence: %+v, %v", held, err)
	}
}

// Keep the canceled question and its default choice when a run stops.
func TestThreadEndCheckFilesAStoppedRunsQuestion(t *testing.T) {
	world := newHarnessThreadTestWorld(t, true)
	native := world.agent.(*harnessAgent)
	recommended := 0
	world.world.harness.threads.questionStopped(&HarnessQuestionRequest{
		Id: NewId(), AgentId: native.id, RunId: native.run.Id(),
		Questions: []HarnessQuestion{{Question: "Which cache size?", Header: "Size", Recommended: &recommended,
			Options: []HarnessQuestionOption{{Label: "64 MiB"}, {Label: "128 MiB"}}}},
	})
	var views []*HarnessThreadView
	world.store.log.(*threadTestLog).readsBounded(t, func() {
		views = native.threadsLeftOpen(nil, &harnessRunEnd{stopReason: HarnessStopAborted, aborted: true})
	})
	counted := world.counted(t)
	asked := counted["Which cache size?"]
	if asked == nil || asked.What != ThreadWhatAsked || asked.Found || asked.DefaultChoice != "64 MiB" {
		t.Fatalf("the stopped run's question: %+v", asked)
	}
	if len(views) != 2 {
		t.Fatalf("leftOpen of a stopped run: %+v", views)
	}
	// backgrounded is no end
	if views := native.threadsLeftOpen(nil, &harnessRunEnd{stopReason: HarnessStopBackgrounded}); views != nil {
		t.Fatalf("a backgrounded run listed %+v", views)
	}
}

// Reject invalid filings before they can change the thread store.
func TestThreadFileToolHoldsItsBounds(t *testing.T) {
	settings := DefaultThreadSettings()
	many := []string{}
	for at := range 21 {
		many = append(many, fmt.Sprintf(`{"kind":"work","title":"t%d","why":"w"}`, at))
	}
	for name, args := range map[string]string{
		"too many":     `{"threads":[` + strings.Join(many, ",") + `]}`,
		"none":         `{"threads":[]}`,
		"long title":   `{"threads":[{"kind":"work","title":"` + strings.Repeat("x", 121) + `","why":"w"}]}`,
		"no why":       `{"threads":[{"kind":"question","title":"t","why":""}]}`,
		"kind":         `{"threads":[{"kind":"problem","title":"t","why":"w"}]}`,
		"work default": `{"threads":[{"kind":"work","title":"t","why":"w","default":"d"}]}`,
		"unknown":      `{"threads":[{"kind":"work","title":"t","why":"w","state":"finished"}]}`,
		"control":      `{"threads":[{"kind":"work","title":"t\u0007","why":"w"}]}`,
	} {
		if _, err := harnessDecodeThreadFilings([]byte(args), settings); !errors.Is(err, ErrThreadInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	filings, err := harnessDecodeThreadFilings([]byte(`{"threads":[{"kind":"question","title":"Which size?","why":"only you know","default":"64 MiB"}]}`), settings)
	if err != nil || len(filings) != 1 {
		t.Fatalf("%v, %v", filings, err)
	}
	// with no store, both tools fail closed
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{HarnessToolThreadFile: harnessToolSpecs[HarnessToolThreadFile]}, nil)
	tool := &harnessThreadFileTool{harness: world.harness}
	if _, err := tool.Execute(context.Background(), "call", []byte(`{"threads":[]}`), nil); !errors.Is(err, ErrHarnessThreadsUnavailable) {
		t.Fatalf("no store: %v", err)
	}
	list := &harnessThreadsListTool{harness: world.harness}
	if _, err := list.Execute(context.Background(), "call", nil, nil); !errors.Is(err, ErrHarnessThreadsUnavailable) {
		t.Fatalf("no store: %v", err)
	}
}

// The default list retains a dropped entry and marks its state alongside the title.
func TestThreadsListShowsDroppedAndFlagsUntrustedTitles(t *testing.T) {
	world := newHarnessThreadTestWorld(t, true)
	native := world.agent.(*harnessAgent)
	runId := native.run.Id()
	source := harnessThreadSourceOf(runId, native.id, native)
	open := &Thread{Kind: ThreadKindQuestion, What: ThreadWhatProse, Source: source, Title: "Which size?"}
	dropped := &Thread{Kind: ThreadKindQuestion, What: ThreadWhatProse, Source: source, Title: "Which name?"}
	for _, thread := range []*Thread{open, dropped} {
		if _, err := world.store.File(context.Background(), &ThreadFileArgs{Thread: thread}); err != nil {
			t.Fatal(err)
		}
	}
	counted := world.counted(t)
	if _, err := world.store.Close(context.Background(), counted["Which name?"].Id, ThreadStateDropped,
		&ThreadClose{By: ThreadCloserPerson, AtMillis: world.store.Now().UnixMilli(), Evidence: ThreadEvidenceDropped}, RecordSourceApprover); err != nil {
		t.Fatal(err)
	}
	call := NewHarnessCall(&HarnessCallArgs{Run: native.run, ToolName: HarnessToolThreadsList, ToolCallId: "call", Workspace: native.workspace})
	result, err := (&harnessThreadsListTool{harness: world.world.harness}).Execute(harnessCallContext(context.Background(), call), "call", []byte(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	testHarnessAnswer(HarnessToolThreadsList, result)
	lines := strings.Split(result.Text, "\n")
	if len(lines) != 2 || !slices.ContainsFunc(lines, func(line string) bool {
		return strings.Contains(line, "Which name?") && strings.HasSuffix(line, "[dropped]")
	}) ||
		result.Trust != HarnessToolTrusted {
		t.Fatalf("threads_list: %q, %s", result.Text, result.Trust)
	}
}

// Extract unanswered closing questions while ignoring quotations and code.
func TestThreadProseCheckIsPrecise(t *testing.T) {
	settings := DefaultThreadSettings()
	for text, want := range map[string][]string{
		"Done.\n\n> Should I merge it?":          nil,
		"Done.\n\n“Should I merge it?”":          nil,
		"Done.\n\n\"Should I merge it?\"":        nil,
		"Done.\n\n```\nWant me to publish?\n```": nil,

		"Done.\n\nShould I merge it? Want me to push it?":                {"Should I merge it?", "Want me to push it?"},
		"Should I merge it?\n\nDone, it is merged.":                      nil,
		"Done. Is the cache faster? It is, by 2x.":                       nil,
		"I wondered: why does it fail? Because the key changed.":         nil,
		"All set.\n\n**Would you like** me to open a pull request?":      {"Would you like me to open a pull request?"},
		"Done.\n\n- Do you want the old cache kept?":                     {"Do you want the old cache kept?"},
		"Tests pass. Shall we ship it? Let me know if you want changes.": {"Shall we ship it?"},
		"Done. Which do you prefer, the flag or the setting?":            {"Which do you prefer, the flag or the setting?"},
		"Done. Should it be faster? It is.":                              nil,
	} {
		if got := harnessThreadProseQuestions(text, settings); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

// Expose the instructions only in the strong harness with a working store.
func TestThreadsTaughtOnlyInTheStrongHarness(t *testing.T) {
	store, _ := newThreadTestStore(nil)
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Threads: store})
	if !strings.HasPrefix(world.harness.withThreadGuidance(HarnessStrengthStrong, HarnessModelSettings{}, "skill"), harnessThreadsTaught) {
		t.Fatal("the strong harness's prompt lacks §36.10's paragraph")
	}
	if strings.Contains(world.harness.withThreadGuidance(HarnessStrengthWeak, HarnessModelSettings{}, "skill"), "account for what you leave") {
		t.Fatal("a weak harness got §36.10's paragraph")
	}
	if without := newHarnessTestWorld(t, nil, nil, nil); without.harness.threadsTaught() != "" {
		t.Fatal("a Harness with no thread store teaches thread_file")
	}
}

// One declared question cannot hide another, including at an interrupted follow-up.
func TestThreadEndCheckMatchesTheQuestionItFiled(t *testing.T) {
	world := newHarnessThreadTestWorld(t, true)
	filing := `{"threads":[{"kind":"question","title":"Which release?","why":"choose a release"}]}`
	world.router.script(harnessToolsCall([3]string{"file", HarnessToolThreadFile, filing}), harnessTextCall("Done. Want me to push it?"))
	if err := world.agent.Prompt(t.Context(), "Fix the cache.", nil); err != nil {
		t.Fatal(err)
	}
	if err := world.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	counted := world.counted(t)
	if counted["Which release?"] == nil || counted["Want me to push it?"] == nil || !counted["Want me to push it?"].Found {
		t.Fatalf("left open: %+v", counted)
	}
}

// The person's next message answers what the run said to them. A question the agent filed and left unsaid was never in
// their view, so it stays open through every message until they answer or drop it.
func TestThreadNextMessageAnswersOnlyWhatTheRunSaid(t *testing.T) {
	world := newHarnessThreadTestWorld(t, true)
	filing := `{"threads":[{"kind":"question","title":"Which release?","why":"choose a release"},{"kind":"question","title":"Which color?","why":"choose a color"}]}`
	world.router.script(harnessToolsCall([3]string{"file", HarnessToolThreadFile, filing}), harnessTextCall("Two questions wait for you. Which color?"))
	log := harnessCollect(t, world.agent)
	harnessPromptIdle(t, world.agent, "Fix the cache.")
	log.until(t, HarnessEventAgentSettled)
	if counted := world.counted(t); counted["Which release?"] == nil || counted["Which color?"] == nil {
		t.Fatalf("the agent filed %v", counted)
	}
	for _, message := range []string{"Blue.", "Now rest."} {
		world.router.script(harnessTextCall("Settled."))
		harnessPromptIdle(t, world.agent, message)
		log.until(t, HarnessEventAgentSettled)
		counted := world.counted(t)
		if counted["Which release?"] == nil || counted["Which color?"] != nil {
			t.Fatalf("after %q these are open: %v", message, counted)
		}
	}
}

// The last plan marks each ask it answered. Clearing the plan cannot silently dispose of an earlier ask.
func TestThreadEndCheckKeepsTheUnansweredAsk(t *testing.T) {
	world := newHarnessThreadTestWorld(t, false)
	// Publish the last coalesced work update before the Harness closes.
	t.Cleanup(func() { world.world.clock.Advance(time.Second) })
	first := `{"goal":"Review","done":"report","asks":[{"text":"Is the retry safe?"},{"text":"Why does it flake?"}],"steps":[]}`
	last := `{"goal":"Review","done":"report","asks":[{"text":"Why does it flake?","answered":"last message"}],"steps":[]}`
	world.router.script(harnessToolsCall([3]string{"first", AgentToolWorkPlan, first}), harnessToolsCall([3]string{"last", AgentToolWorkPlan, last}),
		harnessTextCall("There is a race."), harnessTextCall("Filed the remaining work."))
	log := harnessCollect(t, world.agent)
	if err := world.agent.Prompt(t.Context(), "Is the retry safe? Why does it flake?", nil); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventAgentSettled)
	made := world.router.made()
	if len(made) != 4 || !harnessThreadTestRequestHolds(made[3], "1 unanswered ask") {
		t.Fatalf("wanted the one unanswered ask in the follow-up, %d calls", len(made))
	}
	counted := world.counted(t)
	ask := counted["Is the retry safe?"]
	if ask == nil || !ask.Found || ask.What != ThreadWhatAsk || counted["Why does it flake?"] != nil {
		t.Fatalf("left open: %v", counted)
	}
	for _, event := range events {
		if event.Type == HarnessEventAgentEnd {
			var asks []struct {
				Text     string
				Answered string
			}
			if !event.Decode("asks", &asks) || len(asks) != 2 || asks[0].Text != ask.Title || asks[1].Answered != "last message" {
				t.Fatalf("ask marks: %+v", asks)
			}
			return
		}
	}
	t.Fatal("missing end")
}
