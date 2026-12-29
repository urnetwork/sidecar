//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// THR-3's ask and THR-5's leftovers: what each Finish has the run go on with, and what closes the thread.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The thread as the store holds it now.
func threadLeftoverTestState(t *testing.T, store *ThreadStore, id Id) *Thread {
	t.Helper()
	version, err := store.Get(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return version.Thread
}

// Has the person choose verb on a thread after seeing its whole effect, and answers the preview.
func threadLeftoverTestChoose(t *testing.T, harness *Harness, verb string, id Id) *ThreadPreview {
	t.Helper()
	choice := &ThreadChoice{Verb: verb, Id: threadReviewId(id)}
	preview, err := harness.PreviewThread(t.Context(), choice)
	if err != nil || preview.Digest == "" {
		t.Fatalf("%s shows %+v, %v", verb, preview, err)
	}
	if err := harness.ApplyThread(t.Context(), choice, preview.Digest, SidecarActConfirmed); err != nil {
		t.Fatalf("%s: %v", verb, err)
	}
	return preview
}

// The person's own ask is the run's next prompt. Its thread is finishing while the run answers, closes with the answer,
// and opens again when the turn is stopped before one.
func TestThreadAskClosesWithTheAnswerThatComes(t *testing.T) {
	const plan = `{"goal":"Review","done":"report","asks":[{"text":"Is the retry safe?"}],"steps":[]}`
	for _, stopped := range []bool{false, true} {
		world := newHarnessThreadTestWorld(t, true)
		t.Cleanup(func() { world.world.clock.Advance(time.Second) })
		harness := world.world.harness
		world.router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan}), harnessTextCall("There is a race."))
		log := harnessCollect(t, world.agent)
		harnessPromptIdle(t, world.agent, "Is the retry safe?")
		log.until(t, HarnessEventAgentSettled)
		ask := world.counted(t)["Is the retry safe?"]
		if ask == nil || ask.What != ThreadWhatAsk {
			t.Fatalf("the ask left %+v", ask)
		}
		held := harnessTextCall("Yes. The retry only repeats a read.")
		held.release = make(chan struct{})
		world.router.script(held)
		preview := threadLeftoverTestChoose(t, harness, ThreadFinish, ask.Id)
		if !slices.Contains(preview.Lines, "Is the retry safe?") {
			t.Fatalf("Finish shows %q", preview.Lines)
		}
		if now := threadLeftoverTestState(t, world.store, ask.Id); now.State != ThreadStateFinishing || now.Close != nil {
			t.Fatalf("the ask closed with its prompt: %+v", now)
		}
		if _, err := harness.PreviewThread(t.Context(), &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(ask.Id)}); !errors.Is(err, ErrThreadReviewChanged) {
			t.Fatalf("the ask was taken twice: %v", err)
		}
		if stopped {
			world.agent.Abort()
		}
		close(held.release)
		log.until(t, HarnessEventAgentSettled)
		now := threadLeftoverTestState(t, world.store, ask.Id)
		if stopped {
			if now.State != ThreadStateOpen || now.Close != nil {
				t.Fatalf("the stopped turn left the ask %+v", now)
			}
			continue
		}
		if now.State != ThreadStateFinished || now.Close.By != ThreadCloserPerson || now.Close.Evidence != ThreadEvidenceAnswer ||
			now.Close.Text != "Yes. The retry only repeats a read." {
			t.Fatalf("the ask closed as %+v", now.Close)
		}
	}
}

// From its agent_settled on a run reads idle everywhere, while its last record may still be leaving for a slow store. An
// ask that the person finishes then isn't refused as one of a busy run: the run goes on with it once it has left, and
// who doesn't wait for that has changed nothing. One that works on it is busy.
func TestThreadAskGoesOnWhileItsRunLeaves(t *testing.T) {
	const plan = `{"goal":"Review","done":"report","asks":[{"text":"Is the retry safe?"}],"steps":[]}`
	world := newHarnessThreadTestWorld(t, true)
	t.Cleanup(func() { world.world.clock.Advance(time.Second) })
	left := make(chan struct{})
	leave := sync.OnceFunc(func() { close(left) })
	t.Cleanup(leave)
	harness, agent := world.world.harness, world.agent.(*harnessAgent)
	world.world.journal.leaving = func() {
		agent.stateLock.Lock()
		leaves := agent.leavesWithLock()
		agent.stateLock.Unlock()
		if !leaves {
			// a turn before the last, whose record leaves while the run goes on
			return
		}
		// a test that fails before it lets the run leave does not hold the program
		select {
		case <-left:
		case <-t.Context().Done():
		}
	}
	held := harnessTextCall("Yes. The retry only repeats a read.")
	held.release = make(chan struct{})
	answer := sync.OnceFunc(func() { close(held.release) })
	t.Cleanup(answer)
	world.router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan}), harnessTextCall("There is a race."), held)
	log := harnessCollect(t, world.agent)
	harnessPromptIdle(t, world.agent, "Is the retry safe?")
	log.until(t, HarnessEventAgentSettled)
	ask := world.counted(t)["Is the retry safe?"]
	if ask == nil || ask.What != ThreadWhatAsk {
		t.Fatalf("the ask left %+v", ask)
	}
	if !world.agent.Running() {
		t.Fatal("the run left before its record did")
	}
	choice := &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(ask.Id)}
	preview, err := harness.PreviewThread(t.Context(), choice)
	if err != nil || preview.Blocked != "" || preview.Digest == "" {
		t.Fatalf("finish shows %+v, %v", preview, err)
	}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if err := harness.ApplyThread(gone, choice, preview.Digest, SidecarActConfirmed); !errors.Is(err, context.Canceled) {
		t.Fatalf("a finish whose caller left while the run leaves: %v", err)
	}
	if now := threadLeftoverTestState(t, world.store, ask.Id); now.State != ThreadStateOpen {
		t.Fatalf("a finish that nobody waited for left the ask %+v", now)
	}
	applied := make(chan error, 1)
	go func() { applied <- harness.ApplyThread(t.Context(), choice, preview.Digest, SidecarActConfirmed) }()
	leave()
	if err := <-applied; err != nil {
		t.Fatalf("a finish while the run leaves: %v", err)
	}
	later, err := world.store.File(t.Context(), &ThreadFileArgs{Thread: &Thread{Kind: ThreadKindWork, What: ThreadWhatLaterList, Title: "later/1",
		Next: "Plan these next, in order: Draw the map", Source: harnessThreadSourceOf(agent.run.Id(), agent.id, agent), Where: ThreadWhere{Message: "later/1"}, Found: true}})
	if err != nil {
		t.Fatal(err)
	}
	preview, err = harness.PreviewThread(t.Context(), &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(later.Version.Thread.Id)})
	if err != nil || preview.BlockedBy == nil || preview.BlockedBy.Id != ThreadBlockedRunBusy || preview.Digest != "" {
		t.Fatalf("finish shows %+v, %v while the run answers", preview, err)
	}
	answer()
	log.until(t, HarnessEventAgentSettled)
	now := threadLeftoverTestState(t, world.store, ask.Id)
	if now.State != ThreadStateFinished || now.Close.Evidence != ThreadEvidenceAnswer || now.Close.Text != "Yes. The retry only repeats a read." {
		t.Fatalf("the ask closed as %+v", now)
	}
}

// A later list and a job's result go on in the run that left them, each closing its own thread alone. A child's branch
// can be dropped without touching it.
func TestThreadLeftoversGoOnInTheirRun(t *testing.T) {
	store, _ := newThreadTestStore(nil)
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Threads: store})
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	world.router.script(harnessTextCall("Stopped here."))
	harnessPromptIdle(t, agent, "Plan the market")
	log.until(t, HarnessEventAgentSettled)
	file := func(what ThreadWhat, next, message string) Id {
		t.Helper()
		filed, err := store.File(t.Context(), &ThreadFileArgs{Thread: &Thread{Kind: ThreadKindWork, What: what, Title: message, Next: next,
			Source: harnessThreadSourceOf(agent.run.Id(), agent.id, agent), Where: ThreadWhere{Message: message}, Found: true}})
		if err != nil {
			t.Fatal(err)
		}
		return filed.Version.Thread.Id
	}
	later := file(ThreadWhatLaterList, "Plan these next, in order: Draw the map; Place the signs", "later/1")
	job := file(ThreadWhatJobResult, "Continue the run with the job result.", "job-1")
	branch := file(ThreadWhatChildBranch, "Fetch the branch, merge it and check the combined changes.", "child-1")

	heard := func() string {
		t.Helper()
		calls := world.router.made()
		messages := calls[len(calls)-1].Messages
		return messages[len(messages)-1].Text()
	}
	world.router.script(harnessTextCall("The map and the signs are done."))
	threadLeftoverTestChoose(t, world.harness, ThreadFinish, later)
	log.until(t, HarnessEventAgentSettled)
	if !strings.Contains(heard(), "Draw the map; Place the signs") {
		t.Fatalf("the run went on with %q", heard())
	}
	if now := threadLeftoverTestState(t, store, later); now.State != ThreadStateFinished || now.Close.Evidence != ThreadEvidenceSettled {
		t.Fatalf("the later list closed as %+v", now)
	}
	for _, id := range []Id{job, branch} {
		if now := threadLeftoverTestState(t, store, id); now.State != ThreadStateOpen {
			t.Fatalf("closing the later list closed %+v", now)
		}
	}

	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.router.script(harnessTextCall("The job passed."))
	threadLeftoverTestChoose(t, world.harness, ThreadFinish, job)
	log.until(t, HarnessEventAgentSettled)
	if !strings.Contains(heard(), "The job's result came after the run ended") {
		t.Fatalf("the run went on with %q", heard())
	}
	if now := threadLeftoverTestState(t, store, job); now.State != ThreadStateFinished || now.Close.Text != "the run went on with the result" {
		t.Fatalf("the job's thread closed as %+v", now)
	}

	threadLeftoverTestChoose(t, world.harness, ThreadDrop, branch)
	if now := threadLeftoverTestState(t, store, branch); now.State != ThreadStateDropped || now.Close.By != ThreadCloserPerson {
		t.Fatalf("the child's branch dropped as %+v", now)
	}
	threadLeftoverTestChoose(t, world.harness, ThreadRestore, branch)
	if now := threadLeftoverTestState(t, store, branch); now.State != ThreadStateOpen {
		t.Fatalf("the child's branch was restored as %+v", now)
	}
}

// A mark of answered is the agent's claim. The mentor's delivery consult names the ask the result skipped, and that ask
// is left open with no mark, though the plan claimed it.
func TestThreadMentorTakesBackAWrongMark(t *testing.T) {
	const plan = `{"goal":"Review","done":"report","asks":[{"text":"Why does it flake?","answered":"in my last message"},{"text":"Is the retry safe?","answered":"in my last message"}],"steps":[]}`
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh))
	store, _ := newThreadTestStore(nil)
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]}, &HarnessArgs{Threads: store})
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, &HarnessAgentSpec{Mentor: "engy-mentor-high"})
	log := harnessCollect(t, agent)
	router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan}), harnessTextCall("There is a race."),
		harnessTextCall("PASS\nUNANSWERED: is the  retry safe?"))
	harnessPromptIdle(t, agent, "Why does it flake? Is the retry safe?")
	events := log.until(t, HarnessEventAgentSettled)
	made := router.made()
	if len(made) != 3 || made[2].Model != "engy-mentor-high" || !harnessThreadTestRequestHolds(made[2], "write a line UNANSWERED:") {
		t.Fatalf("the mentor was asked in %d calls", len(made))
	}
	left := harnessThreadTestLeftOpen(t, events)
	if len(left) != 1 || left[0].What != "ask" || left[0].Title != "Is the retry safe?" || !left[0].Found {
		t.Fatalf("left open %+v", left)
	}
	asks := []AgentWorkAsk{}
	for _, event := range events {
		if event.Type == HarnessEventAgentEnd {
			event.Decode("asks", &asks)
		}
	}
	if len(asks) != 2 || asks[0].Answered != "in my last message" || asks[1].Answered != "" {
		t.Fatalf("the result marks %+v", asks)
	}
}

// The mentor's one delivery consult comes before the last message where the run delivered a first pass, so the result
// that marks an ask is read too, once, and a result with no mark is not.
func TestThreadMentorReadsAMarkMadeAfterTheFirstPass(t *testing.T) {
	const plan = `{"goal":"Review","done":"report","asks":[{"text":"Is the retry safe?","answered":"in my last message"}],"steps":[]}`
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh))
	store, _ := newThreadTestStore(nil)
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]}, &HarnessArgs{Threads: store})
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, &HarnessAgentSpec{Mentor: "engy-mentor-high"}).(*harnessAgent)
	agent.stateLock.Lock()
	agent.mentor.consults, agent.mentor.delivered = 1, true
	agent.stateLock.Unlock()
	log := harnessCollect(t, agent)
	router.script(harnessTextCall("The tests pass."))
	harnessPromptIdle(t, agent, "Run the tests.")
	log.until(t, HarnessEventAgentSettled)
	router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan}), harnessTextCall("There is a race."), harnessTextCall("PASS\nUNANSWERED: Is the retry safe?"))
	harnessPromptIdle(t, agent, "Is the retry safe?")
	left := harnessThreadTestLeftOpen(t, log.until(t, HarnessEventAgentSettled))
	if made := router.made(); len(made) != 4 || made[3].Model != "engy-mentor-high" {
		t.Fatalf("the runs made %d calls", len(made))
	}
	if len(left) != 1 || left[0].Title != "Is the retry safe?" {
		t.Fatalf("left open %+v", left)
	}
}

// The terminal ends a run's result with the mark of each request of the person's.
func TestThreadTerminalShowsEachAskWithItsMark(t *testing.T) {
	ended := NewHarnessAgentEndEvent(nil, false)
	ended.SetField("asks", []AgentWorkAsk{{Text: "Why does it flake?", Answered: "in my last message"}, {Text: "Is the retry safe?\x1b[2J"}})
	terminal := &bytes.Buffer{}
	NewHarnessTerminalRenderer(&HarnessTerminalRendererArgs{Out: terminal}).Render(t.Context(), ended)
	shown := terminal.String()
	claimed := strings.Index(shown, "Claimed answer · Why does it flake? · in my last message")
	if open := strings.Index(shown, "Open request · Is the retry safe?"); claimed < 0 || open < claimed || strings.Contains(shown, "\x1b[2J") {
		t.Fatalf("the terminal shows %q", shown)
	}
}

// A refuted mark stays refuted while the result stands, and a run that repairs its result may mark the ask again.
func TestThreadRefutedMarkNeedsANewAnswer(t *testing.T) {
	marked := func() *harnessThreadCheck {
		return &harnessThreadCheck{asks: []AgentWorkAsk{{Text: "Is the retry safe?", Answered: "in my last message"}}}
	}
	plan := func(answered string) *agentWorkRun {
		return &agentWorkRun{current: &agentWorkGoal{intent: &agentWorkIntent{Asks: []AgentWorkAsk{{Text: "Is the retry safe?", Answered: answered}}}}}
	}
	settings := DefaultAgentWorkSettings()
	for _, test := range []struct {
		stands bool
		mark   string
		want   string
	}{
		{stands: true, mark: "in my last message", want: ""},
		{stands: true, mark: "retry.go", want: "retry.go"},
		{stands: false, mark: "in my last message", want: "in my last message"},
	} {
		check := marked()
		check.refuteAsks([]string{"is the retry safe?", "Who asked?"}, test.stands)
		if check.asks[0].Answered != "" {
			t.Fatal("a refuted mark stayed")
		}
		check.planAsks(plan(test.mark), settings)
		if got := check.asks[0].Answered; got != test.want {
			t.Errorf("stands=%t, marked %q again: %q, want %q", test.stands, test.mark, got, test.want)
		}
	}
	if named := harnessMentorUnanswered("[Mentor m]\nThe ask UNANSWERED: no\n UNANSWERED: \"Is it safe?\"\nUNANSWERED: \n[/Mentor]"); !slices.Equal(named, []string{"Is it safe?"}) {
		t.Fatalf("the advice names %q", named)
	}
}

// Work saved from a workspace is one thread, its branch's: those of the folder close with it, and no other thread does.
func TestThreadSavedWorkspaceClosesItsFoldersThreads(t *testing.T) {
	store, _ := newThreadTestStore(nil)
	runId := NewId()
	file := func(what ThreadWhat, repository, title string) *Thread {
		t.Helper()
		filed, err := store.File(t.Context(), &ThreadFileArgs{Thread: &Thread{Kind: ThreadKindWork, What: what, Title: title, Next: "commit them",
			Source: ThreadSource{Kind: ThreadSourceRun, RunId: &runId}, Where: ThreadWhere{Repository: repository, Worktree: repository}, Found: true}, Source: RecordSourceObserved})
		if err != nil {
			t.Fatal(err)
		}
		return filed.Version.Thread
	}
	saved, other := file(ThreadWhatUncommitted, "/work/app", "changes in app"), file(ThreadWhatUncommitted, "/work/site", "changes in site")
	if err := threadsCloseSaved(t.Context(), store, []*Thread{saved}, "ur/run/open"); err != nil {
		t.Fatal(err)
	}
	if now := threadLeftoverTestState(t, store, saved.Id); now.State != ThreadStateFinished || now.Close.By != ThreadCloserEvidence || now.Close.Text != "saved on ur/run/open" {
		t.Fatalf("the saved folder's thread is %+v", now)
	}
	if now := threadLeftoverTestState(t, store, other.Id); now.State != ThreadStateOpen {
		t.Fatalf("the other folder's thread is %+v", now)
	}
}
