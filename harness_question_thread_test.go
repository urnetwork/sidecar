//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// THR-1's question that outlives its run: filed once at the end, answered, withdrawn or dropped with the evidence, on
// the run's own device and from another of the person's.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// A run that ended while its one question waits, and the closes its thread store hears.
type harnessQuestionThreadWorld struct {
	*harnessTestWorld
	store  *ThreadStore
	agent  *harnessAgent
	log    *harnessEventLog
	closed chan *ThreadVersion
	thread *Thread
	card   *HarnessQuestionRequest
}

// Runs one prompt whose reply comes with its question still unanswered.
func newHarnessQuestionThreadWorld(t *testing.T) *harnessQuestionThreadWorld {
	t.Helper()
	store, _ := newThreadTestStore(nil)
	return newHarnessQuestionThreadWorldOn(t, store, store)
}

// newHarnessQuestionThreadWorld's, whose Harness reaches store through reached.
func newHarnessQuestionThreadWorldOn(t *testing.T, store *ThreadStore, reached HarnessThreads) *harnessQuestionThreadWorld {
	t.Helper()
	world := &harnessQuestionThreadWorld{store: store, closed: make(chan *ThreadVersion, 8),
		harnessTestWorld: newHarnessTestWorld(t, nil, testHarnessAskTools(), &HarnessArgs{Threads: reached})}
	t.Cleanup(store.AddListener(func(version *ThreadVersion) {
		if !version.Thread.State.Counted() {
			world.closed <- version
		}
	}))
	world.agent = world.harnessTestWorld.agent(t, nil).(*harnessAgent)
	world.log = harnessCollect(t, world.agent)
	t.Cleanup(world.harness.UiBroker().AttachPerson(world.agent.run.Id()))
	world.router.script(harnessToolsCall([3]string{"ask", HarnessToolAskPerson, testHarnessAskArguments}), harnessTextCall("Going on with text."))
	harnessPromptIdle(t, world.agent, "Prepare the report.")
	events := world.log.until(t, HarnessEventAgentSettled)
	if left := harnessThreadTestLeftOpen(t, events); len(left) != 1 || left[0].What != "asked" || left[0].Default != "Text" {
		t.Fatalf("the run's end lists %+v", left)
	}
	if !slices.ContainsFunc(events, func(event *HarnessEvent) bool { return event.Type == HarnessEventThread }) {
		t.Fatal("no thread event files the question")
	}
	cards := world.harness.PendingQuestions(world.agent.id, world.agent.run.Id())
	threads := world.counted(t)
	if len(cards) != 1 || len(threads) != 1 || threads[0].What != ThreadWhatAsked || threads[0].Found ||
		threads[0].Where.Message != harnessQuestionThreadMessage(cards[0].Id, 0) {
		t.Fatalf("the waiting question left %d cards and the threads %+v", len(cards), threads)
	}
	world.card, world.thread = cards[0], threads[0]
	return world
}

// The counted threads.
func (self *harnessQuestionThreadWorld) counted(t *testing.T) []*Thread {
	t.Helper()
	versions, err := self.store.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	counted := []*Thread{}
	for _, version := range versions {
		if version.Thread.State.Counted() {
			counted = append(counted, version.Thread)
		}
	}
	return counted
}

// The thread's close, once the store writes it.
func (self *harnessQuestionThreadWorld) close(t *testing.T) *Thread {
	t.Helper()
	select {
	case version := <-self.closed:
		if version.Thread.Id != self.thread.Id || len(self.counted(t)) != 0 {
			t.Fatalf("closed %+v with %d still open", version.Thread, len(self.counted(t)))
		}
		return version.Thread
	case <-time.After(60 * time.Second):
		t.Fatal("the question's thread never closed")
		return nil
	}
}

// The review counts a waiting question once: its card, which stands for the thread it was filed as.
func TestThreadReviewShowsAWaitingQuestionOnce(t *testing.T) {
	world := newHarnessQuestionThreadWorld(t)
	review, err := world.harness.ThreadReview(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if review.Questions != 1 || len(review.Groups) != 1 || review.Groups[0].Name != "Waiting on you" || len(review.Groups[0].Rows) != 1 {
		t.Fatalf("the review shows %+v", review)
	}
	if row := review.Groups[0].Rows[0]; row.Question == nil || row.Question.Id != world.card.Id || row.Id != threadReviewId(world.card.Id) {
		t.Fatalf("the review's row %+v", row)
	}
}

// The person answers on the thread: the whole answer is shown first, the idle run goes on with it, and the thread
// closes with it as evidence.
func TestThreadWaitingQuestionClosesWithTheAnswer(t *testing.T) {
	for _, byThread := range []bool{true, false} {
		world := newHarnessQuestionThreadWorld(t)
		id := world.card.Id
		if byThread {
			id = world.thread.Id
		}
		choice := &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(id)}
		card, err := world.harness.PreviewThread(t.Context(), choice)
		if err != nil || card.Need != "answers" || card.Digest != "" || card.Question == nil {
			t.Fatalf("the card %+v, %v", card, err)
		}
		choice.Recommended = true
		preview, err := world.harness.PreviewThread(t.Context(), choice)
		if err != nil || preview.Digest == "" || !slices.Contains(preview.Lines, "Text") || !slices.Contains(preview.Lines, "A short message") {
			t.Fatalf("the recommended answer shows %+v, %v", preview, err)
		}
		// the same preview and digest for the id's other form: what is shown in one is confirmed in the other
		dashed := *choice
		dashed.Id = id.String()
		if other, err := world.harness.PreviewThread(t.Context(), &dashed); err != nil || other.Digest != preview.Digest {
			t.Fatalf("by the id with dashes %+v, %v", other, err)
		}
		if made := len(world.router.made()); made != 2 {
			t.Fatalf("a preview reached the run: %d model calls", made)
		}
		world.router.script(harnessTextCall("Sent as text."))
		if err := world.harness.ApplyThread(t.Context(), choice, preview.Digest, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		settled := world.log.until(t, HarnessEventAgentSettled)
		if text := testHarnessDelivered(settled); !strings.Contains(text, "The person answered: How should the report be delivered?: Text") {
			t.Fatalf("the run went on with %q", text)
		}
		closed := world.close(t)
		if closed.State != ThreadStateFinished || closed.Close.By != ThreadCloserPerson || closed.Close.Evidence != ThreadEvidenceAnswer ||
			closed.Close.Text != "your answer: Text" || closed.Close.AtMillis == 0 {
			t.Fatalf("closed as %+v", closed.Close)
		}
		if err := world.harness.ApplyThread(t.Context(), choice, preview.Digest, SidecarActConfirmed); err == nil {
			t.Fatal("the question took a second answer")
		}
	}
}

// The person answers days after the run's own time was up: the run still goes on with the answer, on a clock of its own.
// What the Harness decided for them then starts no clock.
func TestThreadWaitingQuestionAnsweredDaysLaterContinuesTheRun(t *testing.T) {
	world := newHarnessQuestionThreadWorld(t)
	world.clock.Advance(48 * time.Hour)
	if phase := world.agent.deadlineSnapshot(world.clock.Now()).Phase; phase != "stop" {
		t.Fatalf("the run's time is not up after two days but in %q", phase)
	}
	choice := &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(world.thread.Id), Recommended: true}
	preview, err := world.harness.PreviewThread(t.Context(), choice)
	if err != nil {
		t.Fatal(err)
	}
	world.router.script(harnessTextCall("Sent as text."))
	if err := world.harness.ApplyThread(t.Context(), choice, preview.Digest, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	world.log.until(t, HarnessEventAgentSettled)
	if made := len(world.router.made()); made != 3 {
		t.Fatalf("the answered run made %d model calls, not its third", made)
	}
	reading := world.agent.deadlineSnapshot(world.clock.Now())
	if !reading.Requested.Equal(world.clock.Now()) || reading.Phase == "stop" {
		t.Fatalf("the answer started the clock %+v", reading)
	}

	world.clock.Advance(48 * time.Hour)
	if err := world.agent.deliverLater(t.Context(), "Decided for you: Text", false); err != nil {
		t.Fatal(err)
	}
	world.log.until(t, HarnessEventAgentSettled)
	if made := len(world.router.made()); made != 3 {
		t.Fatalf("what nobody answered took the run on for %d model calls", made-3)
	}
}

// The person stops the run and answers its question later: the run goes on with the answer, as after any other end (§36.6).
// Nothing else starts what they stopped.
func TestThreadQuestionOfAStoppedRunContinuesIt(t *testing.T) {
	world := newHarnessQuestionThreadWorld(t)
	world.agent.AbortAs(HarnessPersonOrigin())
	choice := &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(world.thread.Id), Recommended: true}
	preview, err := world.harness.PreviewThread(t.Context(), choice)
	if err != nil {
		t.Fatal(err)
	}
	world.router.script(harnessTextCall("Sent as text."))
	if err := world.harness.ApplyThread(t.Context(), choice, preview.Digest, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if closed := world.close(t); closed.Close.Text != "your answer: Text" {
		t.Fatalf("closed as %+v", closed.Close)
	}
	// a run that waits for a prompt has the answer in its queue, and one that goes on has none
	if steering, followUps := world.agent.queues(); len(steering)+len(followUps) != 0 {
		t.Fatalf("the answer waits for a prompt: %q %q", steering, followUps)
	}
	world.log.until(t, HarnessEventAgentSettled)
	if made := len(world.router.made()); made != 3 {
		t.Fatalf("the answered run made %d model calls, not its third", made)
	}

	world.agent.AbortAs(HarnessPersonOrigin())
	if err := world.agent.deliverLater(t.Context(), "Decided for you: Text", false); err != nil {
		t.Fatal(err)
	}
	if made := len(world.router.made()); made != 3 || world.agent.Running() {
		t.Fatalf("what nobody answered took a stopped run on for %d model calls", made-3)
	}
}

// An answer that comes after the run's time was up restarts its clock, not its originals: a test the agent changed
// before it asked is still a changed one.
func TestThreadWaitingQuestionAnsweredLateKeepsTheOriginalTests(t *testing.T) {
	world := newHarnessQuestionThreadWorld(t)
	for _, text := range []string{"package p", "package q"} {
		if _, err := world.agent.workspace.WriteFile("base_test.go", []byte(text)); err != nil {
			t.Fatal(err)
		}
		if text == "package p" {
			// as the run's own prompt pinned it
			if err := world.agent.freezeChecks(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	}
	world.clock.Advance(48 * time.Hour)
	world.router.script(harnessTextCall("Sent as text."))
	if err := world.agent.deliverLater(t.Context(), "The person answered: Text", true); err != nil {
		t.Fatal(err)
	}
	world.log.until(t, HarnessEventAgentSettled)
	if reading := world.agent.deadlineSnapshot(world.clock.Now()); !reading.Requested.Equal(world.clock.Now()) {
		t.Fatalf("the answer started the clock %+v", reading)
	}
	if checks := world.agent.deliveryChecks(t.Context(), "Sent as text."); checks.status != "failed" || !strings.Contains(checks.detail, "An original test changed") {
		t.Fatalf("the answered run's changed test came to %+v", checks)
	}
	if _, err := world.agent.workspace.WriteFile("base_test.go", []byte("package p")); err != nil {
		t.Fatal(err)
	}
	if checks := world.agent.deliveryChecks(t.Context(), "Sent as text."); strings.Contains(checks.detail, "An original test changed") {
		t.Fatalf("the restored test came to %+v", checks)
	}
}

// A thread store whose close takes as long as anything else has to do.
type harnessLastCloseThreads struct {
	HarnessThreads
}

// Closes once every other goroutine of the bubble waits.
func (self *harnessLastCloseThreads) Close(ctx context.Context, id Id, state ThreadState, close *ThreadClose, source RecordSource) (*ThreadVersion, error) {
	synctest.Wait()
	return self.HarnessThreads.Close(ctx, id, state, close, source)
}

// The agent settles the question itself later: its thread closes as withdrawn, with why. The run's end listed the
// question as one that waits for the person where the close was slower than the run's last words.
func TestThreadWaitingQuestionClosesWhenWithdrawn(t *testing.T) {
	synctest.Test(t, testThreadWaitingQuestionWithdrawn)
}

func testThreadWaitingQuestionWithdrawn(t *testing.T) {
	store, _ := newThreadTestStore(nil)
	world := newHarnessQuestionThreadWorldOn(t, store, &harnessLastCloseThreads{HarnessThreads: store})
	withdraw, err := json.Marshal(map[string]string{"withdraw": world.card.Id.String(), "why": "The file is what the ticket names."})
	if err != nil {
		t.Fatal(err)
	}
	world.router.script(harnessToolsCall([3]string{"withdraw", HarnessToolAskPerson, string(withdraw)}), harnessTextCall("Settled."))
	harnessPromptIdle(t, world.agent, "Look at the ticket.")
	closed := world.close(t)
	if closed.State != ThreadStateFinished || closed.Close.By != ThreadCloserAgent || closed.Close.Evidence != ThreadEvidenceWithdrawn ||
		closed.Close.Text != "The file is what the ticket names." {
		t.Fatalf("closed as %+v", closed.Close)
	}
	if left := harnessThreadTestLeftOpen(t, world.log.until(t, HarnessEventAgentSettled)); len(left) != 0 {
		t.Fatalf("the run still lists %+v", left)
	}
}

// A drop leaves the default the agent stated and the run as they are. The dropped question can be restored, and its
// card is then answered in a new message.
func TestThreadWaitingQuestionDropDoesNotContinueTheRun(t *testing.T) {
	world := newHarnessQuestionThreadWorld(t)
	choice := &ThreadChoice{Verb: ThreadDrop, Id: threadReviewId(world.card.Id)}
	preview, err := world.harness.PreviewThread(t.Context(), choice)
	if err != nil || preview.Digest == "" || !slices.Contains(preview.Lines, "Default already in effect") || !slices.Contains(preview.Lines, "Text") {
		t.Fatalf("the drop shows %+v, %v", preview, err)
	}
	if err := world.harness.ApplyThread(t.Context(), choice, preview.Digest, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if closed := world.close(t); closed.State != ThreadStateDropped || closed.Close.By != ThreadCloserPerson || closed.DefaultChoice != "Text" {
		t.Fatalf("dropped as %+v", closed)
	}
	if left := world.harness.PendingQuestions(world.agent.id, world.agent.run.Id()); len(left) != 0 {
		t.Fatalf("the dropped question still waits: %+v", left)
	}
	if err := world.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if made := len(world.router.made()); made != 2 {
		t.Fatalf("the drop continued the run: %d model calls", made)
	}
	restore := &ThreadChoice{Verb: ThreadRestore, Id: threadReviewId(world.thread.Id)}
	if preview, err = world.harness.PreviewThread(t.Context(), restore); err != nil {
		t.Fatal(err)
	}
	if err := world.harness.ApplyThread(t.Context(), restore, preview.Digest, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	card, err := world.harness.PreviewThread(t.Context(), &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(world.thread.Id), Recommended: true})
	if err != nil || card.Digest == "" || !slices.Contains(card.Lines, "Text") {
		t.Fatalf("the restored card %+v, %v", card, err)
	}
}

// A question of a run still at work is the run's: it is answered, and there is no thread to drop yet.
func TestThreadQuestionOfARunningRunIsNotDropped(t *testing.T) {
	store, _ := newThreadTestStore(nil)
	world := newHarnessTestWorld(t, nil, testHarnessAskTools(), &HarnessArgs{Threads: store})
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
	held := harnessTextCall("Still working.")
	held.release = make(chan struct{})
	world.router.script(harnessToolsCall([3]string{"ask", HarnessToolAskPerson, testHarnessAskArguments}), held)
	harnessPromptIdle(t, agent, "Prepare the report.")
	log.until(t, HarnessEventQuestion)
	pending := world.harness.PendingQuestions(agent.Id(), agent.Run().Id())
	if len(pending) != 1 {
		t.Fatalf("%d questions wait", len(pending))
	}
	_, err := world.harness.PreviewThread(t.Context(), &ThreadChoice{Verb: ThreadDrop, Id: threadReviewId(pending[0].Id)})
	close(held.release)
	log.until(t, HarnessEventAgentSettled)
	if !errors.Is(err, ErrThreadNeedsOwner) {
		t.Fatalf("a running run's question dropped: %v", err)
	}
}

// Another of the person's devices decides the question of a run it does not hold: the run's device shows the card and
// the whole answer, and takes it once. The record alone carries the thread between the two.
func TestThreadQuestionIsAnsweredFromAnotherDevice(t *testing.T) {
	core, devices, name, _, _ := testHarnessRemoteControl(t)
	world := newHarnessQuestionThreadWorld(t)
	devices.server.target = world.harness
	laptop, err := ParseId(strings.TrimPrefix(name, "device:"))
	if err != nil {
		t.Fatal(err)
	}
	// both read one record, which names the laptop as the writer of the run's threads
	world.store.log.(*threadTestLog).stateLock.Lock()
	for _, version := range world.store.log.(*threadTestLog).versions {
		version.WriterSidecarId = laptop
	}
	world.store.log.(*threadTestLog).stateLock.Unlock()
	phone := &Harness{}
	phone.threads = &harnessThreads{harness: phone, store: &harnessSidecarThreads{sidecar: core, settings: world.store.Settings(), store: world.store}}

	choice := &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(world.thread.Id)}
	card, err := phone.PreviewThread(t.Context(), choice)
	if err != nil || card.Need != "answers" || card.Question == nil || card.Question.Id != world.card.Id || card.Digest != "" {
		t.Fatalf("the phone's card %+v, %v", card, err)
	}
	choice.Recommended = true
	preview, err := phone.PreviewThread(t.Context(), choice)
	if err != nil || preview.Digest == "" || !slices.Contains(preview.Lines, "Text") {
		t.Fatalf("the phone shows %+v, %v", preview, err)
	}
	if err := phone.ApplyThread(t.Context(), choice, strings.Repeat("0", len(preview.Digest)), SidecarActConfirmed); !errors.Is(err, ErrThreadReviewChanged) {
		t.Fatalf("another preview's digest was taken: %v", err)
	}
	world.router.script(harnessTextCall("Sent as text."))
	if err := phone.ApplyThread(t.Context(), choice, preview.Digest, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	world.log.until(t, HarnessEventAgentSettled)
	if closed := world.close(t); closed.Close.Evidence != ThreadEvidenceAnswer || closed.Close.Text != "your answer: Text" {
		t.Fatalf("closed as %+v", closed.Close)
	}
}

// The run's device takes a choice on a thread of that run alone, with nothing a choice there has no use for.
func TestThreadRemoteChoiceNamesOnlyItsRunsThread(t *testing.T) {
	world := newHarnessQuestionThreadWorld(t)
	other := &Thread{Kind: ThreadKindQuestion, What: ThreadWhatProse, Title: "Which name?",
		Source: harnessThreadSourceOf(NewId(), world.agent.id, nil)}
	filed, err := world.store.File(t.Context(), &ThreadFileArgs{Thread: other})
	if err != nil {
		t.Fatal(err)
	}
	own, foreign := threadReviewId(world.thread.Id), threadReviewId(filed.Version.Thread.Id)
	run := world.agent.run.Id()
	for name, act := range map[string]*HarnessRemoteThread{
		"another run":          {Run: NewId(), Choice: &ThreadChoice{Verb: ThreadFinish, Id: own}},
		"another run's thread": {Run: run, Choice: &ThreadChoice{Verb: ThreadFinish, Id: foreign, Answer: "main"}},
		"no choice":            {Run: run},
		"restore":              {Run: run, Choice: &ThreadChoice{Verb: ThreadRestore, Id: own}},
		"every thread":         {Run: run, Choice: &ThreadChoice{Verb: ThreadFinish, All: true}},
		"always":               {Run: run, Choice: &ThreadChoice{Verb: ThreadFinish, Id: own, Always: true}},
	} {
		params, err := json.Marshal(act)
		if err != nil {
			t.Fatal(err)
		}
		command := NewHarnessRpcCommand("thread", HarnessRpcThread)
		if command.SetField("agent", world.agent.id.String()) != nil || command.SetField("params", json.RawMessage(params)) != nil {
			t.Fatal("the command doesn't encode")
		}
		if reply, err := world.agent.remotePersonAct(t.Context(), command); err == nil {
			t.Errorf("%s was taken: %s", name, reply.Data)
		}
	}
}
