//go:build !ios_extension && !sidecar_http && !js

// A message in an inbox reaches the open run of the agent it names (§20.7), over real agents clients, a scripted model
// and in-memory repos.

package sidecar

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A Harness whose agents' inboxes are client's.
func newTestHarnessInboxWorld(t *testing.T, client *AgentsClient) *harnessTestWorld {
	t.Helper()
	inboxes := newAgentsHarnessInboxes(func() (*AgentsClient, error) { return client, nil }, NewNoopLogger())
	return newHarnessTestWorld(t, nil, nil, &HarnessArgs{Untaken: inboxes})
}

// The next request the Harness made, which must be agent's, and the text of its last message.
func (self *harnessTestWorld) nextInboxCall(t *testing.T, ctx context.Context, agent HarnessAgent) string {
	t.Helper()
	select {
	case request := <-self.router.called:
		if request.AgentId == nil || *request.AgentId != agent.Id() {
			t.Fatalf("a message for %s woke another agent", agent.Name())
		}
		return request.Messages[len(request.Messages)-1].Text()
	case <-ctx.Done():
		t.Fatalf("%s heard nothing: %v", agent.Name(), ctx.Err())
	}
	return ""
}

// Hears each queue update of agent that holds text.
func subscribeInboxQueued(t *testing.T, agent HarnessAgent, text string) <-chan struct{} {
	t.Helper()
	queued := make(chan struct{}, 1)
	t.Cleanup(agent.Subscribe(func(event *HarnessEvent) {
		steering := []string{}
		if event.Type == HarnessEventQueueUpdate && event.Decode("steering", &steering) && strings.Contains(strings.Join(steering, "\n"), text) {
			select {
			case queued <- struct{}{}:
			default:
			}
		}
	}))
	return queued
}

// Two agents of one Harness answer each other in one thread. Each message wakes the agent it names alone, untainted,
// until the wake limit; the one past it waits for the person.
func TestHarnessInboxWakesTheNamedAgent(t *testing.T) {
	env := newTestAgentDeliverEnv(t)
	cards := env.world
	cards.settings.MaxWakesPerSender = 2
	world := newTestHarnessInboxWorld(t, env.laptop)
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	world.router.script(harnessTextCall("ran them"), harnessTextCall("thanks"), harnessTextCall("ran them again"),
		harnessTextCall("hello"), harnessTextCall("and once more"))
	fix := world.agent(t, &HarnessAgentSpec{Name: "fix"})
	boss := world.agent(t, &HarnessAgentSpec{Name: "orchestrator"})

	opened, err := env.laptop.Send(cards.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "run the tests"})
	if err != nil {
		t.Fatal(err)
	}
	heard := world.nextInboxCall(t, ctx, fix)
	if !strings.Contains(heard, HarnessUntrustedBegin+" (from orchestrator)") || !strings.Contains(heard, "run the tests") {
		t.Fatalf("the message is not between markers naming its sender: %q", heard)
	}
	if err := fix.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	// the answer stands in fix's repo, where the orchestrator opened the thread
	reply := func(from, to AgentName, body string) {
		t.Helper()
		if _, err := env.laptop.Send(cards.ctx, &AgentSendArgs{From: from, To: to, Thread: opened.Message.Thread,
			ThreadRepoId: opened.RepoId, Body: body}); err != nil {
			t.Fatal(err)
		}
	}
	reply("fix", "orchestrator", "all pass")
	if heard := world.nextInboxCall(t, ctx, boss); !strings.Contains(heard, "all pass") {
		t.Fatalf("the orchestrator heard %q", heard)
	}
	reply("orchestrator", "fix", "run them again")
	if heard := world.nextInboxCall(t, ctx, fix); !strings.Contains(heard, "run them again") {
		t.Fatalf("fix heard %q", heard)
	}
	if err := fix.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	// a third from the same device is past the limit: the person's own prompt is what runs next, and then the message
	reply("orchestrator", "fix", "and once more")
	untaken, err := env.laptop.Untaken(cards.ctx, &AgentUntakenArgs{Agent: "fix"})
	if err != nil || len(untaken) != 1 || untaken[0].Message.Body != "and once more" {
		t.Fatalf("the message past the limit does not wait: %d, %v", len(untaken), err)
	}
	if err := fix.Prompt(ctx, "how is it going", nil); err != nil {
		t.Fatal(err)
	}
	// the message may join the person's own run or be the next one
	for heard := ""; !strings.Contains(heard, "and once more"); {
		heard = world.nextInboxCall(t, ctx, fix)
	}
	for _, agent := range []HarnessAgent{fix, boss} {
		if err := agent.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		if agent.Run().Tainted() {
			t.Fatalf("%s's own member's untainted runs tainted it", agent.Name())
		}
	}
	last, heardCount := world.router.made(), 0
	for _, message := range last[len(last)-1].Messages {
		heardCount += strings.Count(message.Text(), "and once more")
	}
	if heardCount != 1 {
		t.Fatalf("the message past the limit reached the run %d times", heardCount)
	}
}

// Past a wake limit the agent's published status says why its messages wait, while it idles, until its person speaks.
func TestHarnessInboxLimitReachesTheStatus(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	env := newTestAgentStatusEnv(t)
	inboxes := newAgentsHarnessInboxes(nil, NewNoopLogger())
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Untaken: inboxes,
		TurnHooks: map[string]HarnessTurnHook{agentsTurnHookName: agentsHarnessTurnHook}})
	world.harness.skill = NewAgentsHarnessSkill(&AgentsHarnessSkillArgs{
		Client:       func() (*AgentsClient, error) { return env.laptop, nil },
		StatusWriter: func() (*AgentStatusWriter, error) { return env.writer, nil },
		Harness:      "ur test",
	})
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner"}).(*harnessAgent)
	inboxes.harness = world.harness
	inboxes.limited("planner", AgentWakeRefusalSender)
	select {
	case written := <-env.written:
		if written.err != nil || written.name != "planner" {
			t.Fatalf("the status of %s: %v", written.name, written.err)
		}
	case <-ctx.Done():
		t.Fatal("the limit wrote no status")
	}
	const waits = "Messages wait for you: too many messages from one sender this hour"
	got, err := env.phone.Status(ctx, "planner")
	if err != nil || got.Status == nil || got.Status.State != AgentStateIdle || got.Status.Activity != waits {
		t.Fatalf("the member's other device reads %+v, %v", got, err)
	}
	activity := func() string {
		t.Helper()
		measured, err := world.harness.WorkActivity(agent.Id(), agent.Run().Id())
		if err != nil {
			t.Fatal(err)
		}
		return measured.Activity
	}
	// a turn's own work shows while it runs, and the reason again after it
	operation := agent.beginWorkOperation("reading", false)
	if shown := activity(); shown != "reading" {
		t.Fatalf("the running agent reads %q", shown)
	}
	operation.finish()
	if shown := activity(); shown != waits {
		t.Fatalf("the idle agent reads %q", shown)
	}
	agent.heardPerson(HarnessPersonOrigin())
	if shown := activity(); shown != "" {
		t.Fatalf("after its person spoke the agent reads %q", shown)
	}
}

// A message from outside that waits for the person shows while it waits and no longer. A limit's reason, which the person
// also ends, goes before it, and neither passes for the other between two passes.
func TestHarnessInboxHeldReasonLeavesWithItsMessage(t *testing.T) {
	inboxes := newAgentsHarnessInboxes(nil, NewNoopLogger())
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Untaken: inboxes})
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner"}).(*harnessAgent)
	inboxes.harness = world.harness
	shows := func(step string, want string) {
		t.Helper()
		measured, err := world.harness.WorkActivity(agent.Id(), agent.Run().Id())
		if err != nil || measured.Activity != want {
			t.Fatalf("%s: the idle agent reads %q, %v, want %q", step, measured.Activity, err, want)
		}
	}
	const outside = "Messages wait for you: from outside your devices and agents"
	const limit = "Messages wait for you: a full thread"
	waits := []*HarnessWaitRecord{{Row: "K-63", Cause: HarnessWaitPerson}}
	inboxes.held("planner", waits)
	shows("a message from outside", outside)
	inboxes.limited("planner", AgentWakeRefusalThread)
	shows("a limit besides", limit)
	inboxes.held("planner", waits)
	shows("the pass's end", limit)
	agent.heardPerson(HarnessPersonOrigin())
	shows("the person's word", "")
	inboxes.held("planner", waits)
	shows("a later message from outside", outside)
	inboxes.held("planner", []*HarnessWaitRecord{{Row: "K-61", Cause: HarnessWaitAgent}})
	shows("the message handed on", "")
}

// A message that lands while its agent's run is closed is taken once, when a run of that name opens again.
func TestHarnessInboxTakesOnceOnReopen(t *testing.T) {
	env := newTestAgentDeliverEnv(t)
	world := newTestHarnessInboxWorld(t, env.laptop)
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	world.agent(t, &HarnessAgentSpec{Name: "fix"}).Close()
	if _, err := env.laptop.Send(env.world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "while you were away"}); err != nil {
		t.Fatal(err)
	}
	world.router.script(harnessTextCall("back"), harnessTextCall("here"))
	again := world.agent(t, &HarnessAgentSpec{Name: "fix"})
	if heard := world.nextInboxCall(t, ctx, again); !strings.Contains(heard, "while you were away") {
		t.Fatalf("the reopened run heard %q", heard)
	}
	if err := again.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	again.Close()
	third := world.agent(t, &HarnessAgentSpec{Name: "fix"})
	if err := third.Prompt(ctx, "anything new", nil); err != nil {
		t.Fatal(err)
	}
	if heard := world.nextInboxCall(t, ctx, third); !strings.Contains(heard, "anything new") {
		t.Fatalf("a message was taken twice: %q", heard)
	}
}

// A message is taken as its run's journal has it, never as it queues: a run that closes with it behind a busy turn, or
// while it waits for a work slot, leaves it for the next run of that name, which hears it once.
func TestHarnessInboxKeepsWhatAClosedRunNeverHeard(t *testing.T) {
	for _, behindTurn := range []bool{true, false} {
		env := newTestAgentDeliverEnv(t)
		settings := DefaultHarnessSettings()
		settings.AgentConcurrentCount = 1
		inboxes := newAgentsHarnessInboxes(func() (*AgentsClient, error) { return env.laptop, nil }, NewNoopLogger())
		world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Untaken: inboxes, Settings: settings})
		ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
		defer cancel()
		world.router.script(&harnessScriptedCall{events: harnessTextCall("working").events, release: make(chan struct{})},
			harnessTextCall("back"), harnessTextCall("here"))
		fix := world.agent(t, &HarnessAgentSpec{Name: "fix"})
		// the turn that keeps the message out: fix's own, or the one that holds the only work slot
		busy := fix
		if !behindTurn {
			busy = world.agent(t, &HarnessAgentSpec{Name: "worker"})
		}
		queued, waiting := subscribeInboxQueued(t, fix, "not heard yet"), harnessCollect(t, fix)
		if err := busy.Prompt(ctx, "work", nil); err != nil {
			t.Fatal(err)
		}
		world.nextInboxCall(t, ctx, busy)
		if _, err := env.laptop.Send(env.world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "not heard yet"}); err != nil {
			t.Fatal(err)
		}
		if behindTurn {
			select {
			case <-queued:
			case <-ctx.Done():
				t.Fatal("the message never queued behind the turn")
			}
		} else {
			waiting.until(t, HarnessEventWait)
		}
		// while the run holds it, nothing offers it again
		if untaken, err := env.laptop.Untaken(env.world.ctx, &AgentUntakenArgs{Agent: "fix"}); err != nil || len(untaken) != 0 {
			t.Fatalf("behind a turn %t: a message its open run holds waits too: %d, %v", behindTurn, len(untaken), err)
		}
		fix.Close()
		busy.Close()
		untaken, err := env.laptop.Untaken(env.world.ctx, &AgentUntakenArgs{Agent: "fix"})
		if err != nil || len(untaken) != 1 {
			t.Fatalf("behind a turn %t: the closed run's message does not wait: %d, %v", behindTurn, len(untaken), err)
		}
		again := world.agent(t, &HarnessAgentSpec{Name: "fix"})
		if heard := world.nextInboxCall(t, ctx, again); !strings.Contains(heard, "not heard yet") {
			t.Fatalf("behind a turn %t: the next run heard %q", behindTurn, heard)
		}
		if err := again.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		again.Close()
		if untaken, err := env.laptop.Untaken(env.world.ctx, &AgentUntakenArgs{Agent: "fix"}); err != nil || len(untaken) != 0 {
			t.Fatalf("behind a turn %t: a heard message still waits: %d, %v", behindTurn, len(untaken), err)
		}
		third := world.agent(t, &HarnessAgentSpec{Name: "fix"})
		if err := third.Prompt(ctx, "anything new", nil); err != nil {
			t.Fatal(err)
		}
		if heard := world.nextInboxCall(t, ctx, third); !strings.Contains(heard, "anything new") {
			t.Fatalf("behind a turn %t: a message was taken twice: %q", behindTurn, heard)
		}
	}
}

// A run that ends by itself with a message undelivered, here at its last turn, is offered it again once the watch's retry
// wait has passed, with nothing else for the watch to read.
func TestHarnessInboxOffersAgainWhatAnEndedRunNeverHeard(t *testing.T) {
	env := newTestAgentDeliverEnv(t)
	env.world.timers = newHarnessTestClock()
	laptop := env.world.client(env.world.laptop)
	world := newTestHarnessInboxWorld(t, laptop)
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	release := make(chan struct{})
	world.router.script(&harnessScriptedCall{events: harnessTextCall("working").events, release: release}, harnessTextCall("heard"))
	fix := world.agent(t, &HarnessAgentSpec{Name: "fix", MaxTurnCount: 1})
	queued, log := subscribeInboxQueued(t, fix, "not heard yet"), harnessCollect(t, fix)
	if err := fix.Prompt(ctx, "work", nil); err != nil {
		t.Fatal(err)
	}
	world.nextInboxCall(t, ctx, fix)
	if _, err := laptop.Send(env.world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "not heard yet"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-queued:
	case <-ctx.Done():
		t.Fatal("the message never queued behind the turn")
	}
	close(release)
	if events := log.until(t, HarnessEventAgentSettled); harnessStopReason(events[len(events)-1]) != HarnessStopMaxTurns {
		t.Fatalf("the run did not end at its last turn: %v", harnessEventTypesOf(events))
	}
	if err := fix.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if untaken, err := laptop.Untaken(env.world.ctx, &AgentUntakenArgs{Agent: "fix"}); err != nil || len(untaken) != 1 {
		t.Fatalf("the ended run's message does not wait: %d, %v", len(untaken), err)
	}
	env.world.timers.Advance(env.world.settings.WatchRetryWait)
	if heard := world.nextInboxCall(t, ctx, fix); !strings.Contains(heard, "not heard yet") {
		t.Fatalf("the next run heard %q", heard)
	}
}

// Messages that queue behind the one that wakes a run are taken into its first request together. A run that ends while
// it journals them, here on the second's own entry, offers that one again: the first is in the session's journal.
func TestHarnessInboxOffersAgainALateMessageItsRunCouldNotJournal(t *testing.T) {
	env := newTestAgentDeliverEnv(t)
	settings := DefaultHarnessSettings()
	settings.AgentConcurrentCount = 1
	inboxes := newAgentsHarnessInboxes(func() (*AgentsClient, error) { return env.laptop, nil }, NewNoopLogger())
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Untaken: inboxes, Settings: settings})
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	release := make(chan struct{})
	world.router.script(&harnessScriptedCall{events: harnessTextCall("working").events, release: release})
	worker := world.agent(t, &HarnessAgentSpec{Name: "worker"})
	fix := world.agent(t, &HarnessAgentSpec{Name: "fix"})
	queued, waiting := subscribeInboxQueued(t, fix, "second message"), harnessCollect(t, fix)
	if err := worker.Prompt(ctx, "work", nil); err != nil {
		t.Fatal(err)
	}
	world.nextInboxCall(t, ctx, worker)
	send := func(body string) {
		t.Helper()
		if _, err := env.laptop.Send(env.world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: body}); err != nil {
			t.Fatal(err)
		}
	}
	// the first wakes the run, which waits for the worker's slot, and the second queues behind it
	send("first message")
	waiting.until(t, HarnessEventWait)
	send("second message")
	select {
	case <-queued:
	case <-ctx.Done():
		t.Fatal("the second message never queued")
	}
	func() {
		world.journal.stateLock.Lock()
		defer world.journal.stateLock.Unlock()
		world.journal.gate = func(node *HarnessJournalNode) error {
			if line, err := node.Entry.Json(); err != nil || strings.Contains(string(line), "second message") {
				return errors.New("no room on the device")
			}
			return nil
		}
	}()
	close(release)
	if events := waiting.until(t, HarnessEventAgentSettled); harnessStopReason(events[len(events)-1]) != HarnessStopError {
		t.Fatalf("the run did not end on its journal: %v", harnessEventTypesOf(events))
	}
	if err := fix.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	untaken, err := env.laptop.Untaken(env.world.ctx, &AgentUntakenArgs{Agent: "fix"})
	if err != nil || len(untaken) != 1 || untaken[0].Message.Body != "second message" {
		t.Fatalf("the message the run could not journal does not wait: %d, %v", len(untaken), err)
	}
}

// A run its person stops before it heard its message, as it waits for a work slot or in a step that answers the stop with
// an error, keeps it queued, so nothing starts again what was stopped. The agent hears it once, at its person's next
// prompt.
func TestHarnessInboxKeepsAStoppedRunsMessageQueued(t *testing.T) {
	for _, atStep := range []bool{false, true} {
		env := newTestAgentDeliverEnv(t)
		settings := DefaultHarnessSettings()
		settings.AgentConcurrentCount = 1
		inboxes := newAgentsHarnessInboxes(func() (*AgentsClient, error) { return env.laptop, nil }, NewNoopLogger())
		world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Untaken: inboxes, Settings: settings})
		ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
		defer cancel()
		fix := world.agent(t, &HarnessAgentSpec{Name: "fix"})
		log := harnessCollect(t, fix)
		release := make(chan struct{})
		if atStep {
			// the stop comes as the message is journaled, and the journal answers with the stop's error
			stopped := atomic.Bool{}
			func() {
				world.journal.stateLock.Lock()
				defer world.journal.stateLock.Unlock()
				world.journal.gate = func(node *HarnessJournalNode) error {
					message := node.Entry.Message()
					if message == nil || !strings.Contains(message.Text(), "not heard yet") || !stopped.CompareAndSwap(false, true) {
						return nil
					}
					fix.Abort()
					return context.Canceled
				}
			}()
			world.router.script(harnessTextCall("on it"), harnessTextCall("heard"))
		} else {
			// the worker holds the only work slot, so the message waits before its prompt is journaled
			world.router.script(&harnessScriptedCall{events: harnessTextCall("working").events, release: release}, harnessTextCall("on it"), harnessTextCall("heard"))
			worker := world.agent(t, &HarnessAgentSpec{Name: "worker"})
			if err := worker.Prompt(ctx, "work", nil); err != nil {
				t.Fatal(err)
			}
			world.nextInboxCall(t, ctx, worker)
		}
		if _, err := env.laptop.Send(env.world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "not heard yet"}); err != nil {
			t.Fatal(err)
		}
		if !atStep {
			log.until(t, HarnessEventWait)
			fix.Abort()
		}
		events := log.until(t, HarnessEventAgentSettled)
		if stop := harnessStopReason(events[len(events)-1]); stop != HarnessStopAborted {
			t.Fatalf("at a step %t: the stopped run ended with %q", atStep, stop)
		}
		if err := fix.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		if untaken, err := env.laptop.Untaken(env.world.ctx, &AgentUntakenArgs{Agent: "fix"}); err != nil || len(untaken) != 0 {
			t.Fatalf("at a step %t: a pass would start the stopped agent again: %d messages, %v", atStep, len(untaken), err)
		}
		if steering, _ := fix.(*harnessAgent).queues(); len(steering) != 1 || !strings.Contains(steering[0], "not heard yet") {
			t.Fatalf("at a step %t: the stopped agent's queue holds %q", atStep, steering)
		}
		close(release)
		if err := fix.Prompt(ctx, "go on", nil); err != nil {
			t.Fatal(err)
		}
		if heard := world.nextInboxCall(t, ctx, fix); !strings.Contains(heard, "go on") {
			t.Fatalf("at a step %t: the person's prompt did not come first: %q", atStep, heard)
		}
		if heard := world.nextInboxCall(t, ctx, fix); !strings.Contains(heard, "not heard yet") {
			t.Fatalf("at a step %t: the agent heard %q", atStep, heard)
		}
		if err := fix.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		fix.Close()
		if untaken, err := env.laptop.Untaken(env.world.ctx, &AgentUntakenArgs{Agent: "fix"}); err != nil || len(untaken) != 0 {
			t.Fatalf("at a step %t: a heard message still waits: %d, %v", atStep, len(untaken), err)
		}
	}
}

// Another member's message wakes nothing and taints nothing until the person drives a turn, and then taints the run it
// reaches. The answer, by deposit, wakes the agent that opened the thread.
func TestHarnessInboxHoldsAnotherMembersMessage(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	cards := env.world
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	aWorld, bWorld := newTestHarnessInboxWorld(t, env.a), newTestHarnessInboxWorld(t, env.b)
	sent, err := env.a.Send(cards.ctx, &AgentSendArgs{From: "alice", ToAddress: env.bobAddress(), Body: "look at the diff",
		RunId: testConfigId("alice run"), ToolCallId: "call_1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.b.IngestDeposits(cards.ctx, &AgentIngestArgs{Agents: []AgentName{"bob"}}); err != nil {
		t.Fatal(err)
	}
	// bob's own member's agent writes next, and wakes bob: the pass that handed this on passed over alice's message
	if _, err := env.b.Register(cards.ctx, &AgentRegisterArgs{Name: "carol", Harness: "ur 1.0"}); err != nil {
		t.Fatal(err)
	}
	bWorld.router.script(harnessTextCall("yes"), harnessTextCall("nothing yet"), harnessTextCall("reading it"), harnessTextCall("read it"))
	bob := bWorld.agent(t, &HarnessAgentSpec{Name: "bob"})
	queued := subscribeInboxQueued(t, bob, "look at the diff")
	if _, err := env.b.Send(cards.ctx, &AgentSendArgs{From: "carol", To: "bob", Body: "are you there"}); err != nil {
		t.Fatal(err)
	}
	if heard := bWorld.nextInboxCall(t, ctx, bob); !strings.Contains(heard, "are you there") || bob.Run().Tainted() {
		t.Fatalf("another member's message reached bob unasked: %q", heard)
	}
	if err := bob.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if err := bob.Prompt(ctx, "anything from the team", nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-queued:
	case <-ctx.Done():
		t.Fatal("bob's person drove a turn and the team's message still waits")
	}
	if err := bob.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if err := bob.Prompt(ctx, "go on", nil); err != nil {
		t.Fatal(err)
	}
	if err := bob.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	texts := []string{}
	for _, request := range bWorld.router.made() {
		for _, message := range request.Messages {
			texts = append(texts, message.Text())
		}
	}
	all := strings.Join(texts, "\n")
	if !strings.Contains(all, "look at the diff") || !bob.Run().Tainted() {
		t.Fatal("bob's turns did not take alice's message, tainted first")
	}
	// bob answers in the thread: alice opened it, so the answer wakes her, and taints her run
	aWorld.router.script(harnessTextCall("thank you"))
	alice := aWorld.agent(t, &HarnessAgentSpec{Name: "alice"})
	thread := env.only(t, env.b, env.bob.InboxRepoId, sent.Message.Thread, 1)
	if _, err := env.b.Send(cards.ctx, &AgentSendArgs{From: "bob", ToAddress: thread.Trust.senderAddress(), Thread: sent.Message.Thread,
		ThreadRepoId: env.bob.InboxRepoId, Body: "it looks right", RunId: testConfigId("bob run"), ToolCallId: "call_2"}); err != nil {
		t.Fatal(err)
	}
	if heard := aWorld.nextInboxCall(t, ctx, alice); !strings.Contains(heard, "it looks right") || !alice.Run().Tainted() {
		t.Fatalf("the answer to alice's own thread: %q", heard)
	}
}
