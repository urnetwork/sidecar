//go:build !ios_extension && !sidecar_http && !js

// A message in an inbox reaches the open run of the agent it names (§20.7), over real agents clients, a scripted model
// and in-memory repos: at the next turn that the agent's person drives, since what another agent or member wrote starts
// none (owner decision 1477; agents_person_turn_test.go holds what the person's own message starts).

package sidecar

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A Harness whose agents hear their inboxes from client's repos, watched as the upkeep watches them.
type testHarnessInboxWorld struct {
	*harnessTestWorld
	inbox *agentsHarnessInbox
	watch *AgentInboxWatch
	// the watch's passes that have ended
	passes atomic.Int64
}

func newTestHarnessInboxWorld(t *testing.T, client *AgentsClient, settings *HarnessSettings) *testHarnessInboxWorld {
	t.Helper()
	world := &testHarnessInboxWorld{}
	world.inbox = newAgentsHarnessInbox(func() (*AgentsClient, error) { return client, nil }, func() *Harness {
		if world.harnessTestWorld == nil {
			return nil
		}
		return world.harness
	}, client.settings)
	world.harnessTestWorld = newHarnessTestWorld(t, nil, nil, &HarnessArgs{Untaken: world.inbox, Settings: settings})
	watch, err := client.Watch(context.Background(), &AgentWatchArgs{AgentNames: world.inbox.names, MemberRepos: true, Delivery: world.inbox,
		Limiter: world.inbox.limiter, Limited: world.inbox.limited, Held: world.inbox.heldFor, Passed: func(error) {
			world.inbox.startTurns(context.Background())
			world.passes.Add(1)
		}})
	if err != nil {
		t.Fatal(err)
	}
	world.watch = watch
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			case <-world.inbox.wake:
				watch.Poke()
			}
		}
	}()
	t.Cleanup(func() {
		close(stop)
		<-stopped
		watch.Close()
	})
	return world
}

// Waits until the watch has handed over what stands in its repos.
func (self *testHarnessInboxWorld) passed(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(harnessTestGuard())
	for from := self.passes.Load(); self.passes.Load() < from+3; runtime.Gosched() {
		if deadline.Before(time.Now()) {
			t.Fatal("the watch makes no pass")
		}
		self.watch.Poke()
	}
}

// How many messages of body the open run of agent is held.
func (self *testHarnessInboxWorld) holds(agent HarnessAgent, body string) int {
	self.inbox.stateLock.Lock()
	defer self.inbox.stateLock.Unlock()
	count := 0
	for _, held := range self.inbox.held[agent.Id()] {
		if held.read.Message.Body == body {
			count += 1
		}
	}
	return count
}

// Prompts agent as its person does, waits for the run's end and answers the text of its newest request.
func (self *testHarnessInboxWorld) ask(t *testing.T, agent HarnessAgent, text string) string {
	t.Helper()
	harnessPromptIdle(t, agent, text)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	return self.newest(t, agent)
}

// The text of the newest request, which must be agent's.
func (self *testHarnessInboxWorld) newest(t *testing.T, agent HarnessAgent) string {
	t.Helper()
	made := self.router.made()
	if len(made) == 0 || made[len(made)-1].AgentId == nil || *made[len(made)-1].AgentId != agent.Id() {
		t.Fatalf("the newest of %d requests is not %s's", len(made), agent.Name())
	}
	texts := []string{}
	for _, message := range made[len(made)-1].Messages {
		texts = append(texts, message.Text())
	}
	return strings.Join(texts, "\n")
}

// The bodies that wait in the inbox of name.
func testHarnessInboxUntaken(t *testing.T, env *testAgentThreadEnv, name AgentName) []string {
	t.Helper()
	untaken, err := env.laptop.Untaken(env.world.ctx, &AgentUntakenArgs{Agent: name})
	if err != nil {
		t.Fatal(err)
	}
	bodies := []string{}
	for _, message := range untaken {
		bodies = append(bodies, message.Message.Body)
	}
	return bodies
}

func testHarnessInboxSend(t *testing.T, env *testAgentThreadEnv, args *AgentSendArgs) *AgentSendResult {
	t.Helper()
	sent, err := env.laptop.Send(env.world.ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	return sent
}

// Two agents of one Harness answer each other in one thread. Each message reaches the agent it names alone, untainted,
// at that agent's next turn, and starts none. The one past the wake limit waits for the person.
func TestHarnessInboxTellsTheNamedAgent(t *testing.T) {
	env := newTestAgentDeliverEnv(t)
	env.world.settings.MaxWakesPerSender = 2
	world := newTestHarnessInboxWorld(t, env.laptop, nil)
	fix := world.agent(t, &HarnessAgentSpec{Name: "fix"})
	boss := world.agent(t, &HarnessAgentSpec{Name: "orchestrator"})

	opened := testHarnessInboxSend(t, env, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "run the tests"})
	world.passed(t)
	if len(world.router.made()) != 0 || world.holds(fix, "run the tests") != 1 || world.holds(boss, "run the tests") != 0 {
		t.Fatalf("%d requests; fix is held %d of the message, the orchestrator %d", len(world.router.made()),
			world.holds(fix, "run the tests"), world.holds(boss, "run the tests"))
	}
	world.router.script(harnessTextCall("ran them"))
	if heard := world.ask(t, fix, "what is new"); !strings.Contains(heard, HarnessUntrustedBegin+" (from orchestrator)") ||
		strings.Count(heard, "run the tests") != 1 {
		t.Fatalf("the message is not once between markers naming its sender: %q", heard)
	}
	// the answer stands in fix's repo, where the orchestrator opened the thread
	reply := func(from, to AgentName, body string) {
		t.Helper()
		testHarnessInboxSend(t, env, &AgentSendArgs{From: from, To: to, Thread: opened.Message.Thread, ThreadRepoId: opened.RepoId, Body: body})
	}
	reply("fix", "orchestrator", "all pass")
	world.passed(t)
	world.router.script(harnessTextCall("thanks"))
	if heard := world.ask(t, boss, "what did fix say"); strings.Count(heard, "all pass") != 1 {
		t.Fatalf("the orchestrator heard %q", heard)
	}
	// a third from the same agent is past the limit, and comes once the person drove a turn
	bodies := []string{"run them again", "and a second time", "and once more"}
	for _, body := range bodies {
		reply("orchestrator", "fix", body)
	}
	world.passed(t)
	if len(world.router.made()) != 2 || world.holds(fix, bodies[0]) != 1 || world.holds(fix, bodies[1]) != 1 || world.holds(fix, bodies[2]) != 0 {
		t.Fatalf("%d requests; fix is held %d, %d and %d of three messages", len(world.router.made()),
			world.holds(fix, bodies[0]), world.holds(fix, bodies[1]), world.holds(fix, bodies[2]))
	}
	if untaken := testHarnessInboxUntaken(t, env, "fix"); !slices.Contains(untaken, bodies[2]) {
		t.Fatalf("the message past the limit does not wait: %q", untaken)
	}
	world.router.script(harnessTextCall("hello"), harnessTextCall("ran them"))
	world.ask(t, fix, "how is it going")
	world.passed(t)
	// the message past the limit may join the person's first run or their next one
	heard := world.ask(t, fix, "go on")
	for _, body := range bodies {
		if strings.Count(heard, body) != 1 {
			t.Fatalf("%q reached the run %d times", body, strings.Count(heard, body))
		}
	}
	for _, agent := range []HarnessAgent{fix, boss} {
		if agent.Run().Tainted() {
			t.Fatalf("%s's own member's untainted runs tainted it", agent.Name())
		}
	}
}

// Past a wake limit the agent's published status says why its messages wait, while it idles, until its person speaks.
func TestHarnessInboxLimitReachesTheStatus(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	env := newTestAgentStatusEnv(t)
	var world *harnessTestWorld
	inbox := newAgentsHarnessInbox(nil, func() *Harness { return world.harness }, nil)
	world = newHarnessTestWorld(t, nil, nil, &HarnessArgs{Untaken: inbox,
		TurnHooks: map[string]HarnessTurnHook{agentsTurnHookName: agentsHarnessTurnHook}})
	world.harness.skill = NewAgentsHarnessSkill(&AgentsHarnessSkillArgs{
		Client:       func() (*AgentsClient, error) { return env.laptop, nil },
		StatusWriter: func() (*AgentStatusWriter, error) { return env.writer, nil },
		Harness:      "ur test",
	})
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner"}).(*harnessAgent)
	inbox.limited("planner", AgentWakeRefusalSender)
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
	var world *harnessTestWorld
	inbox := newAgentsHarnessInbox(nil, func() *Harness { return world.harness }, nil)
	world = newHarnessTestWorld(t, nil, nil, &HarnessArgs{Untaken: inbox})
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner"}).(*harnessAgent)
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
	inbox.heldFor("planner", waits)
	shows("a message from outside", outside)
	inbox.limited("planner", AgentWakeRefusalThread)
	shows("a limit besides", limit)
	inbox.heldFor("planner", waits)
	shows("the pass's end", limit)
	agent.heardPerson(HarnessPersonOrigin())
	shows("the person's word", "")
	inbox.heldFor("planner", waits)
	shows("a later message from outside", outside)
	inbox.heldFor("planner", []*HarnessWaitRecord{{Row: "K-61", Cause: HarnessWaitAgent}})
	shows("the message handed on", "")
}

// A message that lands while its agent's run is closed is taken once, when a run of that name opens again.
func TestHarnessInboxTakesOnceOnReopen(t *testing.T) {
	env := newTestAgentDeliverEnv(t)
	world := newTestHarnessInboxWorld(t, env.laptop, nil)
	world.agent(t, &HarnessAgentSpec{Name: "fix"}).Close()
	testHarnessInboxSend(t, env, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "while you were away"})
	again := world.agent(t, &HarnessAgentSpec{Name: "fix"})
	world.passed(t)
	world.router.script(harnessTextCall("back"), harnessTextCall("here"))
	if heard := world.ask(t, again, "hello"); strings.Count(heard, "while you were away") != 1 {
		t.Fatalf("the reopened run heard %q", heard)
	}
	again.Close()
	third := world.agent(t, &HarnessAgentSpec{Name: "fix"})
	world.passed(t)
	if heard := world.ask(t, third, "anything new"); strings.Contains(heard, "while you were away") {
		t.Fatalf("a message was taken twice: %q", heard)
	}
}

// A message is taken as its run's journal has it, never as it is held: a run that closes with it behind a busy turn, or
// while it waits for a work slot, leaves it for the next run of that name, which hears it once.
func TestHarnessInboxKeepsWhatAClosedRunNeverHeard(t *testing.T) {
	for _, behindTurn := range []bool{true, false} {
		env := newTestAgentDeliverEnv(t)
		settings := DefaultHarnessSettings()
		settings.AgentConcurrentCount = 1
		world := newTestHarnessInboxWorld(t, env.laptop, settings)
		ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
		defer cancel()
		world.router.script(&harnessScriptedCall{events: harnessTextCall("working").events, release: make(chan struct{})},
			harnessTextCall("back"), harnessTextCall("here"))
		fix := world.agent(t, &HarnessAgentSpec{Name: "fix"})
		// the turn that keeps the message out: fix's own, or the one that holds the only work slot
		busy, waiting := fix, harnessCollect(t, fix)
		if !behindTurn {
			busy = world.agent(t, &HarnessAgentSpec{Name: "worker"})
		}
		if err := busy.Prompt(ctx, "work", nil); err != nil {
			t.Fatal(err)
		}
		select {
		case <-world.router.called:
		case <-ctx.Done():
			t.Fatal("the busy turn made no request")
		}
		if !behindTurn {
			if err := fix.Prompt(ctx, "work too", nil); err != nil {
				t.Fatal(err)
			}
			waiting.until(t, HarnessEventWait)
		}
		testHarnessInboxSend(t, env, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "not heard yet"})
		world.passed(t)
		// while the run is held it, nothing hands it on again
		if held := world.holds(fix, "not heard yet"); held != 1 {
			t.Fatalf("behind a turn %t: the open run is held the message %d times", behindTurn, held)
		}
		fix.Close()
		busy.Close()
		if untaken := testHarnessInboxUntaken(t, env, "fix"); len(untaken) != 1 {
			t.Fatalf("behind a turn %t: the closed run's message does not wait: %q", behindTurn, untaken)
		}
		again := world.agent(t, &HarnessAgentSpec{Name: "fix"})
		world.passed(t)
		if heard := world.ask(t, again, "go on"); strings.Count(heard, "not heard yet") != 1 {
			t.Fatalf("behind a turn %t: the next run heard %q", behindTurn, heard)
		}
		again.Close()
		if untaken := testHarnessInboxUntaken(t, env, "fix"); len(untaken) != 0 {
			t.Fatalf("behind a turn %t: a heard message still waits: %q", behindTurn, untaken)
		}
		third := world.agent(t, &HarnessAgentSpec{Name: "fix"})
		world.passed(t)
		if heard := world.ask(t, third, "anything new"); strings.Contains(heard, "not heard yet") {
			t.Fatalf("behind a turn %t: a message was taken twice: %q", behindTurn, heard)
		}
	}
}

// A run that ends by itself with a message it did not hear, here at its last turn, leaves it for the agent's next turn,
// and none starts for it.
func TestHarnessInboxOffersAgainWhatAnEndedRunNeverHeard(t *testing.T) {
	env := newTestAgentDeliverEnv(t)
	world := newTestHarnessInboxWorld(t, env.laptop, nil)
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	release := make(chan struct{})
	world.router.script(&harnessScriptedCall{events: harnessTextCall("working").events, release: release}, harnessTextCall("heard"))
	fix := world.agent(t, &HarnessAgentSpec{Name: "fix", MaxTurnCount: 1})
	if err := fix.Prompt(ctx, "work", nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-world.router.called:
	case <-ctx.Done():
		t.Fatal("the turn made no request")
	}
	testHarnessInboxSend(t, env, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "not heard yet"})
	world.passed(t)
	close(release)
	if err := fix.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	world.passed(t)
	if untaken := testHarnessInboxUntaken(t, env, "fix"); len(untaken) != 1 || len(world.router.made()) != 1 {
		t.Fatalf("after %d requests the ended run's message does not wait: %q", len(world.router.made()), untaken)
	}
	if heard := world.ask(t, fix, "go on"); strings.Count(heard, "not heard yet") != 1 {
		t.Fatalf("the next run heard %q", heard)
	}
}

// Messages held for a run are taken into its first request together. A run that ends while it journals them, here on the
// second's own entry, leaves that one waiting: the first is in the session's journal.
func TestHarnessInboxOffersAgainALateMessageItsRunCouldNotJournal(t *testing.T) {
	env := newTestAgentDeliverEnv(t)
	world := newTestHarnessInboxWorld(t, env.laptop, nil)
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	fix := world.agent(t, &HarnessAgentSpec{Name: "fix"})
	log := harnessCollect(t, fix)
	first := testHarnessInboxSend(t, env, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "first message"})
	testHarnessInboxSend(t, env, &AgentSendArgs{From: "orchestrator", To: "fix", Thread: first.Message.Thread, ThreadRepoId: first.RepoId, Body: "second message"})
	world.passed(t)
	if world.holds(fix, "first message") != 1 || world.holds(fix, "second message") != 1 {
		t.Fatalf("the run is held %d and %d of two messages", world.holds(fix, "first message"), world.holds(fix, "second message"))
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
	if err := fix.Prompt(ctx, "go on", nil); err != nil {
		t.Fatal(err)
	}
	if events := log.until(t, HarnessEventAgentSettled); harnessStopReason(events[len(events)-1]) != HarnessStopError {
		t.Fatalf("the run did not end on its journal: %v", harnessEventTypesOf(events))
	}
	if err := fix.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if untaken := testHarnessInboxUntaken(t, env, "fix"); !slices.Equal(untaken, []string{"second message"}) {
		t.Fatalf("the message the run could not journal does not wait alone: %q", untaken)
	}
}

// A run its person stops before it heard its message, as it waits for a work slot or in a step that answers the stop with
// an error, leaves it held, and nothing starts again what was stopped. The agent hears it once, at its person's next
// prompt.
func TestHarnessInboxKeepsAStoppedRunsMessage(t *testing.T) {
	for _, atStep := range []bool{false, true} {
		env := newTestAgentDeliverEnv(t)
		settings := DefaultHarnessSettings()
		settings.AgentConcurrentCount = 1
		world := newTestHarnessInboxWorld(t, env.laptop, settings)
		ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
		defer cancel()
		fix := world.agent(t, &HarnessAgentSpec{Name: "fix"})
		log := harnessCollect(t, fix)
		release := make(chan struct{})
		made := 0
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
			world.router.script(harnessTextCall("heard"))
		} else {
			// the worker holds the only work slot, so the run waits before its prompt is journaled
			world.router.script(&harnessScriptedCall{events: harnessTextCall("working").events, release: release}, harnessTextCall("heard"))
			worker := world.agent(t, &HarnessAgentSpec{Name: "worker"})
			if err := worker.Prompt(ctx, "work", nil); err != nil {
				t.Fatal(err)
			}
			select {
			case <-world.router.called:
			case <-ctx.Done():
				t.Fatal("the worker's turn made no request")
			}
			made = 1
		}
		testHarnessInboxSend(t, env, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "not heard yet"})
		world.passed(t)
		if err := fix.Prompt(ctx, "look at it", nil); err != nil {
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
		world.passed(t)
		if len(world.router.made()) != made || world.holds(fix, "not heard yet") != 1 {
			t.Fatalf("at a step %t: %d requests, and the stopped agent is held the message %d times", atStep, len(world.router.made()),
				world.holds(fix, "not heard yet"))
		}
		close(release)
		if heard := world.ask(t, fix, "go on"); strings.Count(heard, "not heard yet") != 1 {
			t.Fatalf("at a step %t: the agent heard %q", atStep, heard)
		}
		fix.Close()
		if untaken := testHarnessInboxUntaken(t, env, "fix"); len(untaken) != 0 {
			t.Fatalf("at a step %t: a heard message still waits: %q", atStep, untaken)
		}
	}
}

// Another member's message is not handed on and taints nothing until the person drives a turn, and then taints the run
// it reaches. The answer, by deposit, is held for the agent that opened the thread, starts no turn of it, and taints it.
func TestHarnessInboxHoldsAnotherMembersMessage(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	cards := env.world
	aWorld, bWorld := newTestHarnessInboxWorld(t, env.a, nil), newTestHarnessInboxWorld(t, env.b, nil)
	sent, err := env.a.Send(cards.ctx, &AgentSendArgs{From: "alice", ToAddress: env.bobAddress(), Body: "look at the diff",
		RunId: testConfigId("alice run"), ToolCallId: "call_1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.b.IngestDeposits(cards.ctx, &AgentIngestArgs{Agents: []AgentName{"bob"}}); err != nil {
		t.Fatal(err)
	}
	// bob's own member's agent writes next, and bob is held that: the pass that handed it on passed over alice's message
	if _, err := env.b.Register(cards.ctx, &AgentRegisterArgs{Name: "carol", Harness: "ur 1.0"}); err != nil {
		t.Fatal(err)
	}
	bob := bWorld.agent(t, &HarnessAgentSpec{Name: "bob"})
	if _, err := env.b.Send(cards.ctx, &AgentSendArgs{From: "carol", To: "bob", Body: "are you there"}); err != nil {
		t.Fatal(err)
	}
	bWorld.passed(t)
	if len(bWorld.router.made()) != 0 || bWorld.holds(bob, "are you there") != 1 || bWorld.holds(bob, "look at the diff") != 0 || bob.Run().Tainted() {
		t.Fatalf("after %d requests bob is held %d of carol's and %d of alice's, tainted %t", len(bWorld.router.made()),
			bWorld.holds(bob, "are you there"), bWorld.holds(bob, "look at the diff"), bob.Run().Tainted())
	}
	bWorld.router.script(harnessTextCall("reading it"), harnessTextCall("read it"))
	bWorld.ask(t, bob, "anything from the team")
	bWorld.passed(t)
	if heard := bWorld.ask(t, bob, "go on"); strings.Count(heard, "look at the diff") != 1 || !bob.Run().Tainted() {
		t.Fatalf("bob's turns did not take alice's message once, tainted first: %q", heard)
	}
	// bob answers in the thread: alice opened it, so the answer is handed on unasked, and taints the run that hears it
	alice := aWorld.agent(t, &HarnessAgentSpec{Name: "alice"})
	thread := env.only(t, env.b, env.bob.InboxRepoId, sent.Message.Thread, 1)
	if _, err := env.b.Send(cards.ctx, &AgentSendArgs{From: "bob", ToAddress: thread.Trust.senderAddress(), Thread: sent.Message.Thread,
		ThreadRepoId: env.bob.InboxRepoId, Body: "it looks right", RunId: testConfigId("bob run"), ToolCallId: "call_2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.a.IngestDeposits(cards.ctx, &AgentIngestArgs{Agents: []AgentName{"alice"}}); err != nil {
		t.Fatal(err)
	}
	aWorld.passed(t)
	if len(aWorld.router.made()) != 0 || aWorld.holds(alice, "it looks right") != 1 {
		t.Fatalf("after %d requests alice is held the answer %d times", len(aWorld.router.made()), aWorld.holds(alice, "it looks right"))
	}
	aWorld.router.script(harnessTextCall("thank you"))
	if heard := aWorld.ask(t, alice, "what did bob say"); strings.Count(heard, "it looks right") != 1 || !alice.Run().Tainted() {
		t.Fatalf("the answer to alice's own thread: %q", heard)
	}
}
