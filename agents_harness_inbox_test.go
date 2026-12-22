//go:build !ios_extension && !sidecar_http && !js

// A message in an inbox reaches the open run of the agent it names (§20.7), over real agents clients, a scripted model
// and in-memory repos.

package sidecar

import (
	"context"
	"strings"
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
	queued := make(chan struct{}, 1)
	t.Cleanup(bob.Subscribe(func(event *HarnessEvent) {
		steering := []string{}
		if event.Type == HarnessEventQueueUpdate && event.Decode("steering", &steering) && strings.Contains(strings.Join(steering, "\n"), "look at the diff") {
			select {
			case queued <- struct{}{}:
			default:
			}
		}
	}))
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
