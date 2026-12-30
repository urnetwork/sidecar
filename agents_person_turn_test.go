//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The person's own message to an agent by its name starts a turn of it where it is idle (owner decision 1477): from this
// device and from another of theirs, several at once one turn, one that comes during a run no second one where the run
// reads it. So does, within the wake limits, what an untainted run that they started asks of it for them (CO-23), and what
// they approved on its card (agents_prompt_approved_test.go), and nothing else. No message of the person to every agent starts any, and none of an agent, a tool, an agent's shell, another
// member, a tagged sidecar or a push that only says it is the person's. An agent that was stopped, after a restart too, is
// paused or has ended stays as it is, and so does one that hears of an old message. No message is tried twice. The daemon as
// ur starts it is in cli/agents_inbox_daemon_test.go.

package sidecar

import (
	"context"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A Harness whose agents hear their inboxes as the upkeep has it, on a laptop beside its person's phone.
type testPersonTurns struct {
	t       *testing.T
	env     *testAgentThreadEnv
	clock   *harnessTestClock
	laptop  *AgentsClient
	phone   *AgentsClient
	harness *testAgentsHarnessWorld
	// what each start of the harness is made with
	args  *HarnessArgs
	inbox *agentsHarnessInbox
	// what each inbox asks of the person's approvals, nil for one that proves none
	approved func(ctx context.Context, message *AgentMessageRead, agentId Id) error
	// the watch's passes that have ended, with what they started
	passes atomic.Int64
	watch  *AgentInboxWatch
	unwake func()
}

func newTestPersonTurns(t *testing.T) *testPersonTurns {
	t.Helper()
	env := newTestAgentDeliverEnv(t)
	turns := &testPersonTurns{t: t, env: env, clock: newHarnessTestClock()}
	env.world.timers = turns.clock
	turns.laptop, turns.phone = env.world.client(env.world.laptop), env.world.client(env.world.phone)
	turns.inbox = turns.newInbox()
	turns.harness = newTestAgentsHarness(t, turns.laptop, func(args *HarnessArgs) {
		args.Clock, args.Untaken, args.OpenRuns = turns.clock, turns.inbox, newHarnessTestStoreOpenRuns(t)
		args.RunReader = &harnessTestRunReader{journal: args.Journal.(*harnessTestJournal)}
		turns.args = args
	})
	return turns
}

func (self *testPersonTurns) newInbox() *agentsHarnessInbox {
	inbox := newAgentsHarnessInbox(func() (*AgentsClient, error) { return self.laptop, nil },
		func() *Harness { return self.harness.harness }, self.env.world.settings)
	inbox.approved = self.approved
	return inbox
}

// The next start of the app or daemon on the same stores: its one agent, opened again.
func (self *testPersonTurns) restart() HarnessAgent {
	self.t.Helper()
	self.deafen()
	self.harness.harness.Close()
	self.inbox = self.newInbox()
	self.args.Untaken = self.inbox
	harness, err := NewHarness(self.args)
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(harness.Close)
	self.harness.harness = harness
	reopened, err := harness.Reopen(context.Background())
	if err != nil || len(reopened) != 1 {
		self.t.Fatalf("opened %d agents again: %v", len(reopened), err)
	}
	self.listen()
	return reopened[0]
}

// Watches the inboxes as agentsUpkeep.runInbox does.
func (self *testPersonTurns) listen() {
	self.t.Helper()
	watch, err := self.laptop.Watch(context.Background(), &AgentWatchArgs{AgentNames: self.inbox.names, MemberRepos: true, Delivery: self.inbox,
		Limiter: self.inbox.limiter, Passed: func(err error) {
			self.inbox.startTurns(context.Background())
			self.passes.Add(1)
		}})
	if err != nil {
		self.t.Fatal(err)
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			case <-self.inbox.wake:
				watch.Poke()
			}
		}
	}()
	self.watch = watch
	self.unwake = func() {
		close(stop)
		<-stopped
		watch.Close()
	}
	self.t.Cleanup(func() {
		// a restart listens again, and the later of the two ends it
		if self.unwake != nil {
			self.deafen()
		}
	})
}

func (self *testPersonTurns) deafen() {
	self.unwake()
	self.unwake = nil
}

func (self *testPersonTurns) await(what string, done func() bool) {
	self.t.Helper()
	deadline := time.Now().Add(harnessTestGuard())
	for !done() {
		if deadline.Before(time.Now()) {
			self.t.Fatalf("waited too long for %s", what)
		}
		runtime.Gosched()
	}
}

// Waits until everything that was written is handed over and agent rests again.
func (self *testPersonTurns) quiet(agent HarnessAgent) {
	self.t.Helper()
	for range 2 {
		from := self.passes.Load()
		self.await("two passes of the watch", func() bool {
			self.watch.Poke()
			return from+2 <= self.passes.Load()
		})
		harnessAwaitIdle(self.t, agent)
	}
}

// An agent that had its first prompt and rests.
func (self *testPersonTurns) agent(name string) HarnessAgent {
	self.t.Helper()
	agent, err := self.harness.harness.NewAgent(context.Background(), &HarnessAgentSpec{Name: name, Model: harnessTestModel})
	if err != nil {
		self.t.Fatal(err)
	}
	self.harness.router.script(harnessTextCall("I will."))
	self.harness.ask(self.t, agent, "Look after the shirts.")
	return agent
}

func (self *testPersonTurns) say(client *AgentsClient, name string, body string) *AgentSendToolResult {
	self.t.Helper()
	sent, err := client.SendAsPerson(self.env.world.ctx, &AgentPersonSendArgs{To: name, Body: body})
	if err != nil {
		self.t.Fatal(err)
	}
	return sent
}

// Whether agent's run is held a message of body.
func (self *testPersonTurns) holds(agent HarnessAgent, body string) bool {
	self.inbox.stateLock.Lock()
	defer self.inbox.stateLock.Unlock()
	return slices.ContainsFunc(self.inbox.held[agent.Id()], func(held *agentsHeldMessage) bool { return held.read.Message.Body == body })
}

// How often the newest request holds text.
func (self *testPersonTurns) heard(text string) int {
	self.t.Helper()
	made := self.harness.router.made()
	count := 0
	for _, message := range made[len(made)-1].Messages {
		count += strings.Count(message.Text(), text)
	}
	return count
}

// Fails unless the model has had count requests in all once everything rests.
func (self *testPersonTurns) requests(agent HarnessAgent, what string, count int) {
	self.t.Helper()
	self.quiet(agent)
	if made := len(self.harness.router.made()); made != count {
		self.t.Fatalf("%s: %d requests to the model, not %d", what, made, count)
	}
}

func TestThePersonsMessageStartsOneTurnOfAnIdleAgent(t *testing.T) {
	turns := newTestPersonTurns(t)
	router := turns.harness.router
	agent := turns.agent("helper")
	turns.listen()
	turns.requests(agent, "nothing was written", 1)

	for i, from := range []struct {
		what   string
		client *AgentsClient
	}{{what: "this device", client: turns.laptop}, {what: "the phone", client: turns.phone}} {
		text := "and without the brown ones, from " + from.what + "?"
		router.script(harnessTextCall("Then there are five."))
		turns.say(from.client, "helper", text)
		turns.requests(agent, "a message from "+from.what, 2+i)
		if turns.heard(text) != 1 || turns.heard("Your person wrote to your inbox") != 1+i {
			t.Fatalf("the turn did not hear the person's message from %s once, as theirs", from.what)
		}
	}
	if agent.Run().Tainted() {
		t.Fatal("the person's own message tainted the run")
	}
	// it is no prompt of theirs: nothing in the run stands as the person's word but what they typed there
	native := agent.(*harnessAgent)
	native.stateLock.Lock()
	personCount := len(native.personMessages)
	native.stateLock.Unlock()
	if personCount != 1 {
		t.Fatalf("%d messages of the run stand as the person's prompts", personCount)
	}

	// several that come during a run whose last request is made start one turn between them, once it ends
	release := make(chan struct{})
	router.script(&harnessScriptedCall{events: harnessTextCall("Counting.").events, release: release}, harnessTextCall("Three, two and one."))
	if err := agent.Prompt(context.Background(), "Count them.", nil); err != nil {
		t.Fatal(err)
	}
	turns.await("the count's request", func() bool { return len(router.made()) == 4 })
	texts := []string{"how many are red?", "how many are blue?", "how many are green?"}
	for i, text := range texts {
		turns.say([]*AgentsClient{turns.laptop, turns.phone}[i%2], "helper", text)
	}
	turns.await("three held messages", func() bool {
		turns.inbox.stateLock.Lock()
		defer turns.inbox.stateLock.Unlock()
		return len(turns.inbox.held[agent.Id()]) == len(texts)
	})
	close(release)
	turns.requests(agent, "three messages during a run", 5)
	for _, text := range texts {
		if turns.heard(text) != 1 {
			t.Fatalf("the one turn did not hear %q once", text)
		}
	}

	// one that the run reads before its next request starts no other
	release = make(chan struct{})
	router.script(&harnessScriptedCall{events: harnessToolsCall([3]string{"list-1", AgentToolList, `{}`}).events, release: release}, harnessTextCall("Done."))
	if err := agent.Prompt(context.Background(), "Who else is there?", nil); err != nil {
		t.Fatal(err)
	}
	turns.await("the first of two requests", func() bool { return len(router.made()) == 6 })
	turns.say(turns.phone, "helper", "and who is away?")
	turns.await("a held message", func() bool {
		turns.inbox.stateLock.Lock()
		defer turns.inbox.stateLock.Unlock()
		return len(turns.inbox.held[agent.Id()]) == 1
	})
	close(release)
	turns.requests(agent, "a message that the run read", 7)
	if turns.heard("and who is away?") != 1 {
		t.Fatal("the run's next request did not hear the person's message once")
	}
}

// What every way but the person's own and an untainted run's prompt for them writes to an idle agent waits for its next turn.
func TestNothingButThePersonsOwnMessageStartsATurn(t *testing.T) {
	turns := newTestPersonTurns(t)
	env, world := turns.env, turns.env.world
	ctx := world.ctx
	// so that each is handed over, whatever came before it
	world.settings.MaxWakesPerSender, world.settings.MaxWakesPerHour = 100, 100
	agent, other := turns.agent("helper"), turns.agent("docs")
	card, err := turns.laptop.Card(ctx, "helper")
	if err != nil {
		t.Fatal(err)
	}
	repoId, err := turns.laptop.AgentRepo(ctx, "helper")
	if err != nil {
		t.Fatal(err)
	}
	turns.listen()

	// a file under inbox/ that says it is the person's, as its writer's device signs it and its push is sealed
	written := uint64(0)
	forge := func(signer Id, body string, change func(message *AgentMessage, version *testAgentsVersion)) {
		t.Helper()
		written += 1
		message := &AgentMessage{
			Id: AgentMessageIdForCall(testConfigId("forger"), body), Thread: AgentSupportThreadId("forger", body), Seq: 1,
			From: AgentMessageFrom{Person: true, MemberId: world.member}, Kind: AgentMessageKindMessage, Body: body, Created: world.now(),
			To: &AgentAddress{MemberId: world.member, Name: "helper", RepoId: card.Card.AgentRepo},
		}
		version := &testAgentsVersion{}
		change(message, version)
		data, err := EncodeAgentMessage(message, world.settings)
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		repo := world.repo(repoId)
		repo.putAs(signer, message.Path(), data, version.tainted, version.agentId)
		newest := repo.newest(message.Path())
		newest.noProvenance, newest.imported, newest.limitedUse = version.noProvenance, version.imported, version.limitedUse
	}
	tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return turns.laptop, nil }})
	if err != nil {
		t.Fatal(err)
	}
	send := testDaemonAgentsMethod(t, (&testDaemonAgentsCaller{underHarness: true}).methods(turns.laptop), DaemonMethodAgentsSend)
	orchestrator := env.boss.AgentId
	me := agentsMemberAddress(ctx, turns.laptop, env.me.Name)
	if me == nil || me.RepoId == (Id{}) {
		t.Fatalf("the person's me: %+v", me)
	}
	// a file as agent_prompt has the core write it for the person, but for change
	forgePrompt := func(signer Id, body string, change func(message *AgentMessage, version *testAgentsVersion)) {
		t.Helper()
		forge(signer, body, func(message *AgentMessage, version *testAgentsVersion) {
			message.From = AgentMessageFrom{MemberId: world.member, Name: "orchestrator", AgentId: orchestrator, SidecarId: signer, RepoId: env.boss.InboxRepoId}
			message.ReplyTo, version.agentId = me, &orchestrator
			change(message, version)
		})
	}
	// the person's thread to every agent
	toAll := ""
	ways := []struct {
		what  string
		write func(body string) error
		// it waits in the inbox for a turn that the person drives, and isn't handed over before
		outside bool
	}{
		{what: "another agent", write: func(body string) error {
			_, err := turns.laptop.Send(ctx, &AgentSendArgs{From: "orchestrator", To: "helper", Body: body})
			return err
		}},
		{what: "an agent that read what nobody vouches for", write: func(body string) error {
			_, err := turns.laptop.Send(ctx, &AgentSendArgs{From: "orchestrator", To: "helper", Body: body, Tainted: true})
			return err
		}},
		{what: "a tool call, as MCP makes it too", write: func(body string) error {
			_, err := tools.Send(ctx, (&testAgentsCaller{}).caller("orchestrator"), &AgentSendToolArgs{To: "helper", Body: body})
			return err
		}},
		{what: "an agent's shell that says the person said yes", write: func(body string) error {
			_, err := send.Handler(ctx, testDaemonAgentsCall(t, &DaemonAgentsSendParams{To: "helper", Body: body}, true, "orchestrator"))
			return err
		}},
		{what: "an agent's push that says it is the person's", write: func(body string) error {
			forge(world.laptop, body, func(message *AgentMessage, version *testAgentsVersion) { version.agentId = &orchestrator })
			return nil
		}},
		{what: "a tainted push that says it is the person's", write: func(body string) error {
			forge(world.laptop, body, func(message *AgentMessage, version *testAgentsVersion) { version.tainted = true })
			return nil
		}},
		{what: "a push nobody can place", write: func(body string) error {
			forge(world.laptop, body, func(message *AgentMessage, version *testAgentsVersion) { version.noProvenance = true })
			return nil
		}},
		{what: "a push brought in from elsewhere", write: func(body string) error {
			forge(world.laptop, body, func(message *AgentMessage, version *testAgentsVersion) { version.imported = true })
			return nil
		}},
		{what: "a push under limited use", write: func(body string) error {
			forge(world.laptop, body, func(message *AgentMessage, version *testAgentsVersion) { version.limitedUse = true })
			return nil
		}},
		{what: "another member's device in this person's name", write: func(body string) error {
			forge(world.otherDevice, body, func(message *AgentMessage, version *testAgentsVersion) {})
			return nil
		}, outside: true},
		{what: "another member's person", write: func(body string) error {
			forge(world.otherDevice, body, func(message *AgentMessage, version *testAgentsVersion) { message.From.MemberId = world.otherMember })
			return nil
		}, outside: true},
		{what: "a tainted run's prompt for the person", write: func(body string) error {
			_, err := turns.laptop.Send(ctx, &AgentSendArgs{From: "orchestrator", To: "helper", Body: body, ReplyTo: me, Tainted: true})
			return err
		}},
		{what: "an agent's prompt whose report goes to an agent", write: func(body string) error {
			_, err := turns.laptop.Send(ctx, &AgentSendArgs{From: "orchestrator", To: "helper", Body: body,
				ReplyTo: agentsMemberAddress(ctx, turns.laptop, "orchestrator")})
			return err
		}},
		{what: "a prompt brought in from elsewhere", write: func(body string) error {
			forgePrompt(world.laptop, body, func(message *AgentMessage, version *testAgentsVersion) { version.imported = true })
			return nil
		}},
		{what: "a prompt under limited use", write: func(body string) error {
			forgePrompt(world.laptop, body, func(message *AgentMessage, version *testAgentsVersion) { version.limitedUse = true })
			return nil
		}},
		{what: "a prompt that no run signed", write: func(body string) error {
			forgePrompt(world.laptop, body, func(message *AgentMessage, version *testAgentsVersion) { version.agentId = nil })
			return nil
		}},
		{what: "a prompt from a tagged sidecar of the member", write: func(body string) error {
			forgePrompt(world.cloud, body, func(message *AgentMessage, version *testAgentsVersion) {})
			return nil
		}},
		{what: "another member's prompt in this person's name", write: func(body string) error {
			forgePrompt(world.otherDevice, body, func(message *AgentMessage, version *testAgentsVersion) {})
			return nil
		}, outside: true},
		{what: "a tagged sidecar of the member", write: func(body string) error {
			forge(world.cloud, body, func(message *AgentMessage, version *testAgentsVersion) {})
			return nil
		}},
		{what: "the person to every agent", write: func(body string) error {
			sent, err := turns.phone.SendAsPerson(ctx, &AgentPersonSendArgs{Broadcast: true, Body: body})
			if err == nil {
				toAll = sent.Thread
			}
			if err == nil && (sent.RecipientState != "" || sent.RecipientStopped) {
				t.Fatalf("who writes to every agent hears of one: %+v", sent)
			}
			return err
		}},
		{what: "the person to every agent, in the same thread", write: func(body string) error {
			_, err := turns.phone.SendAsPerson(ctx, &AgentPersonSendArgs{To: agentMessageToAll, Thread: toAll, Body: body})
			return err
		}},
	}
	for _, way := range ways {
		if err := way.write("a message from " + way.what); err != nil {
			t.Fatalf("%s: %v", way.what, err)
		}
		turns.requests(agent, way.what, 2)
		if held := turns.holds(agent, "a message from "+way.what); held == way.outside {
			t.Fatalf("%s: handed over %t", way.what, held)
		}
	}
	if written == 0 {
		t.Fatal("nothing was forged")
	}

	// among them the person's own starts one
	turns.harness.router.script(harnessTextCall("Five."))
	turns.say(turns.phone, "helper", "how many are there?")
	turns.requests(agent, "the person's own", 3)
	for _, text := range []string{"how many are there?", "a message from another agent"} {
		if turns.heard(text) != 1 {
			t.Fatalf("the person's turn did not read %q", text)
		}
	}
	// what they wrote to every agent waits for each one's own turn, and an answer to one in that thread is to it by name
	const said = "a message from the person to every agent, in the same thread"
	if turns.heard(said) != 1 || !turns.holds(other, said) {
		t.Fatal("what went to every agent did not reach each in a turn of its own")
	}
	turns.harness.router.script(harnessTextCall("Two."))
	if _, err := turns.phone.SendAsPerson(ctx, &AgentPersonSendArgs{To: "docs", Thread: toAll, Body: "how many are yours?"}); err != nil {
		t.Fatal(err)
	}
	turns.requests(other, "the person's answer to one agent in a thread to all", 4)
	if turns.heard("how many are yours?") != 1 || turns.heard(said) != 1 || turns.holds(agent, "how many are yours?") {
		t.Fatal("the answer to one agent did not reach it alone, with what waited for it")
	}
}

// "Have the agent in build1 run the tests and tell me": what a run that the person started asks for them starts one turn of
// an idle agent, each time within the wake limits, which such a turn doesn't start again. It is no word of the person's.
func TestAPromptForThePersonStartsOneTurnOfAnIdleAgent(t *testing.T) {
	turns := newTestPersonTurns(t)
	env, ctx, router := turns.env, turns.env.world.ctx, turns.harness.router
	env.world.settings.MaxWakesPerSender = 2
	agent := turns.agent("helper")
	me := agentsMemberAddress(ctx, turns.laptop, env.me.Name)
	if me == nil || me.RepoId == (Id{}) {
		t.Fatalf("the person's me: %+v", me)
	}
	prompt := func(text string) {
		t.Helper()
		if _, err := turns.laptop.Send(ctx, &AgentSendArgs{From: "orchestrator", To: "helper", Body: text, ReplyTo: me}); err != nil {
			t.Fatal(err)
		}
	}
	turns.listen()
	for i, text := range []string{"run the tests and tell me", "now the slow ones"} {
		router.script(harnessTextCall("I run them."))
		prompt(text)
		turns.requests(agent, text, 2+i)
		if turns.heard(text) != 1 || turns.heard("An agent that your person put to work asks this of you") != 1+i ||
			turns.heard("Your person wrote to your inbox") != 0 {
			t.Fatalf("the turn did not hear %q once, as an agent's", text)
		}
	}
	native := agent.(*harnessAgent)
	native.stateLock.Lock()
	personCount := len(native.personMessages)
	native.stateLock.Unlock()
	if personCount != 1 || agent.Run().Tainted() {
		t.Fatalf("%d messages of the run stand as the person's prompts, and it is tainted: %t", personCount, agent.Run().Tainted())
	}
	prompt("and once more")
	turns.requests(agent, "a prompt past the limit of one sender", 3)
	if turns.holds(agent, "and once more") {
		t.Fatal("a prompt past the limit of one sender was handed over")
	}
}

// A prompt for the person starts no turn of an agent that was stopped, and is read at its next.
func TestAPromptForThePersonWaitsForAStoppedAgent(t *testing.T) {
	turns := newTestPersonTurns(t)
	ctx, router := turns.env.world.ctx, turns.harness.router
	agent := turns.agent("helper")
	turns.listen()
	agent.AbortAs(HarnessPersonOrigin())
	if _, err := turns.laptop.Send(ctx, &AgentSendArgs{From: "orchestrator", To: "helper", Body: "run the tests",
		ReplyTo: agentsMemberAddress(ctx, turns.laptop, turns.env.me.Name)}); err != nil {
		t.Fatal(err)
	}
	turns.requests(agent, "a prompt to a stopped agent", 1)
	router.script(harnessTextCall("Here."))
	turns.harness.ask(t, agent, "Go on.")
	turns.requests(agent, "its next prompt", 2)
	if turns.heard("run the tests") != 1 {
		t.Fatal("the prompt after a stop did not read what waited")
	}
}

// As many messages to every agent as a turn takes at once keep none to one agent by name waiting.
func TestWhatWentToEveryAgentHoldsUpNoMessageByName(t *testing.T) {
	turns := newTestPersonTurns(t)
	turns.env.world.settings.InboxResultMessageCount = 1
	agent := turns.agent("helper")
	turns.listen()
	if _, err := turns.phone.SendAsPerson(turns.env.world.ctx, &AgentPersonSendArgs{Broadcast: true, Body: "we close at six"}); err != nil {
		t.Fatal(err)
	}
	turns.requests(agent, "a message to every agent", 1)
	if !turns.holds(agent, "we close at six") {
		t.Fatal("a message to every agent was not handed over")
	}
	turns.harness.router.script(harnessTextCall("Five."))
	turns.say(turns.phone, "helper", "how many are there?")
	turns.requests(agent, "a message by name", 2)
	if turns.heard("how many are there?") != 1 || turns.heard("we close at six") != 1 {
		t.Fatal("the turn did not read both")
	}
}

// Which messages are the person's own act, of those that the reader's class alone doesn't tell.
func TestThePersonsOwnActIsAMessageWrittenByHand(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	sent, err := env.phone.Send(world.ctx, &AgentSendArgs{Person: true, To: "fix", Body: "how close?"})
	if err != nil {
		t.Fatal(err)
	}
	place, err := env.laptop.placeWithRepo()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what   string
		change func(read *AgentMessageRead)
		own    bool
	}{
		{what: "as it is written", change: func(read *AgentMessageRead) {}, own: true},
		{what: "a close", change: func(read *AgentMessageRead) { read.Message.Kind = AgentMessageKindClose }},
		{what: "a run for an attached session", change: func(read *AgentMessageRead) { read.Message.Kind = AgentMessageKindRun }},
		{what: "a Team inbox's", change: func(read *AgentMessageRead) {
			read.teamOwnPerson, read.Trust.Class = true, AgentMessageTrustUntrusted
		}},
		{what: "one left by deposit", change: func(read *AgentMessageRead) { read.Trust.Deposited = true }},
		{what: "one with an agent", change: func(read *AgentMessageRead) { read.Trust.Sender.AgentId = &env.boss.AgentId }},
		{what: "one signed by another device than its sender's", change: func(read *AgentMessageRead) { read.SignerSidecarId = world.laptop }},
	} {
		thread, err := env.laptop.Thread(world.ctx, sent.RepoId, sent.Message.Thread)
		if err != nil || len(thread.Messages) != 1 {
			t.Fatalf("the thread: %+v, %v", thread, err)
		}
		c.change(thread.Messages[0])
		if own := place.personsOwn(thread.Messages[0]); own != c.own {
			t.Errorf("%s: the person's own %t", c.what, own)
		}
	}
}

// No turn starts of an agent that was stopped or has ended, nor for a message from before the device was reached, and one
// that the budget refuses isn't tried again.
func TestThePersonsMessageWaitsWhereNoTurnMayStart(t *testing.T) {
	turns := newTestPersonTurns(t)
	router := turns.harness.router
	agent := turns.agent("helper")
	turns.listen()
	agent.AbortAs(HarnessPersonOrigin())
	turns.say(turns.phone, "helper", "are you there?")
	turns.requests(agent, "a stopped agent", 1)
	router.script(harnessTextCall("Here."))
	turns.harness.ask(t, agent, "Go on.")
	turns.requests(agent, "its next prompt", 2)
	if turns.heard("are you there?") != 1 {
		t.Fatal("the prompt after a stop did not read what waited")
	}

	// written while nothing here listened, and heard only after this device read as offline
	turns.deafen()
	turns.say(turns.phone, "helper", "good morning")
	turns.clock.Advance(turns.env.world.settings.OfflineAfter)
	turns.listen()
	turns.requests(agent, "an old message", 2)

	router.script(&harnessScriptedCall{refuse: &InferError{Code: InferErrorInsufficientQuota, Reason: InferQuotaReasonBalance,
		Model: harnessTestModel, Message: "the balance ran out."}})
	turns.say(turns.phone, "helper", "how many now?")
	turns.requests(agent, "a turn without budget", 3)
	if turns.heard("good morning") != 1 {
		t.Fatal("the next turn did not read the old message")
	}

	agent.Close()
	if _, err := turns.phone.SendAsPerson(turns.env.world.ctx, &AgentPersonSendArgs{To: "helper", Body: "and now?"}); err != nil {
		t.Fatal(err)
	}
	from := turns.passes.Load()
	turns.await("two passes of the watch", func() bool {
		turns.watch.Poke()
		return from+2 <= turns.passes.Load()
	})
	if made := len(router.made()); made != 3 {
		t.Fatalf("an agent that has ended made %d requests", made-3)
	}
}

// A stop holds over a restart: the agent that is opened again starts no turn for what its person writes, reads it at its
// next prompt, and answers them by itself from then on, after one more restart too.
func TestAStoppedAgentStaysStoppedOverARestart(t *testing.T) {
	turns := newTestPersonTurns(t)
	router := turns.harness.router
	agent := turns.agent("helper")
	turns.listen()
	agent.AbortAs(HarnessPersonOrigin())
	agent = turns.restart()
	turns.say(turns.phone, "helper", "are you there?")
	turns.requests(agent, "a stopped agent after a restart", 1)
	if !turns.holds(agent, "are you there?") {
		t.Fatal("the message was not handed over")
	}
	router.script(harnessTextCall("Here."))
	turns.harness.ask(t, agent, "Go on.")
	turns.requests(agent, "its next prompt", 2)
	if turns.heard("are you there?") != 1 {
		t.Fatal("the prompt after a stop did not read what waited")
	}
	agent = turns.restart()
	router.script(harnessTextCall("Five."))
	turns.say(turns.phone, "helper", "how many are there?")
	turns.requests(agent, "an agent that was prompted since", 3)
	if turns.heard("how many are there?") != 1 {
		t.Fatal("the turn did not read the message")
	}
}

// An agent whose prompt waits for a phone's app to come back starts no turn for what its person writes: it reads that as
// the app is back and the prompt goes on.
func TestThePersonsMessageToAPausedAgentWaitsForItsReturn(t *testing.T) {
	turns := newTestPersonTurns(t)
	agent := turns.agent("helper")
	turns.listen()
	host := &harnessTestHost{directory: t.TempDir(), mobile: true}
	turns.harness.harness.SetHost(host)
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "Count the shirts.", nil); err != nil {
		t.Fatal(err)
	}
	waitHarnessTurnStop(t, agent, log, HarnessStopBackgrounded)
	turns.say(turns.phone, "helper", "and the socks?")
	turns.requests(agent, "a paused agent", 1)
	if !turns.holds(agent, "and the socks?") {
		t.Fatal("the message was not handed over")
	}
	turns.harness.router.script(harnessTextCall("Five and seven."))
	host.setForeground(true)
	turns.harness.harness.HostForegroundChanged(t.Context())
	waitHarnessTurnStop(t, agent, log, HarnessStopEnded)
	turns.requests(agent, "the prompt that went on", 2)
	if turns.heard("Count the shirts.") != 1 || turns.heard("and the socks?") != 1 {
		t.Fatal("the prompt that went on did not read the message")
	}
}

// The person's messages count against no wake, and pass what waits behind the limit in their thread.
func TestThePersonsMessagesPassTheWakeLimit(t *testing.T) {
	env := newTestAgentDeliverEnv(t)
	world := env.world
	world.settings.MaxWakesPerSender = 1
	delivery := newTestAgentsDelivery("fix")
	opened, err := env.laptop.Send(world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "one"})
	if err != nil {
		t.Fatal(err)
	}
	send := func(client *AgentsClient, args *AgentSendArgs) {
		t.Helper()
		args.To, args.Thread, args.ThreadRepoId = "fix", opened.Message.Thread, opened.RepoId
		if _, err := client.Send(world.ctx, args); err != nil {
			t.Fatal(err)
		}
	}
	send(env.laptop, &AgentSendArgs{From: "orchestrator", Body: "two"})
	for _, body := range []string{"three", "four"} {
		send(env.phone, &AgentSendArgs{Person: true, Body: body})
	}
	newTestAgentsWatch(t, env.laptop, &AgentWatchArgs{Agents: []AgentName{"fix"}, Delivery: delivery})
	bodies := []string{}
	for _, delivered := range delivery.drain() {
		bodies = append(bodies, delivered.Message.Message.Body)
		if delivered.Person != delivered.Message.Message.From.Person {
			t.Fatalf("%q is the person's own: %t", delivered.Message.Message.Body, delivered.Person)
		}
	}
	if got := strings.Join(bodies, " "); got != "one three four" {
		t.Fatalf("past the limit of one wake: %q", got)
	}
}
