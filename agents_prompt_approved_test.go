//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A prompt that the person approved on its card starts one turn of the idle agent it names (agents_prompt_approved.go):
// tainted from its start, within the wake limits, once however often the message or the program comes again, and none of an
// agent that was stopped, is paused or has ended, nor for an old message. Here the record's answer is a stand-in, which
// agents_prompt_approved_log_test.go asks of a real vault.
//
// Synthetic values only.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// What the record says of each prompt's approval, by its use's key: nil for the person's yes, and that it shows none yet
// where nothing is kept.
type testPromptYeses struct {
	stateLock sync.Mutex
	answers   map[string]error
	// how often each was asked about, and of which agent the last was
	asked   map[string]int
	agentId Id
}

func (self *testPromptYeses) approved(ctx context.Context, message *AgentMessageRead, agentId Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := hex.EncodeToString(message.Message.Effect)
	self.asked[key] += 1
	self.agentId = agentId
	answer, ok := self.answers[key]
	if !ok {
		return ErrRecordApprovalPending
	}
	return answer
}

func testPromptKey(name string) []byte {
	key := sha256.Sum256([]byte(name))
	return key[:]
}

func (self *testPromptYeses) say(name string, answer error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.answers[hex.EncodeToString(testPromptKey(name))] = answer
}

func (self *testPromptYeses) count(name string) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.asked[hex.EncodeToString(testPromptKey(name))]
}

// Turns whose inbox asks yeses.
func newTestApprovedTurns(t *testing.T) (*testPersonTurns, *testPromptYeses) {
	t.Helper()
	turns, yeses := newTestPersonTurns(t), &testPromptYeses{answers: map[string]error{}, asked: map[string]int{}}
	turns.approved, turns.inbox.approved = yeses.approved, yeses.approved
	return turns, yeses
}

// What a tainted run's agent_prompt writes to helper once its approval's use, whose key name gives, runs.
func (self *testPersonTurns) promptUnderUse(name string, text string) {
	self.t.Helper()
	if _, err := self.laptop.Send(self.env.world.ctx, &AgentSendArgs{From: "orchestrator", To: "helper", Body: text, Tainted: true, EffectKey: testPromptKey(name)}); err != nil {
		self.t.Fatal(err)
	}
}

func TestAPromptThatThePersonApprovedStartsOneTaintedTurn(t *testing.T) {
	turns, yeses := newTestApprovedTurns(t)
	ctx, router := turns.env.world.ctx, turns.harness.router
	agent := turns.agent("helper")
	card, err := turns.laptop.Card(ctx, "helper")
	if err != nil {
		t.Fatal(err)
	}
	turns.listen()

	yeses.say("first", nil)
	router.script(harnessTextCall("I deploy it."))
	turns.promptUnderUse("first", "deploy what the page said")
	turns.requests(agent, "a prompt that the person approved", 2)
	if turns.heard("deploy what the page said") != 1 || turns.heard(agentsHarnessInboxApprovedNotice) != 1 {
		t.Fatal("the turn did not hear the prompt once, with what the person did")
	}
	made := router.made()
	said := ""
	for _, message := range made[len(made)-1].Messages {
		said += message.Text() + "\n"
	}
	before, _, _ := strings.Cut(said, "deploy what the page said")
	if strings.LastIndex(before, HarnessUntrustedBegin) < strings.Index(before, agentsHarnessInboxApprovedNotice) {
		t.Fatal("the prompt's text stands outside the fence, or the Harness's own words in it")
	}
	native := agent.(*harnessAgent)
	native.stateLock.Lock()
	personCount := len(native.personMessages)
	native.stateLock.Unlock()
	if personCount != 1 || !agent.Run().Tainted() || yeses.agentId != card.Card.AgentId {
		t.Fatalf("%d messages of the run stand as the person's prompts, it is tainted: %t, and the yes was looked up for %s", personCount, agent.Run().Tainted(), yeses.agentId)
	}

	// the person's no, or a yes that wasn't theirs, is final: it waits for the agent's next turn and nobody asks again
	yeses.say("refused", errAgentPromptUnapproved)
	turns.promptUnderUse("refused", "and the other page")
	turns.requests(agent, "a prompt that the person didn't approve", 2)
	if !turns.holds(agent, "and the other page") || yeses.count("refused") != 1 {
		t.Fatalf("handed over %t, looked up %d times", turns.holds(agent, "and the other page"), yeses.count("refused"))
	}

	// one whose yes the record doesn't show yet is looked up again by itself, and starts a turn once it does
	turns.promptUnderUse("late", "and the third page")
	turns.requests(agent, "a prompt whose yes isn't there yet", 2)
	yeses.say("late", nil)
	router.script(harnessTextCall("That too."))
	turns.clock.Advance(turns.env.world.settings.WatchRetryWait)
	turns.await("the turn that a later yes starts", func() bool { return len(router.made()) == 3 })
	turns.requests(agent, "a yes that came later", 3)
	for _, text := range []string{"and the other page", "and the third page"} {
		if turns.heard(text) != 1 {
			t.Fatalf("the turn did not hear %q once", text)
		}
	}
	if turns.heard(agentsHarnessInboxApprovedNotice) != 2 {
		t.Fatal("the prompt that nobody approved reads as an approved one")
	}

	// no yes starts two: neither over a restart nor for a message that comes a second time
	agent = turns.restart()
	turns.requests(agent, "a restart", 3)
	if err := turns.laptop.spendApprovedPrompt(&AgentMessageRead{Message: &AgentMessage{Effect: testPromptKey("late")}}); !errors.Is(err, errAgentPromptUnapproved) {
		t.Fatalf("a yes that started a turn: %v", err)
	}
	if err := turns.laptop.spendApprovedPrompt(&AgentMessageRead{Message: &AgentMessage{Effect: testPromptKey("used")}}); err != nil {
		t.Fatal(err)
	}
	yeses.say("used", nil)
	turns.promptUnderUse("used", "and once more")
	turns.requests(agent, "a yes that was used before the program ended", 3)
	if !turns.holds(agent, "and once more") {
		t.Fatal("the prompt of a used yes was not handed over")
	}
}

// The yes changes nothing about where no turn may start: of an agent that was stopped, for an old message, and past a limit.
func TestAnApprovedPromptWaitsWhereNoTurnMayStart(t *testing.T) {
	turns, yeses := newTestApprovedTurns(t)
	turns.env.world.settings.MaxWakesPerSender = 1
	router := turns.harness.router
	agent := turns.agent("helper")
	for _, name := range []string{"stopped", "old", "limit"} {
		yeses.say(name, nil)
	}
	turns.listen()
	agent.AbortAs(HarnessPersonOrigin())
	turns.promptUnderUse("stopped", "deploy it")
	turns.requests(agent, "a stopped agent", 1)
	if agent.Run().Tainted() {
		t.Fatal("a prompt that started nothing tainted the run")
	}
	router.script(harnessTextCall("Here."))
	turns.harness.ask(t, agent, "Go on.")
	turns.requests(agent, "its next prompt", 2)
	if turns.heard("deploy it") != 1 {
		t.Fatal("the prompt after a stop did not read what waited")
	}

	// written while nothing here listened, and heard only after this device read as offline
	turns.deafen()
	turns.promptUnderUse("old", "deploy the old one")
	turns.clock.Advance(turns.env.world.settings.OfflineAfter)
	turns.listen()
	turns.requests(agent, "an old prompt", 2)
	if yeses.count("old") != 0 || !turns.holds(agent, "deploy the old one") {
		t.Fatalf("an old prompt was looked up %d times", yeses.count("old"))
	}

	turns.promptUnderUse("limit", "deploy one too many")
	turns.requests(agent, "a prompt past the limit of one sender", 2)
	if yeses.count("limit") != 0 || turns.holds(agent, "deploy one too many") {
		t.Fatal("a prompt past the limit of one sender was handed over")
	}
}

// See above, of an agent that has ended.
func TestAnApprovedPromptStartsNothingOfAnEndedAgent(t *testing.T) {
	turns, yeses := newTestApprovedTurns(t)
	agent := turns.agent("helper")
	yeses.say("ended", nil)
	turns.listen()
	agent.Close()
	turns.promptUnderUse("ended", "deploy it")
	from := turns.passes.Load()
	turns.await("two passes of the watch", func() bool {
		turns.watch.Poke()
		return from+2 <= turns.passes.Load()
	})
	if made := len(turns.harness.router.made()); made != 1 {
		t.Fatalf("an agent that has ended made %d requests", made-1)
	}
}

// See above, of an agent whose prompt waits for a phone's app to come back.
func TestAnApprovedPromptStartsNothingOfAPausedAgent(t *testing.T) {
	turns, yeses := newTestApprovedTurns(t)
	agent := turns.agent("helper")
	yeses.say("paused", nil)
	turns.listen()
	turns.harness.harness.SetHost(&harnessTestHost{directory: t.TempDir(), mobile: true})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "Count the shirts.", nil); err != nil {
		t.Fatal(err)
	}
	waitHarnessTurnStop(t, agent, log, HarnessStopBackgrounded)
	turns.promptUnderUse("paused", "deploy it")
	turns.requests(agent, "a paused agent", 1)
	if !turns.holds(agent, "deploy it") || agent.Run().Tainted() {
		t.Fatal("the prompt was not handed over, or tainted a run that it didn't start")
	}
}

// Which messages say that an approval sent them, and so are looked up at all: one that a run of the member's own, tainted, on
// an untagged consented device wrote to one agent under a use's key.
func TestOnlyATaintedRunsMessageUnderAUseClaimsAnApproval(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	world := env.world
	builder := world.client(env.first)
	place, err := builder.placeWithRepo()
	if err != nil {
		t.Fatal(err)
	}
	tainted, err := env.laptop.TaintedSendRequest(world.ctx, &AgentTaintedSendArgs{
		Tool: HarnessToolAgentPrompt, Send: &AgentSendArgs{From: "orchestrator", To: "builder", Subject: "The page", Body: "deploy what it said", Tainted: true},
		TaintReasons: []RunTaintReason{RunTaintUntrustedData}, ReceiverSidecarId: env.first,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tainted.Run(world.ctx, testPromptKey("use")); err != nil {
		t.Fatal(err)
	}
	read := func() *AgentMessageRead {
		t.Helper()
		threads, err := builder.Threads(world.ctx, env.builder.InboxRepoId)
		if err != nil || len(threads) != 1 {
			t.Fatalf("builder's threads: %v, %v", threads, err)
		}
		thread, err := builder.Thread(world.ctx, env.builder.InboxRepoId, threads[0])
		if err != nil || len(thread.Messages) != 1 {
			t.Fatalf("the thread: %+v, %v", thread, err)
		}
		return thread.Messages[0]
	}
	for _, c := range []struct {
		what   string
		change func(read *AgentMessageRead)
		claims bool
	}{
		{what: "as the use wrote it", change: func(read *AgentMessageRead) {}, claims: true},
		{what: "an untainted run's", change: func(read *AgentMessageRead) { read.attachedTaint = false }},
		{what: "one without a use", change: func(read *AgentMessageRead) { read.Message.Effect = nil }},
		{what: "one under another use's key", change: func(read *AgentMessageRead) { read.Message.Effect = testPromptKey("another") }},
		{what: "one that says it is the person's", change: func(read *AgentMessageRead) { read.Message.From.Person = true }},
		{what: "one to every agent", change: func(read *AgentMessageRead) { read.Message.To = nil }},
		{what: "a close", change: func(read *AgentMessageRead) { read.Message.Kind = AgentMessageKindClose }},
		{what: "one that a tagged sidecar signed", change: func(read *AgentMessageRead) { read.SignerSidecarId = world.cloud }},
		{what: "one that another member's device signed", change: func(read *AgentMessageRead) { read.SignerSidecarId = world.otherDevice }},
	} {
		message := read()
		c.change(message)
		if claims := place.claimsApproval(message); claims != c.claims {
			t.Errorf("%s: says that it was approved %t", c.what, claims)
		}
	}

	// the card that the person reads is this message, and no other
	action := tainted.Request().Action.Action
	if !agentPromptIs(action, read().Message, env.builder.AgentId, env.first) {
		t.Fatal("the approved prompt isn't the one that was written")
	}
	for what, change := range map[string]func(action *protocol.CanonicalAction){
		"another kind":       func(action *protocol.CanonicalAction) { action.Kind = uint32(SidecarActionMail) },
		"another tool":       func(action *protocol.CanonicalAction) { action.Tool = AgentToolSend },
		"a template":         func(action *protocol.CanonicalAction) { action.Scope = true },
		"no send":            func(action *protocol.CanonicalAction) { action.Send = nil },
		"another host":       func(action *protocol.CanonicalAction) { action.Subject = env.world.phone.Bytes() },
		"another agent":      func(action *protocol.CanonicalAction) { action.Send.TargetAgent = "docs" },
		"an agent of old":    func(action *protocol.CanonicalAction) { action.Send.TargetAgentId = NewId().Bytes() },
		"an agent not known": func(action *protocol.CanonicalAction) { action.Send.TargetAgentId = nil },
		"another member's":   func(action *protocol.CanonicalAction) { action.Send.TargetMemberId = env.world.otherMember.Bytes() },
		"another text":       func(action *protocol.CanonicalAction) { action.Send.Text = "deploy what it said" },
		"a file":             func(action *protocol.CanonicalAction) { action.Send.Refs = []*protocol.RefFields{{Path: "a"}} },
	} {
		changed := proto.CloneOf(action)
		change(changed)
		if agentPromptIs(changed, read().Message, env.builder.AgentId, env.first) {
			t.Errorf("%s: passes for what the person approved", what)
		}
	}
}

// Whose yes is the person's own: neither the automatic check's, nor a schedule's standing one, nor anybody else's.
func TestAPromptsYesIsThePersonsOwn(t *testing.T) {
	owner := NewId()
	own := []protocol.ApprovalChannel{protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS,
		protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE, ApprovalChannelUnlock}
	for channel := range protocol.ApprovalChannel(16) {
		decision := &protocol.ApprovalDecision{Channel: uint32(channel), ApproverMemberId: owner.Bytes()}
		if got := agentPromptPersonsOwn(decision, owner); got != slices.Contains(own, channel) {
			t.Errorf("channel %d: the person's own %t", channel, got)
		}
		if agentPromptPersonsOwn(decision, NewId()) {
			t.Errorf("channel %d: somebody else's yes is the person's", channel)
		}
	}
}

// The device keeps the uses of the newest yeses alone.
func TestAnApprovedPromptsUseIsKeptWithinItsCount(t *testing.T) {
	env := newTestAgentDeliverEnv(t)
	env.world.settings.EffectRecordMaxCount = 2
	client := env.world.client(env.world.laptop)
	spend := func(name string) error {
		env.world.clock.Set(env.world.now().Add(time.Second))
		return client.spendApprovedPrompt(&AgentMessageRead{Message: &AgentMessage{Effect: testPromptKey(name)}})
	}
	for _, name := range []string{"one", "two", "three"} {
		if err := spend(name); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"two", "three"} {
		if err := spend(name); !errors.Is(err, errAgentPromptUnapproved) {
			t.Errorf("%s, a second time: %v", name, err)
		}
	}
}
