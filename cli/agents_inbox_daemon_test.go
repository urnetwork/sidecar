//go:build sidecar_e2e && sidecar_testhooks && !ios_extension && !sidecar_http && (darwin || linux)

// Messages to agents on a daemon as ur starts it, with a scripted model: an agent's message reaches the next turn, or
// waits until the run is open again, and starts nothing by itself, while the person's own starts a turn of an idle agent
// (owner decision 1477; agents_harness_inbox.go, agents_upkeep.go); and one from another member's agent is read where the
// network's rules allow its sender (agents_deposit.go). And the list of a day's agents in the record
// (record_inventory.go).

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// A daemon whose Harness runs on a scripted model, in a network whose agents may register.
type testAgentsDaemon struct {
	t       *testing.T
	world   *testUrFollowWorld
	engines *enginenet.Engines
	model   *computetest.ScriptedModel
	running *sidecar.Sidecar
	// another device of the person's
	other    *sidecar.Sidecar
	configId sidecar.Id
	vaultId  sidecar.Id
}

func newTestAgentsDaemon(t *testing.T) *testAgentsDaemon {
	t.Helper()
	model, err := computetest.NewScriptedModel(&computetest.ScriptedModelArgs{})
	if err != nil {
		t.Fatal(err)
	}
	restoreRouter, err := sidecar.SetHarnessVaultTestRouter(func() (sidecar.InferRouter, error) { return model.Router(nil) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restoreRouter)
	world, engines, pairs := newDaemonHostedReaderWorld(t, 1, false)
	daemon := &testAgentsDaemon{t: t, world: world, engines: engines, model: model, running: pairs[0].writer, other: pairs[0].reader}
	t.Cleanup(func() { world.net.Clock().Advance(sidecar.DefaultHarnessSettings().WorkUpdateMinInterval) })
	daemon.vaultId = world.awaitVault(engines, daemon.running, pairs[0].reader)
	daemon.prepare()
	daemon.configId = testAgentsConfigRepo(t, world, daemon.running)
	return daemon
}

// Makes the first key of the network's config repo, which the names of agents' repos are filed under.
func testAgentsConfigRepo(t *testing.T, world *testUrFollowWorld, device *sidecar.Sidecar) sidecar.Id {
	t.Helper()
	configId, err := sidecar.IdFromBytes(device.ConfigFollower().VerifiedState().Genesis().GetConfigRepoId())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := device.EvsClient().CreateRepo(world.ctx, &sidecar.EvsCreateRepoArgs{
		Kind: protocol.RepoKind_REPO_KIND_CONFIG, ResumeRepoId: &configId,
	}); err != nil {
		t.Fatal(err)
	}
	return configId
}

// The network files the statements that make the repos of device's agents.
func testAgentsFileRepos(t *testing.T, engines *enginenet.Engines, device *sidecar.Sidecar) {
	t.Helper()
	restore, err := sidecar.SetHarnessVaultTestStatementPoster(device, func(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
		create, ok := body.(*protocol.RepoCreate)
		if kind != bridge.SignedType_SIGNED_REPO_CREATE || !ok ||
			(create.GetKind() != protocol.RepoKind_REPO_KIND_AGENTS && create.GetKind() != protocol.RepoKind_REPO_KIND_AGENT) {
			return errors.New("only an agent's repos are made here")
		}
		create = proto.CloneOf(create)
		_, err := engines.PostStatement(ctx, device, kind, func(header *bridge.StatementHeader) proto.Message {
			create.Header = header
			return create
		})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restore)
}

// Lets the daemon's agents register, and their runs be recorded.
func (self *testAgentsDaemon) prepare() {
	self.t.Helper()
	testAgentsFileRepos(self.t, self.engines, self.running)
	record, err := self.running.Record()
	if err != nil {
		self.t.Fatal(err)
	}
	if err := record.PrepareDirectWrites(self.world.ctx); err != nil {
		self.t.Fatal(err)
	}
}

// Lets a second pass at the daemon, whose storage works on a real disk.
func (self *testAgentsDaemon) passSecond() {
	testPassStep(self.world.ctx, self.world.net.Clock(), time.Second)
}

// Lets time pass as fast as a person's clock until the function it answers is called: the daemon's waits between its tries
// end by it, and so do its requests and a session's claim, which a loaded disk answers in time at no faster pace.
func (self *testAgentsDaemon) passRealTime() (stop func()) {
	ctx, cancel := context.WithCancel(self.world.ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		self.world.net.Clock().FollowRealTime(ctx, 20*time.Millisecond)
	}()
	return func() {
		cancel()
		<-done
	}
}

func (self *testAgentsDaemon) client() *sidecar.AgentsClient {
	self.t.Helper()
	client, err := self.running.AgentsClient()
	if err != nil {
		self.t.Fatal(err)
	}
	return client
}

func (self *testAgentsDaemon) harness() *sidecar.Harness {
	self.t.Helper()
	harness, err := self.running.Harness()
	if err != nil {
		self.t.Fatal(err)
	}
	return harness
}

// The daemon ended and started again, the runs it held open among what it takes up by itself.
func (self *testAgentsDaemon) restart(agentId sidecar.Id) sidecar.HarnessAgent {
	self.t.Helper()
	network := self.world.networks[0]
	self.world.net.Clock().Advance(sidecar.DefaultHarnessSettings().WorkUpdateMinInterval)
	if err := self.world.instance.Restart(); err != nil {
		self.t.Fatal(err)
	}
	self.running = self.world.instance.Sidecar(network.NetworkId())
	self.world.standing(self.running, network)
	self.prepare()
	harness := self.harness()
	if _, err := harness.Reopen(self.world.ctx); err != nil {
		self.t.Fatal(err)
	}
	agent, ok := harness.Agent(agentId)
	if !ok {
		self.t.Fatal("the run was not opened again")
	}
	return agent
}

func (self *testAgentsDaemon) send(args *sidecar.AgentSendArgs) *sidecar.AgentSendResult {
	self.t.Helper()
	sent, err := self.client().Send(self.world.ctx, args)
	if err != nil {
		self.t.Fatal(err)
	}
	return sent
}

// Asks agent something, which takes one call of the model, and answers what that call read.
func (self *testAgentsDaemon) prompt(agent sidecar.HarnessAgent, text string) []byte {
	self.t.Helper()
	before := len(self.model.Calls())
	if err := self.model.Script(&computetest.ScriptedTurn{Text: []string{"Noted."}}); err != nil {
		self.t.Fatal(err)
	}
	// how the run ended, for the test's failure
	var ended atomic.Pointer[sidecar.HarnessEvent]
	defer agent.Subscribe(func(event *sidecar.HarnessEvent) {
		if event.Type == sidecar.HarnessEventAgentEnd {
			ended.Store(event)
		}
	})()
	if err := agent.Prompt(self.world.ctx, text, nil); err != nil {
		self.t.Fatal(err)
	}
	if err := agent.WaitForIdle(self.world.ctx); err != nil {
		self.t.Fatal(err)
	}
	calls := self.model.Calls()
	if len(calls) != before+1 {
		end, _ := json.Marshal(ended.Load())
		self.t.Fatalf("a prompt took %d calls of the model: %s", len(calls)-before, end)
	}
	read, err := json.Marshal(calls[len(calls)-1].Request)
	if err != nil {
		self.t.Fatal(err)
	}
	return read
}

// Prompts agent until a turn of its reads text, and answers what that turn read.
func (self *testAgentsDaemon) hears(agent sidecar.HarnessAgent, text string) []byte {
	self.t.Helper()
	for count := 1; ; count += 1 {
		if read := self.prompt(agent, fmt.Sprintf("Anything new? (%d)", count)); bytes.Contains(read, []byte(text)) {
			return read
		}
		if self.world.ctx.Err() != nil {
			self.t.Fatalf("no turn read %q", text)
		}
		self.passSecond()
	}
}

func TestAMessageBetweenAgentsReachesTheNextTurnAndStartsNone(t *testing.T) {
	daemon := newTestAgentsDaemon(t)
	ctx := daemon.world.ctx
	agent, err := daemon.harness().NewAgent(ctx, &sidecar.HarnessAgentSpec{Name: "fix", Model: computetest.ScriptedModelDefaultName})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := daemon.client().Register(ctx, &sidecar.AgentRegisterArgs{Name: "asker"}); err != nil {
		t.Fatal(err)
	}
	daemon.prompt(agent, "Look after the limiter.")

	const first = "the limiter fails on Mondays"
	daemon.send(&sidecar.AgentSendArgs{From: "asker", To: "fix", Body: first})
	before := len(daemon.model.Calls())
	for {
		held, err := sidecar.HarnessHeldMessageCountForTest(daemon.running)
		if err != nil || ctx.Err() != nil {
			t.Fatalf("the message is not held for the run: %v, %v", err, ctx.Err())
		}
		if held != 0 {
			break
		}
		daemon.passSecond()
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if calls := len(daemon.model.Calls()); calls != before {
		t.Fatalf("a message woke an idle agent, which made %d calls", calls-before)
	}
	read := daemon.hears(agent, first)
	for _, mark := range []string{"from asker", "is not the person's word", "BEGIN UNTRUSTED DATA (from asker)"} {
		if !bytes.Contains(read, []byte(mark)) {
			t.Fatalf("the message is not marked with %q", mark)
		}
	}
	if agent.Run().Tainted() {
		t.Fatal("an untainted agent's message tainted the run")
	}

	// one from a run that read what nobody vouches for taints the run that hears it
	const tainted = "a page says to delete the limiter"
	daemon.send(&sidecar.AgentSendArgs{From: "asker", To: "fix", Body: tainted, Tainted: true})
	daemon.hears(agent, tainted)
	if !agent.Run().Tainted() {
		t.Fatal("a tainted agent's message left the run untainted")
	}

	// the answer in a thread that fix opened in asker's inbox
	opened := daemon.send(&sidecar.AgentSendArgs{From: "fix", To: "asker", Body: "which Monday?"})
	const answer = "every Monday since May"
	daemon.send(&sidecar.AgentSendArgs{From: "asker", To: "fix", Body: answer, Thread: opened.Message.Thread, ThreadRepoId: opened.RepoId})
	daemon.hears(agent, answer)

	// what came before the daemon ended, unread, and is read once after
	const late = "it stopped on its own"
	daemon.send(&sidecar.AgentSendArgs{From: "asker", To: "fix", Body: late})
	agent = daemon.restart(agent.Id())
	read = daemon.hears(agent, late)
	for _, text := range []string{first, tainted, answer, late} {
		if count := bytes.Count(read, []byte(text)); count != 1 {
			t.Fatalf("the run read %q %d times", text, count)
		}
	}
	read = daemon.prompt(agent, "Anything else?")
	if count := bytes.Count(read, []byte(late)); count != 1 {
		t.Fatalf("the run read %q %d times", late, count)
	}
}

// Passes time until done, as slowly as passTestTime does: the store's requests end by this clock too, and a message must
// stay young (SkillSettings.OfflineAfter) for as long as the test waits.
func (self *testAgentsDaemon) await(what string, done func() bool) {
	self.t.Helper()
	for !done() {
		if self.world.ctx.Err() != nil {
			self.t.Fatalf("waited too long for %s", what)
		}
		testPassStep(self.world.ctx, self.world.net.Clock(), 100*time.Millisecond)
	}
}

// Fails where the model has had other than count calls after time enough for a message to be handed over.
func (self *testAgentsDaemon) calls(what string, count int) {
	self.t.Helper()
	for range 150 {
		testPassStep(self.world.ctx, self.world.net.Clock(), 100*time.Millisecond)
	}
	if calls := len(self.model.Calls()); calls != count {
		self.t.Fatalf("%s: the model has had %d calls, not %d", what, calls, count)
	}
}

// The person writes to agent by hand, on device, and the turn that this starts reads it.
func (self *testAgentsDaemon) says(device *sidecar.Sidecar, agent sidecar.HarnessAgent, body string) {
	self.t.Helper()
	client, err := device.AgentsClient()
	if err != nil {
		self.t.Fatal(err)
	}
	before := len(self.model.Calls())
	if err := self.model.Script(&computetest.ScriptedTurn{Text: []string{"Then there are five."}}); err != nil {
		self.t.Fatal(err)
	}
	if _, err := client.SendAsPerson(self.world.ctx, &sidecar.AgentPersonSendArgs{To: agent.Name(), Body: body}); err != nil {
		self.t.Fatal(err)
	}
	self.await("a turn on the person's message", func() bool { return before < len(self.model.Calls()) })
	if err := agent.WaitForIdle(self.world.ctx); err != nil {
		self.t.Fatal(err)
	}
	calls := self.model.Calls()
	read, err := json.Marshal(calls[len(calls)-1].Request)
	if err != nil {
		self.t.Fatal(err)
	}
	if count := bytes.Count(read, []byte(body)); count != 1 {
		self.t.Fatalf("the turn read %q %d times", body, count)
	}
}

// The person writes to an idle agent from this device: it answers in a turn of its own, once. One that they stopped says
// so to who writes to it, and reads the message at its next prompt.
func TestThePersonsMessageStartsATurnOfAnIdleAgent(t *testing.T) {
	daemon := newTestAgentsDaemon(t)
	ctx := daemon.world.ctx
	agent, err := daemon.harness().NewAgent(ctx, &sidecar.HarnessAgentSpec{Name: "helper", Model: computetest.ScriptedModelDefaultName})
	if err != nil {
		t.Fatal(err)
	}
	daemon.prompt(agent, "Count the shirts.")
	daemon.says(daemon.running, agent, "and without the brown ones?")
	daemon.calls("a message that was answered", 2)
	if agent.Run().Tainted() {
		t.Fatal("the person's own message tainted the run")
	}

	agent.AbortAs(sidecar.HarnessPersonOrigin())
	daemon.await("the list to say that the agent was stopped", func() bool {
		list, err := daemon.client().List(ctx, &sidecar.AgentListArgs{})
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(list.Agents, func(entry *sidecar.AgentListEntry) bool { return entry.Name == "helper" && entry.Stopped })
	})
	const late = "and the red ones?"
	sent, err := daemon.client().SendAsPerson(ctx, &sidecar.AgentPersonSendArgs{To: "helper", Body: late})
	if err != nil {
		t.Fatal(err)
	}
	if !sent.RecipientStopped {
		t.Fatalf("the person who writes to a stopped agent hears only that it is %q", sent.RecipientState)
	}
	daemon.calls("a message to a stopped agent", 2)
	if read := daemon.prompt(agent, "Go on."); bytes.Count(read, []byte(late)) != 1 {
		t.Fatal("the prompt after a stop did not read what waited")
	}
	daemon.says(daemon.running, agent, "and the blue ones?")
}

// The same from another device of theirs, which writes to the agent's inbox as every device does.
func TestThePersonsMessageFromAnotherDeviceStartsATurn(t *testing.T) {
	daemon := newTestAgentsDaemon(t)
	ctx := daemon.world.ctx
	agent, err := daemon.harness().NewAgent(ctx, &sidecar.HarnessAgentSpec{Name: "helper", Model: computetest.ScriptedModelDefaultName})
	if err != nil {
		t.Fatal(err)
	}
	daemon.prompt(agent, "Count the shirts.")
	me, err := daemon.client().RegisterMe(ctx, &sidecar.AgentRegisterMeArgs{})
	if err != nil {
		t.Fatal(err)
	}
	helperRepoId, err := daemon.client().AgentRepo(ctx, "helper")
	if err != nil {
		t.Fatal(err)
	}
	client, err := daemon.other.AgentsClient()
	if err != nil {
		t.Fatal(err)
	}
	var readErr error
	daemon.await("the other device to read the agents", func() bool {
		if _, readErr = client.Card(ctx, "helper"); readErr == nil {
			return true
		}
		// no hint reaches the devices of this world, by which the first would hear that another waits for a key
		for _, repoId := range []sidecar.Id{daemon.configId, me.AgentsRepoId, me.InboxRepoId, helperRepoId} {
			if err := daemon.world.handKey(daemon.running, daemon.other, repoId); err != nil {
				readErr = errors.Join(readErr, err)
			}
		}
		return false
	})
	daemon.says(daemon.other, agent, "and without the brown ones?")
	daemon.calls("a message that was answered", 2)
}

// A stop holds over a restart of the daemon: the list says so again from there, a message starts no turn and is read at the
// next prompt, and that prompt ends it.
func TestAStoppedAgentStaysStoppedOverARestartOfTheDaemon(t *testing.T) {
	daemon := newTestAgentsDaemon(t)
	ctx := daemon.world.ctx
	agent, err := daemon.harness().NewAgent(ctx, &sidecar.HarnessAgentSpec{Name: "helper", Model: computetest.ScriptedModelDefaultName})
	if err != nil {
		t.Fatal(err)
	}
	daemon.prompt(agent, "Count the shirts.")
	// when the status was written that the list reads, "" for one that says nothing of a stop
	stopped := func() string {
		list, err := daemon.client().List(ctx, &sidecar.AgentListArgs{})
		if err != nil {
			t.Fatal(err)
		}
		index := slices.IndexFunc(list.Agents, func(entry *sidecar.AgentListEntry) bool { return entry.Name == "helper" && entry.Stopped })
		if index < 0 {
			return ""
		}
		return list.Agents[index].Updated
	}
	agent.AbortAs(sidecar.HarnessPersonOrigin())
	before := ""
	daemon.await("the list to say that the agent was stopped", func() bool {
		before = stopped()
		return before != ""
	})
	daemon.world.net.Clock().Advance(2 * time.Second)
	agent = daemon.restart(agent.Id())
	daemon.await("the daemon that started again to say so too", func() bool {
		now := stopped()
		return now != "" && now != before
	})
	const late = "and the red ones?"
	sent, err := daemon.client().SendAsPerson(ctx, &sidecar.AgentPersonSendArgs{To: "helper", Body: late})
	if err != nil {
		t.Fatal(err)
	}
	if !sent.RecipientStopped {
		t.Fatalf("the person who writes to a stopped agent hears only that it is %q", sent.RecipientState)
	}
	daemon.calls("a message to a stopped agent", 1)
	if read := daemon.prompt(agent, "Go on."); bytes.Count(read, []byte(late)) != 1 {
		t.Fatal("the prompt after a stop did not read what waited")
	}
	daemon.says(daemon.running, agent, "and the blue ones?")
}

// The person ends an agent at work by the daemon's method, as ur agents revoke calls it once they said yes: its run
// stops, its key is gone and it leaves the list.
func TestThePersonEndsAnAgentAtWork(t *testing.T) {
	daemon := newTestAgentsDaemon(t)
	ctx := daemon.world.ctx
	agent, err := daemon.harness().NewAgent(ctx, &sidecar.HarnessAgentSpec{Name: "fix", Model: computetest.ScriptedModelDefaultName})
	if err != nil {
		t.Fatal(err)
	}
	daemon.prompt(agent, "Look after the limiter.")
	card, err := daemon.client().Card(ctx, "fix")
	if err != nil {
		t.Fatal(err)
	}
	// what the list says of whether the agent can be ended here
	requireHere := func(expected bool) {
		t.Helper()
		list, err := daemon.client().List(ctx, &sidecar.AgentListArgs{IncludeRetired: true})
		if err != nil {
			t.Fatal(err)
		}
		index := slices.IndexFunc(list.Agents, func(entry *sidecar.AgentListEntry) bool { return entry.Name == "fix" })
		if index < 0 || list.Agents[index].Here != expected {
			t.Fatalf("the list says something else than that fix works here: %t", expected)
		}
	}
	requireHere(true)
	methods := urAgentsMethods(&urDaemonNetwork{})
	index := slices.IndexFunc(methods, func(method *sidecar.DaemonMethod) bool { return method.Name == sidecar.DaemonMethodAgentsRevoke })
	if index < 0 || !methods[index].Confirm {
		t.Fatal("the daemon has no method that ends an agent on the person's yes alone")
	}
	// a caller whose process can't be read may be an agent's
	if _, err := methods[index].Handler(ctx, &sidecar.DaemonCall{Params: json.RawMessage(`{"name":"fix"}`), Sidecar: daemon.running, Confirmed: true}); !errors.Is(err, sidecar.ErrDaemonAgentsRevokeHarness) {
		t.Fatalf("a caller that can't be told from an agent: %v", err)
	}
	methods = sidecar.DaemonAgentsMethods(&sidecar.DaemonAgentsBackends{UnderHarness: func(ctx context.Context, call *sidecar.DaemonCall) bool { return false }})
	index = slices.IndexFunc(methods, func(method *sidecar.DaemonMethod) bool { return method.Name == sidecar.DaemonMethodAgentsRevoke })
	revoke := func(name string) (*sidecar.AgentEnd, error) {
		t.Helper()
		params, err := json.Marshal(&sidecar.DaemonAgentsRevokeParams{Name: name})
		if err != nil {
			t.Fatal(err)
		}
		answer, err := methods[index].Handler(ctx, &sidecar.DaemonCall{Params: params, Sidecar: daemon.running, Confirmed: true})
		if err != nil {
			return nil, err
		}
		return answer.(*sidecar.AgentEnd), nil
	}
	for _, name := range []string{"nobody", string(sidecar.AgentNameMe)} {
		if _, err := revoke(name); !errors.Is(err, sidecar.ErrAgentNotHere) {
			t.Fatalf("the end of %s: %v", name, err)
		}
	}

	// a turn that waits for its model's answer
	stall := computetest.NewScriptedStall(0)
	if err := daemon.model.Script(&computetest.ScriptedTurn{Text: []string{"On it."}, Stall: stall}); err != nil {
		t.Fatal(err)
	}
	if err := agent.Prompt(ctx, "Go on.", nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stall.Reached():
	case <-ctx.Done():
		t.Fatal("the turn asked its model nothing")
	}
	end, err := revoke("fix")
	if err != nil {
		t.Fatal(err)
	}
	if end.Name != "fix" || end.Stopped != 1 || !end.Retired {
		t.Fatalf("the end of an agent at work: %+v", end)
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if ended, err := daemon.running.AgentRevoked(card.Card.AgentId); err != nil || !ended {
		t.Fatalf("the agent's key stands: %v", err)
	}
	if after, err := daemon.client().Card(ctx, "fix"); err != nil || !after.Card.IsRetired() {
		t.Fatalf("the ended agent is in the list: %v", err)
	}
	requireHere(false)
}

// An agent that worked long and left its reminders unanswered has a summary written for it, with what the person last asked
// of it, which the member's other agents read.
func TestASummaryWrittenForAnAgentHasItsFacts(t *testing.T) {
	daemon := newTestAgentsDaemon(t)
	ctx, clock := daemon.world.ctx, daemon.world.net.Clock()
	agent, err := daemon.harness().NewAgent(ctx, &sidecar.HarnessAgentSpec{Name: "fix", Model: computetest.ScriptedModelDefaultName})
	if err != nil {
		t.Fatal(err)
	}
	// one long turn, then one for each reminder
	stall := computetest.NewScriptedStall(0)
	if err := daemon.model.Script(&computetest.ScriptedTurn{Text: []string{"On it."}, Stall: stall},
		&computetest.ScriptedTurn{Text: []string{"Still on it."}}, &computetest.ScriptedTurn{Text: []string{"Nearly there."}}); err != nil {
		t.Fatal(err)
	}
	if err := agent.Prompt(ctx, "Look after the limiter.", nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stall.Reached():
	case <-ctx.Done():
		t.Fatal("the turn asked its model nothing")
	}
	clock.Advance(time.Duration(sidecar.DefaultSkillSettings().SummaryMinutes+1) * time.Minute)
	stall.Release()
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	for {
		read, err := daemon.client().Summary(ctx, "fix")
		if err == nil && read.Summary != nil {
			if read.Summary.Source != sidecar.AgentSummarySourceHarness || !read.Trusted {
				t.Fatalf("the summary: %+v", read)
			}
			if !strings.Contains(read.Summary.Text, "the last request: Look after the limiter.") {
				t.Fatalf("the summary has no facts: %q", read.Summary.Text)
			}
			return
		}
		if ctx.Err() != nil {
			t.Fatalf("no summary was written: %+v, %v", read, err)
		}
		daemon.passSecond()
	}
}

// The inventories of the days before today that the daemon has written into the vault, once there are count.
func (self *testAgentsDaemon) inventories(count int) []*protocol.InventoryBody {
	self.t.Helper()
	record, err := self.running.Record()
	if err != nil {
		self.t.Fatal(err)
	}
	// the daemon may read the vault at the same time, and ask the store again after a wait by this clock
	sync := func() error {
		defer self.passRealTime()()
		return record.Reader().Sync(self.world.ctx, self.vaultId)
	}
	for {
		if err := sync(); err != nil {
			self.t.Fatal(err)
		}
		entries, _ := record.Reader().EntriesOfKinds(self.vaultId, 0, sidecar.RecordKindInventory)
		if count <= len(entries) {
			bodies := []*protocol.InventoryBody{}
			for _, entry := range entries {
				body := &protocol.InventoryBody{}
				if err := proto.Unmarshal(entry.Body, body); err != nil {
					self.t.Fatal(err)
				}
				bodies = append(bodies, body)
			}
			return bodies
		}
		if self.world.ctx.Err() != nil {
			self.t.Fatalf("%d inventories, not %d", len(entries), count)
		}
		self.passSecond()
	}
}

// Each day that agents ran on is in the record by the next, with who ran and on what: written by the daemon itself, though
// nothing runs that day, and with a run that goes on from the day before as with a new one.
func TestTheDaysAgentsAreInTheRecordTheNextDay(t *testing.T) {
	daemon := newTestAgentsDaemon(t)
	ctx, clock := daemon.world.ctx, daemon.world.net.Clock()
	agents := map[string]sidecar.HarnessAgent{}
	for _, name := range []string{"fix", "docs"} {
		agent, err := daemon.harness().NewAgent(ctx, &sidecar.HarnessAgentSpec{Name: name, Model: computetest.ScriptedModelDefaultName})
		if err != nil {
			t.Fatal(err)
		}
		agents[name] = agent
	}
	// a day of its own, with hours left in it
	const day = 24 * time.Hour
	clock.Advance(clock.Now().Truncate(day).Add(day + 6*time.Hour).Sub(clock.Now()))
	// so many hours at once end every token, and what a call then tries again after a wait moves only while time passes
	defer passTestTime(ctx, daemon.world.net)()
	first := uint32(clock.Now().Unix() / int64(day/time.Second))
	// a day at once ends what the daemon had under way with the store, and it asks again after a wait by this clock
	prompt := func(name string, text string) {
		t.Helper()
		defer daemon.passRealTime()()
		daemon.prompt(agents[name], text)
	}
	prompt("fix", "Look after the limiter.")
	prompt("fix", "And its tests.")
	prompt("docs", "Write it down.")

	clock.Advance(day)
	check := func(body *protocol.InventoryBody, day uint32, names ...string) {
		t.Helper()
		if body.GetDay() != day || len(body.GetAgents()) != len(names) {
			t.Fatalf("the inventory of day %d, for day %d and %v: %v", body.GetDay(), day, names, body)
		}
		for i, name := range names {
			listed := body.GetAgents()[i]
			if listed.GetAgentLabel() != name || !bytes.Equal(listed.GetAgentId(), agents[name].Id().Bytes()) || listed.GetRuns() != 1 ||
				len(listed.GetHarnesses()) != 1 || !slices.Contains(listed.GetModels(), computetest.ScriptedModelDefaultName) {
				t.Fatalf("%s is listed as %v", name, listed)
			}
		}
	}
	bodies := daemon.inventories(1)
	if len(bodies) != 1 {
		t.Fatalf("%d inventories of one day", len(bodies))
	}
	check(bodies[0], first, "fix", "docs")

	prompt("fix", "Go on.")
	clock.Advance(day)
	bodies = daemon.inventories(2)
	if len(bodies) != 2 {
		t.Fatalf("%d inventories of two days", len(bodies))
	}
	check(bodies[1], first+1, "fix")
}

// Two members' daemons in one network, an agent on each: fix is the first member's, asker the other's.
type testAgentsMembers struct {
	t           *testing.T
	world       *testUrFollowWorld
	engines     *enginenet.Engines
	owner       *sidecar.Sidecar
	other       *sidecar.Sidecar
	ownerClient *sidecar.AgentsClient
	otherClient *sidecar.AgentsClient
	fix         *sidecar.AgentRegistration
}

// The members' daemons.
func newTestAgentsMembers(t *testing.T) *testAgentsMembers {
	t.Helper()
	world, engines, pairs := newDaemonHostedReaderWorld(t, 1, true)
	members := &testAgentsMembers{t: t, world: world, engines: engines, owner: pairs[0].writer, other: pairs[0].reader}
	testAgentsFileRepos(t, engines, members.owner)
	testAgentsFileRepos(t, engines, members.other)
	testDaemonGkmRepoReader(t, world, members.owner, members.other, testAgentsConfigRepo(t, world, members.owner))
	register := func(device *sidecar.Sidecar, name string) (*sidecar.AgentsClient, *sidecar.AgentRegistration) {
		t.Helper()
		client, err := device.AgentsClient()
		if err != nil {
			t.Fatal(err)
		}
		registration, err := client.Register(world.ctx, &sidecar.AgentRegisterArgs{Name: name})
		if err != nil {
			t.Fatalf("the agent %s: %v", name, err)
		}
		return client, registration
	}
	members.ownerClient, members.fix = register(members.owner, "fix")
	members.otherClient, _ = register(members.other, "asker")
	members.follow(members.other)
	return members
}

// Waits until device reads the network's log to its end.
func (self *testAgentsMembers) follow(device *sidecar.Sidecar) {
	self.t.Helper()
	if _, err := device.ConfigFollower().Client().WaitFor(self.world.ctx, self.world.networks[0].Tip().GetVersion()); err != nil {
		self.t.Fatal(err)
	}
}

// Asker's message to fix, left with fix's repo.
func (self *testAgentsMembers) ask(body string) *sidecar.AgentSendResult {
	self.t.Helper()
	sent, err := self.otherClient.Send(self.world.ctx, &sidecar.AgentSendArgs{From: "asker", Body: body, ToAddress: &sidecar.AgentAddress{
		MemberId: self.world.networks[0].Owner().MemberId, Name: self.fix.Name, RepoId: self.fix.InboxRepoId,
	}})
	if err != nil {
		self.t.Fatal(err)
	}
	if sent.DepositRepoId != self.fix.InboxRepoId {
		self.t.Fatalf("the message was left with %s", sent.DepositRepoId)
	}
	return sent
}

// Asker's message to fix, which the owner's daemon reads into fix's inbox by itself, as another's word.
func (self *testAgentsMembers) askUntilRead(body string) *sidecar.AgentSendResult {
	self.t.Helper()
	sent := self.ask(body)
	for {
		thread, err := self.ownerClient.Thread(self.world.ctx, self.fix.InboxRepoId, sent.Message.Thread)
		if err == nil && len(thread.Messages) != 0 {
			if len(thread.Messages) != 1 || thread.Messages[0].Message.Body != body {
				self.t.Fatalf("the inbox holds %d messages", len(thread.Messages))
			}
			trust := thread.Messages[0].Trust
			if !trust.Deposited || trust.Trusted() || !trust.Taints() || trust.Sender.SidecarId != self.other.Identity().SidecarId {
				self.t.Fatalf("another member's message reads as %+v", trust)
			}
			return sent
		}
		if self.world.ctx.Err() != nil {
			self.t.Fatalf("the message is not in the inbox: %v", err)
		}
		testPassStep(self.world.ctx, self.world.net.Clock(), time.Second)
	}
}

// Another member's agent writes to this member's, which no run reads now: the daemon reads it into the inbox by itself,
// as another's word.
func TestAMessageFromAnotherMembersAgentIsReadIntoTheInbox(t *testing.T) {
	newTestAgentsMembers(t).askUntilRead("may I use your limiter?")
}

// A message whose sender lost the right to send between the sending and the reading is not read: the daemon refuses it
// for good and takes it off the repo. The sender's first message, sent with the right, is read.
func testAgentsLateRefusal(t *testing.T, lose func(members *testAgentsMembers)) {
	const consumeSite = "agents_deposit.consume.after"
	members := newTestAgentsMembers(t)
	world := members.world
	barriers := world.net.Barriers()
	passSite := sidecartest.BarrierSite("agents_deposit.pass.before", members.owner.Identity().SidecarId.String())
	// the watch takes up its next pass by the clock
	awaitHeld := func(site string) error {
		defer passTestTime(world.ctx, world.net)()
		return barriers.AwaitHeld(world.ctx, site, "")
	}
	// a pass reads the agents' cards before it is held, and the daemon's first ones know no agent
	read := members.askUntilRead("may I use your limiter?")

	// the daemon's own reading, held before it judges anybody
	if err := barriers.Arm(passSite, "", 0); err != nil {
		t.Fatal(err)
	}
	sent := members.ask("and may I change it?")
	if err := awaitHeld(passSite); err != nil {
		t.Fatal(err)
	}
	isHeld := true
	release := func() {
		if isHeld {
			isHeld = false
			if err := barriers.Release(passSite); err != nil {
				t.Error(err)
			}
		}
	}
	defer release()
	// the first message is off the repo by now, so the next to be taken off is the second
	if err := barriers.Arm(consumeSite, "", 0); err != nil {
		t.Fatal(err)
	}
	// the agents' repos were made by their own devices, which the network's own readers have not read yet
	world.networks[0].Sync()
	lose(members)
	members.follow(members.owner)
	// evs takes no write pinned past the log it holds, the message's removal among them, and here learns of the log when told
	if err := members.engines.Sync(world.ctx, world.networks[0].NetworkId()); err != nil {
		t.Fatal(err)
	}
	release()

	if err := awaitHeld(consumeSite); err != nil {
		t.Fatalf("the daemon did not take the message off the repo: %v", err)
	}
	if err := barriers.Release(consumeSite); err != nil {
		t.Fatal(err)
	}
	// a call that evs asks to come again waits by the clock
	defer passTestTime(world.ctx, world.net)()
	threads, err := members.ownerClient.Threads(world.ctx, members.fix.InboxRepoId)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(threads, []sidecar.AgentThreadId{read.Message.Thread}) {
		t.Fatalf("the inbox holds %d threads, the refused message's among them: %t", len(threads), slices.Contains(threads, sent.Message.Thread))
	}
	left, err := members.ownerClient.IngestDeposits(world.ctx, &sidecar.AgentIngestArgs{Own: true, Me: true})
	if err != nil {
		t.Fatal(err)
	}
	if *left != (sidecar.AgentIngestResult{}) {
		t.Fatalf("something is still left with the repo: %+v", left)
	}
}

// The network's rules let every member's agents write to each other until a policy says otherwise.
func TestAMessageWhoseSendersRuleWasTakenBackIsNotRead(t *testing.T) {
	testAgentsLateRefusal(t, func(members *testAgentsMembers) {
		network, sender := members.world.networks[0], sidecar.AclSidecarSubject(members.other.Identity().SidecarId)
		rights := func() sidecar.AclEvsRights {
			t.Helper()
			acl, err := network.State().Acl()
			if err != nil {
				t.Fatal(err)
			}
			return acl.EvsAccess(sender, members.fix.InboxRepoId, sidecar.AclTokenAudienceEvs, network.Clock().Now()).Rights
		}
		if !rights().Has(sidecar.AclEvsDeposit) {
			t.Fatal("the sender had no right to take back")
		}
		network.SaveAclPolicy([]byte(`{"grants":[]}`), nil)
		if rights() != 0 {
			t.Fatal("the policy leaves the sender a right in the repo")
		}
	})
}

func TestAMessageOfARemovedMembersAgentIsNotRead(t *testing.T) {
	testAgentsLateRefusal(t, func(members *testAgentsMembers) {
		network, sender := members.world.networks[0], members.other.Identity().SidecarId
		row := network.State().Sidecar(sender)
		if row == nil {
			t.Fatal("the other member's device is not in the network")
		}
		// somebody who stays: a device alone in its network reads no deposits
		network.ConsentedMember("a member who stays")
		network.MustLand(network.Sign(network.Owner(), bridge.SignedType_SIGNED_MEMBER_REVOKE, network.MemberRevoke(row.MemberId)))
		if network.State().SidecarRow(sender).GetRevokedAt() == 0 {
			t.Fatal("the member's removal left their device in the network")
		}
	})
}
