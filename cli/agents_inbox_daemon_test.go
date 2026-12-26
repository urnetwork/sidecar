//go:build sidecar_e2e && sidecar_testhooks && !ios_extension && !sidecar_http && (darwin || linux)

// Messages between agents on a daemon as ur starts it, with a scripted model: a message reaches its agent's next turn, or
// waits until the run is open again, and starts nothing by itself (agents_harness_inbox.go, agents_upkeep.go).

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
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
	daemon := &testAgentsDaemon{t: t, world: world, engines: engines, model: model, running: pairs[0].writer}
	t.Cleanup(func() { world.net.Clock().Advance(sidecar.DefaultHarnessSettings().WorkUpdateMinInterval) })
	world.awaitVault(engines, daemon.running, pairs[0].reader)
	daemon.prepare()
	testAgentsConfigRepo(t, world, daemon.running)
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
	if err := agent.Prompt(self.world.ctx, text, nil); err != nil {
		self.t.Fatal(err)
	}
	if err := agent.WaitForIdle(self.world.ctx); err != nil {
		self.t.Fatal(err)
	}
	calls := self.model.Calls()
	if len(calls) != before+1 {
		self.t.Fatalf("a prompt took %d calls of the model", len(calls)-before)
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
		self.world.net.Clock().Advance(time.Second)
		select {
		case <-self.world.ctx.Done():
			self.t.Fatalf("no turn read %q", text)
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func TestAMessageBetweenAgentsReachesTheNextTurnAndStartsNone(t *testing.T) {
	daemon := newTestAgentsDaemon(t)
	ctx, clock := daemon.world.ctx, daemon.world.net.Clock()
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
	for range 20 {
		// long enough for the message to be held for the run
		clock.Advance(time.Second)
		time.Sleep(20 * time.Millisecond)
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

// Another member's agent writes to this member's, which no run reads now: the daemon reads it into the inbox by itself,
// as another's word.
func TestAMessageFromAnotherMembersAgentIsReadIntoTheInbox(t *testing.T) {
	world, engines, pairs := newDaemonHostedReaderWorld(t, 1, true)
	owner, other := pairs[0].writer, pairs[0].reader
	testAgentsFileRepos(t, engines, owner)
	testAgentsFileRepos(t, engines, other)
	testDaemonGkmRepoReader(t, world, owner, other, testAgentsConfigRepo(t, world, owner))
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
	ownerClient, fix := register(owner, "fix")
	otherClient, _ := register(other, "asker")
	if _, err := other.ConfigFollower().Client().WaitFor(world.ctx, owner.ConfigFollower().Client().Pin().GetVersion()); err != nil {
		t.Fatal(err)
	}

	const body = "may I use your limiter?"
	sent, err := otherClient.Send(world.ctx, &sidecar.AgentSendArgs{From: "asker", Body: body, ToAddress: &sidecar.AgentAddress{
		MemberId: world.networks[0].Owner().MemberId, Name: fix.Name, RepoId: fix.InboxRepoId,
	}})
	if err != nil {
		t.Fatal(err)
	}
	for {
		thread, err := ownerClient.Thread(world.ctx, fix.InboxRepoId, sent.Message.Thread)
		if err == nil && len(thread.Messages) != 0 {
			if len(thread.Messages) != 1 || thread.Messages[0].Message.Body != body {
				t.Fatalf("the inbox holds %d messages", len(thread.Messages))
			}
			trust := thread.Messages[0].Trust
			if !trust.Deposited || trust.Trusted() || !trust.Taints() || trust.Sender.SidecarId != other.Identity().SidecarId {
				t.Fatalf("another member's message reads as %+v", trust)
			}
			return
		}
		world.net.Clock().Advance(time.Second)
		select {
		case <-world.ctx.Done():
			t.Fatalf("the message is not in the inbox: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
}
