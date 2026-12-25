//go:build !ios_extension && !sidecar_http

// What a pass reads may be newer than the state it began at (§20.7's trust row): the read then waits until this
// device's log reached the state its writer signed at, and what was read is judged there.

package sidecar

import (
	"context"
	"errors"
	"io"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// A client whose config log is behind a device's admission, and behind the agent repo made there, until it reads
// something that device signed: that read waits for the log, as EvsVerifier.VerifyStatement's does.
type testAgentsBehind struct {
	deviceId Id
	repoId   Id
	reached  atomic.Bool
	// a version of any path that the store does not give, 0 for none
	withheld uint64
}

// Puts client behind deviceId's admission and repoId's creation, the zero Id for no repo.
func newTestAgentsBehind(client *AgentsClient, deviceId Id, repoId Id) *testAgentsBehind {
	behind := &testAgentsBehind{deviceId: deviceId, repoId: repoId}
	authority, access := client.args.Authority, client.args.Repo
	client.args.Authority = func() (AgentsAuthority, error) {
		newest, err := authority()
		if err != nil {
			return nil, err
		}
		return &testAgentsBehindAuthority{testAgentsAuthority: newest.(*testAgentsAuthority), behind: behind, reached: behind.reached.Load()}, nil
	}
	client.args.Repo = func(repoId Id) AgentsRepoAccess {
		return &testAgentsBehindRepo{testAgentsRepoAs: access(repoId).(*testAgentsRepoAs), behind: behind}
	}
	return behind
}

// The judgments of one state: as it was asked for, whatever the log reached since.
type testAgentsBehindAuthority struct {
	*testAgentsAuthority
	behind  *testAgentsBehind
	reached bool
}

// Two judgments are of one state while both are from before, or both from after, the log was reached.
func (self *testAgentsBehindAuthority) judgedState() any {
	return self.reached
}

// No member for the device whose admission the log has not reached.
func (self *testAgentsBehindAuthority) MemberOf(sidecarId Id) (Id, bool) {
	if !self.reached && sidecarId == self.behind.deviceId {
		return Id{}, false
	}
	return self.testAgentsAuthority.MemberOf(sidecarId)
}

// No consent of the device whose admission the log has not reached.
func (self *testAgentsBehindAuthority) UntaggedConsented(sidecarId Id, memberId Id) bool {
	return (self.reached || sidecarId != self.behind.deviceId) && self.testAgentsAuthority.UntaggedConsented(sidecarId, memberId)
}

// The repo is nobody's agent repo before the log holds its creation.
func (self *testAgentsBehindAuthority) MemberAgentRepo(memberId Id, repoId Id) bool {
	return (self.reached || repoId != self.behind.repoId) && self.testAgentsAuthority.MemberAgentRepo(memberId, repoId)
}

// The repo is nobody's agent repo before the log holds its creation, whatever its label.
func (self *testAgentsBehindAuthority) MemberAgentRepoLabeled(memberId Id, repoId Id, labelMac []byte) bool {
	return (self.reached || repoId != self.behind.repoId) && self.testAgentsAuthority.MemberAgentRepoLabeled(memberId, repoId, labelMac)
}

// The device may deposit nothing before the log holds its admission.
func (self *testAgentsBehindAuthority) DepositAllowed(repoId Id, depositorId Id, now time.Time) bool {
	return (self.reached || depositorId != self.behind.deviceId) && self.testAgentsAuthority.DepositAllowed(repoId, depositorId, now)
}

// A repo as such a client reads it.
type testAgentsBehindRepo struct {
	*testAgentsRepoAs
	behind *testAgentsBehind
}

// A read of the device's own deposits brings the log up to it.
func (self *testAgentsBehindRepo) ReadDeposits(ctx context.Context, depositorId Id, afterVersion uint64,
	visit func(deposit *EvsDeposit, body io.Reader) error) error {
	if depositorId == self.behind.deviceId {
		self.behind.reached.Store(true)
	}
	return self.testAgentsRepoAs.ReadDeposits(ctx, depositorId, afterVersion, visit)
}

// A history with a version the device signed brings the log up to it.
func (self *testAgentsBehindRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	history, err := self.testAgentsRepoAs.History(ctx, args)
	if err == nil && slices.ContainsFunc(history.Versions, func(version *EvsHistoryVersion) bool { return version.SignerSidecarId == self.behind.deviceId }) {
		self.behind.reached.Store(true)
	}
	return history, err
}

// Refuses the withheld version.
func (self *testAgentsBehindRepo) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	if self.behind.withheld != 0 && args.Version == self.behind.withheld {
		return nil, errTestAgentsWithheld
	}
	return self.testAgentsRepoAs.ReadHead(ctx, args, out)
}

var errTestAgentsWithheld = errors.New("the store does not give this version")

// The first message of an agent made a moment ago, on a device added a moment ago, lands while the recipient's sidecar
// is in a pass begun before either. It is written and no alarm names its sender: a refusal would consume it for good.
func TestDepositIsJudgedAtTheStateItsReadReached(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	world := env.world
	sent, err := env.a.Send(world.ctx, &AgentSendArgs{From: "alice", ToAddress: env.bobAddress(), Body: "look at the diff"})
	if err != nil {
		t.Fatal(err)
	}
	behind := newTestAgentsBehind(env.b, world.laptop, env.alice.InboxRepoId)
	result, err := env.b.IngestDeposits(world.ctx, &AgentIngestArgs{Agents: []AgentName{"bob"}})
	if err != nil || result.Ingested != 1 || result.Refused != 0 || !behind.reached.Load() {
		t.Fatalf("the ingest: %+v, %v", result, err)
	}
	if read := env.only(t, env.b, env.bob.InboxRepoId, sent.Message.Thread, 1); !read.Trust.FromVerified || world.alarmCount() != 0 {
		t.Fatalf("the message bob reads: %+v, %d alarms", read.Trust, world.alarmCount())
	}
}

// The person writes from a phone added a moment ago, and an agent there reports, while another device of theirs is in a
// pass begun before the phone was added. Both messages and the agent's card are theirs: nothing taints the reader's run
// and nothing is alarmed.
func TestMessageIsJudgedAtTheStateItsReadReached(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	tablet := testConfigId("agents new tablet")
	world.stateLock.Lock()
	world.members[tablet], world.consented[tablet] = world.member, true
	world.stateLock.Unlock()
	client := world.client(tablet)
	scout, err := client.Register(world.ctx, &AgentRegisterArgs{Name: "scout", Harness: "ur 1.0"})
	if err != nil {
		t.Fatal(err)
	}
	asked, err := client.Send(world.ctx, &AgentSendArgs{Person: true, To: "fix", Body: "run the tests"})
	if err != nil {
		t.Fatal(err)
	}
	told, err := client.Send(world.ctx, &AgentSendArgs{From: "scout", To: "fix", Body: "the docs are read"})
	if err != nil {
		t.Fatal(err)
	}
	for _, sent := range []struct {
		message *AgentSendResult
		trust   AgentMessageTrustClass
	}{{message: asked, trust: AgentMessageTrustPerson}, {message: told, trust: AgentMessageTrustMemberRun}} {
		reader := world.client(world.laptop)
		newTestAgentsBehind(reader, tablet, scout.InboxRepoId)
		thread, err := reader.Thread(world.ctx, sent.message.RepoId, sent.message.Message.Thread)
		if err != nil || len(thread.Messages) != 1 {
			t.Fatalf("the thread: %+v, %v", thread, err)
		}
		if trust := thread.Messages[0].Trust; trust.Class != sent.trust || !trust.FromVerified {
			t.Errorf("a new device's message is read as %s, verified %t, want %s", trust.Class, trust.FromVerified, sent.trust)
		}
	}
	reader := world.client(world.laptop)
	newTestAgentsBehind(reader, tablet, scout.InboxRepoId)
	if card, err := reader.Card(world.ctx, "scout"); err != nil || card.Card == nil || card.WriterSidecarId != tablet {
		t.Errorf("a new device's card: %+v, %v", card, err)
	}
	if count := world.alarmCount(); count != 0 {
		t.Errorf("%d alarms name the person's own new device", count)
	}
}

// A new device's card has a second version that the store does not give, so the card's read fails. The first, read
// before that, is the person's own all the same: no alarm names their device.
func TestCardReadCutShortAlarmsNoNewDevice(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	tablet := testConfigId("agents new tablet")
	world.stateLock.Lock()
	world.members[tablet], world.consented[tablet] = world.member, true
	world.stateLock.Unlock()
	scout, err := world.client(tablet).Register(world.ctx, &AgentRegisterArgs{Name: "scout", Harness: "ur 1.0"})
	if err != nil {
		t.Fatal(err)
	}
	world.forge(tablet, scout.Card)
	cards := world.agentsRepo()
	world.stateLock.Lock()
	newest := cards.newest(AgentCardPath("scout")).version
	world.stateLock.Unlock()
	reader := world.client(world.laptop)
	newTestAgentsBehind(reader, tablet, scout.InboxRepoId).withheld = newest
	if card, err := reader.Card(world.ctx, "scout"); newest < 2 || !errors.Is(err, errTestAgentsWithheld) {
		t.Fatalf("the card of %d versions: %+v, %v", newest, card, err)
	}
	if count := world.alarmCount(); count != 0 {
		t.Errorf("%d alarms name the person's own new device", count)
	}
}
