//go:build !ios_extension && !sidecar_http

// What a pass reads may be newer than the state it began at (§20.7's trust row): the read then waits until this
// device's log reached the state its writer signed at, and what was read is judged there.

package sidecar

import (
	"context"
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

func (self *testAgentsBehindAuthority) judgedState() any {
	return self.reached
}

func (self *testAgentsBehindAuthority) MemberOf(sidecarId Id) (Id, bool) {
	if !self.reached && sidecarId == self.behind.deviceId {
		return Id{}, false
	}
	return self.testAgentsAuthority.MemberOf(sidecarId)
}

func (self *testAgentsBehindAuthority) UntaggedConsented(sidecarId Id, memberId Id) bool {
	return (self.reached || sidecarId != self.behind.deviceId) && self.testAgentsAuthority.UntaggedConsented(sidecarId, memberId)
}

func (self *testAgentsBehindAuthority) MemberAgentRepo(memberId Id, repoId Id) bool {
	return (self.reached || repoId != self.behind.repoId) && self.testAgentsAuthority.MemberAgentRepo(memberId, repoId)
}

func (self *testAgentsBehindAuthority) MemberAgentRepoLabeled(memberId Id, repoId Id, labelMac []byte) bool {
	return (self.reached || repoId != self.behind.repoId) && self.testAgentsAuthority.MemberAgentRepoLabeled(memberId, repoId, labelMac)
}

func (self *testAgentsBehindAuthority) DepositAllowed(repoId Id, depositorId Id, now time.Time) bool {
	return (self.reached || depositorId != self.behind.deviceId) && self.testAgentsAuthority.DepositAllowed(repoId, depositorId, now)
}

// A repo as such a client reads it.
type testAgentsBehindRepo struct {
	*testAgentsRepoAs
	behind *testAgentsBehind
}

func (self *testAgentsBehindRepo) ReadDeposits(ctx context.Context, depositorId Id, afterVersion uint64,
	visit func(deposit *EvsDeposit, body io.Reader) error) error {
	if depositorId == self.behind.deviceId {
		self.behind.reached.Store(true)
	}
	return self.testAgentsRepoAs.ReadDeposits(ctx, depositorId, afterVersion, visit)
}

func (self *testAgentsBehindRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	history, err := self.testAgentsRepoAs.History(ctx, args)
	if err == nil && slices.ContainsFunc(history.Versions, func(version *EvsHistoryVersion) bool { return version.SignerSidecarId == self.behind.deviceId }) {
		self.behind.reached.Store(true)
	}
	return history, err
}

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
