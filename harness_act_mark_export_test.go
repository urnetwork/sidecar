//go:build !ios_extension && !sidecar_http && !js

// A bridge for the external tests of a session that another device takes over (session_takeover_test.go): the real gate on each device,
// and who had the session last.

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// One device's gate and ledger, under a standing grant that covers every act of kind.
type GateForTest struct {
	*ApprovalGate
	world *testApprovalWorld
}

func NewGateForTest(t *testing.T, runs *RunStore, kind SidecarActionKind) *GateForTest {
	t.Helper()
	world := newTestApprovalWorld(t)
	world.grants.covers = true
	world.runs = runs
	world.lookups[kind] = world.effect.lookup
	world.open()
	return &GateForTest{ApprovalGate: world.gate, world: world}
}

// How a harness hears of this gate's requests. Without it none of its calls can wait for the person.
func (self *GateForTest) Approvals() HarnessApprovals {
	return &harnessGateApprovals{gate: self.ApprovalGate}
}

// The clock that the gate's requests end by.
func (self *GateForTest) Clock() Clock {
	return self.world.clock
}

// Every request that this device filed.
func (self *GateForTest) Requests() []*protocol.ApprovalRequest {
	self.world.t.Helper()
	ids, err := self.world.ledger.approvalIds()
	if err != nil {
		self.world.t.Fatal(err)
	}
	requests := []*protocol.ApprovalRequest{}
	for _, id := range ids {
		state := self.world.state(id)
		if state.Request == nil {
			// its file is made before the request is written in it
			continue
		}
		request, err := ParseStoredApprovalRequest(state.Request)
		if err != nil {
			self.world.t.Fatal(err)
		}
		requests = append(requests, request.Request)
	}
	return requests
}

// The person has chosen that a child works without a reviewer, for which these tests have no second model.
func (self *Harness) SetSingleWorkerForTest() {
	self.reviewSettings = harnessTestSingleWorkerSettings
}

// Says that every session is free, and that silentId never gave up the ones it wrote, the zero Id for nobody. Where runIds are given,
// those alone: it gave up the others.
func (self *SessionContinue) SetSilentHolderForTest(silentId Id, runIds ...Id) {
	self.available = func(ctx context.Context, runId Id, writerId Id) (bool, bool, error) {
		return true, writerId == silentId && (len(runIds) == 0 || slices.Contains(runIds, runId)), nil
	}
	self.harness.available = self.available
}

// Journals the mark of an act of kind that began, as node key under parentKey.
func (self *HarnessRecordForTest) ActMark(run *SessionRun, key string, parentKey string, kind SidecarActionKind, sha256 []byte) error {
	data, err := json.Marshal(&harnessActMark{Run: run.RunId, Agent: *run.AgentId, Act: NewId(), State: harnessActBegun, Kind: uint32(kind), Sha256: sha256})
	if err != nil {
		return err
	}
	return self.journal.Journal(self.t.Context(), &HarnessJournalNode{RunId: run.RunId, AgentId: *run.AgentId,
		Entry: NewHarnessPiCustomEntry(key, parentKey, time.UnixMilli(1), harnessActEntry, data)})
}

// The hashes of the acts that a run's record leaves open.
func OpenActHashesForTest(view *SessionRunView) [][]byte {
	hashes := [][]byte{}
	for _, act := range sessionTreeOpenActs(view, func(child *harnessOpenAct) *harnessChildActs { return nil }).all() {
		hashes = append(hashes, act.sha256)
	}
	return hashes
}

// Reads a run of the vault as a device's own reader does, over Reader.
type RunFollowerForTest struct {
	Reader *SessionReader
}

func (self *RunFollowerForTest) Nodes(ctx context.Context, runId Id) ([]*HarnessJournalNode, error) {
	vaultId, err := self.Reader.VaultId()
	if err != nil {
		return nil, err
	}
	view, err := self.Reader.Open(ctx, vaultId, runId)
	if err != nil {
		return nil, err
	}
	return harnessNodesFromSessionView(view, self.Reader.record.writer.sidecarId)
}

func (self *RunFollowerForTest) readAfter(ctx context.Context, runId Id, after uint64, take func(node *HarnessJournalNode)) (uint64, error) {
	return self.Reader.readAfter(ctx, runId, after, take)
}

// Looks once at the runs of the devices that were away when agent's session went on here, and says how many are still asked about.
func LookAtAwayForTest(ctx context.Context, agent HarnessAgent) (int, error) {
	own := agent.(*harnessAgent)
	for _, away := range own.awayRuns() {
		if err := own.lookAtAway(ctx, own.harness.runReader.(harnessRunFollower), away, own.oldRunOf(away)); err != nil {
			return 0, err
		}
	}
	return len(own.run.openActs.awayActs()), nil
}

// Writes the last entry of agent's run: its session went on on deviceId.
func EndMovedForTest(agent HarnessAgent, deviceId Id) error {
	return agent.(*harnessAgent).endMoved(deviceId)
}
