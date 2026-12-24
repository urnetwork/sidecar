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

// Every request that this device filed.
func (self *GateForTest) Requests() []*protocol.ApprovalRequest {
	self.world.t.Helper()
	ids, err := self.world.ledger.approvalIds()
	if err != nil {
		self.world.t.Fatal(err)
	}
	requests := []*protocol.ApprovalRequest{}
	for _, id := range ids {
		request, err := ParseStoredApprovalRequest(self.world.state(id).Request)
		if err != nil {
			self.world.t.Fatal(err)
		}
		requests = append(requests, request.Request)
	}
	return requests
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
	for _, act := range sessionTreeOpenActs(view, func(child *harnessOpenAct) *harnessChildActs { return nil }) {
		hashes = append(hashes, act.sha256)
	}
	return hashes
}
