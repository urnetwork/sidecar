//go:build linux

// An agent asks, and the person at a Linux computer answers in the window of the packages' helper: approvals.unlock, as a
// daemon answers it, over ur's side of the helper (unlock_linux.go) and a fake bus. The approver side stands in for
// the network's, which record_approval_unlock_test.go has; the window itself is cli/ur-unlock's own test.

package cli

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The approver side with one request that waits.
type testUrUnlockApprover struct {
	asked    sidecar.ApprovalUnlockAsk
	approved int
}

func (self *testUrUnlockApprover) UnlockAsk(ctx context.Context, approvalId sidecar.Id, filesShown []string) (*sidecar.ApprovalUnlockAsk, error) {
	if approvalId != self.asked.ApprovalId {
		return nil, sidecar.ErrSidecarApprovalUnknown
	}
	asked := self.asked
	return &asked, nil
}

func (self *testUrUnlockApprover) ApproveUnlocked(ctx context.Context, asked *sidecar.ApprovalUnlockAsk, selected []uint32) error {
	self.approved += 1
	return nil
}

func (self *testUrUnlockApprover) ApproveKeyed(ctx context.Context, asked *sidecar.ApprovalUnlockAsk, selected []uint32, check sidecar.SidecarPresenceCheck) error {
	return sidecar.ErrApprovalKeyNone
}

// Only a yes in the helper's window approves the agent's request, once. A no, a window that went away with the page and a
// computer without the helper approve nothing, and the answer says which it was.
func TestLinuxHelperApprovesAnAgentsRequest(t *testing.T) {
	world := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(world.Close)
	device, err := world.AddSidecar("99.88.31", nil)
	if err != nil {
		t.Fatal(err)
	}
	networkId := device.Sidecar().Identity().NetworkId
	for name, answered := range map[string]struct {
		bus     testLinuxUnlockBus
		closes  bool
		refused sidecar.PersonUnlockReason
		asked   int
	}{
		"yes":                       {bus: testLinuxUnlockBus{answer: "yes"}, asked: 1},
		"no":                        {bus: testLinuxUnlockBus{answer: "no"}, refused: sidecar.PersonUnlockDeclined, asked: 1},
		"the page closes meanwhile": {bus: testLinuxUnlockBus{answer: "yes"}, closes: true, refused: sidecar.PersonUnlockEnded, asked: 1},
		"no helper":                 {bus: testLinuxUnlockBus{startErr: errLinuxUnlockAbsent}, refused: sidecar.PersonUnlockNotInstalled},
	} {
		bus, session := answered.bus, make(chan struct{})
		if answered.closes {
			bus.whileOpen = func() { close(session) }
		}
		approver := &testUrUnlockApprover{asked: sidecar.ApprovalUnlockAsk{
			ApprovalId: sidecar.NewId(), Review: "the review of a synthetic request", Code: "7F3KQM", Act: "send mail to dana@example.com", AgentId: sidecar.NewId(),
		}}
		method := sidecar.DaemonApprovalsUnlockMethods(&sidecar.DaemonApprovalsUnlockArgs{
			UnderHarness: func(ctx context.Context, call *sidecar.DaemonCall) bool { return false },
			Unlock: func() sidecar.PersonUnlock {
				return &linuxHelperUnlock{dial: func(ctx context.Context) (linuxUnlockBus, error) { return &bus, nil }}
			},
			Approver:  func(*sidecar.Sidecar) (sidecar.DaemonApprovalsUnlockClient, error) { return approver, nil },
			AgentName: func(ctx context.Context, running *sidecar.Sidecar, agentId sidecar.Id) string { return "lead" },
		})[0]
		params, err := json.Marshal(&sidecar.DaemonApprovalsUnlockParams{Network: networkId.String(), ApprovalId: approver.asked.ApprovalId, Review: approver.asked.Review})
		if err != nil {
			t.Fatal(err)
		}
		result, err := method.Handler(t.Context(), &sidecar.DaemonCall{
			Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: 100}, Params: params, Network: networkId.String(),
			NetworkId: networkId, Sidecar: device.Sidecar(), Confirmed: true, SessionDone: session,
		})
		reply, _ := result.(*sidecar.DaemonApprovalsUnlockReply)
		if err != nil || reply == nil || reply.Refused != answered.refused || reply.Approved != (answered.refused == "") {
			t.Errorf("%s: %+v, %v", name, reply, err)
			continue
		}
		if approved := approver.approved; approved != 0 && !reply.Approved || reply.Approved && approved != 1 {
			t.Errorf("%s: %d approvals", name, approved)
		}
		if len(bus.asked) != answered.asked || answered.asked == 1 && bus.asked[0] != ":1.7 approve send mail to dana@example.com 7F3KQM lead" {
			t.Errorf("%s: the window was asked for %q", name, bus.asked)
		}
	}
}
