//go:build !ios_extension

package sidecar

// Where an approval counts, and on which channel (record_approval_where.go).

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// P with a governing list of the test's and the member's devices. Any other question panics on the nil embedded state.
type testWhereStates struct {
	ApprovalStates
	evidence []protocol.ApprovalChannel
	err      error
	devices  []Id
	asked    []Id
}

// Never forked.
func (self *testWhereStates) Forked() bool { return false }

// Notes the spender and answers the test's rule, or its error.
func (self *testWhereStates) Govern(action *StoredCanonicalAction, spender Id, now time.Time) (SpendRule, error) {
	self.asked = append(self.asked, spender)
	return &testWhereRule{evidence: self.evidence}, self.err
}

// The test's devices, whichever member is asked for.
func (self *testWhereStates) approvalDevices(memberId Id) []Id { return self.devices }

// A rule whose approval counts through the channels in evidence.
type testWhereRule struct {
	SpendRule
	evidence []protocol.ApprovalChannel
}

// The channels the rule counts.
func (self *testWhereRule) Evidence() []protocol.ApprovalChannel { return self.evidence }

// The names a request shows for its devices, by id.
type testWhereNames map[Id]string

// The names themselves.
func (self testWhereNames) ApprovalDeviceNames(ctx context.Context) (map[Id]string, error) {
	return self, nil
}

// A request says where its approval counts by the list that governs it, and this device signs an approval only where its
// own channel is on it. A denial counts from any.
func TestApprovalSaysWhereItCounts(t *testing.T) {
	const device, presence = protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE
	world := newTestApproverWorld(t)
	here, phoneId, unnamedId := world.sidecar.currentIdentity().SidecarId, NewId(), NewId()
	states := &testWhereStates{devices: []Id{here, phoneId, unnamedId, world.requesterId}}
	// this device filed nothing through its gate, whose inbox so has no request that a decision made here would wake
	t.Cleanup(world.sidecar.InstallGate(&ApprovalGate{
		args:  &ApprovalArgs{States: func() (ApprovalStates, error) { return states, nil }},
		inbox: &ApprovalInbox{},
	}))
	world.approver.deviceNames = testWhereNames{here: "sam-laptop", phoneId: "sam-phone", world.requesterId: "build1"}
	own := world.put(here, testApproverDnsSet(t, "198.51.100.7"), "").ApprovalId()
	asked := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.8"), "")
	other, approve, deny := asked.ApprovalId(), testShownApproval(asked), testShownDenial(asked)

	for _, tc := range []struct {
		evidence   []protocol.ApprovalChannel
		err        error
		approvalId Id
		uncounted  bool
		elsewhere  []string
	}{
		{evidence: []protocol.ApprovalChannel{device}, approvalId: own, uncounted: true, elsewhere: []string{"sam-phone", "build1", unnamedId.String()}},
		{evidence: []protocol.ApprovalChannel{device}, approvalId: other, elsewhere: []string{"sam-phone", unnamedId.String()}},
		{evidence: []protocol.ApprovalChannel{presence}, approvalId: own},
		{evidence: []protocol.ApprovalChannel{presence}, approvalId: other, uncounted: true, elsewhere: []string{"build1"}},
		{evidence: []protocol.ApprovalChannel{device, presence}, approvalId: other, elsewhere: []string{"sam-phone", "build1", unnamedId.String()}},
		// no rule read: the requester's own spend check decides
		{err: ErrAclRequestNoMatch, approvalId: own},
	} {
		states.evidence, states.err = tc.evidence, tc.err
		slices.Sort(tc.elsewhere)
		decisions := []string{SidecarDecisionApprove, SidecarDecisionDeny}
		if tc.uncounted {
			decisions = []string{SidecarDecisionDeny}
		}
		if item := world.item(tc.approvalId); item.Uncounted != tc.uncounted || !slices.Equal(item.Elsewhere, tc.elsewhere) || !slices.Equal(item.Decisions, decisions) {
			t.Errorf("under %v and %v the item reads %+v, want %+v", tc.evidence, tc.err, item, tc)
		}
	}

	filed := world.decisionCount()
	states.evidence, states.err, states.asked = []protocol.ApprovalChannel{presence}, nil, nil
	if err := world.approver.Decide(t.Context(), other, approve, SidecarActConfirmed, nil); !errors.Is(err, ErrApprovalUncounted) || !errors.Is(err, ErrSidecarApprovalNotEligible) {
		t.Errorf("an approval the rule does not count: %v", err)
	}
	if world.decisionCount() != filed || !slices.Equal(states.asked, []Id{world.requesterId}) {
		t.Errorf("it filed %d decisions, judged for %v", world.decisionCount()-filed, states.asked)
	}
	if err := world.approver.Decide(t.Context(), other, deny, SidecarActConfirmed, nil); err != nil || world.decisionCount() != filed+1 {
		t.Errorf("a denial on the same channel: %v", err)
	}
	states.evidence = []protocol.ApprovalChannel{device}
	if err := world.approver.Decide(t.Context(), other, approve, SidecarActConfirmed, nil); err != nil || world.decisionCount() != filed+2 {
		t.Errorf("an approval the rule counts: %v", err)
	}
}
