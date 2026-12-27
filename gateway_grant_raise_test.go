//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A grant's raise that nobody waits for is listed as what became of it: made until its day ends, one line for the day,
// and no longer as waiting once it was refused, its day is over or its time to be decided passed. Each told the person
// to approve it for good.
func TestGatewayGrantRaiseThatCameToNothingWaitsNoLonger(t *testing.T) {
	world := newTestRaiseWorld(t)
	device, instance, _ := newIdentityTestSidecar(t)
	testStartBudgets(t, device, instance, device.Identity().NetworkId)
	if _, err := device.ApprovalLedger(); err != nil {
		t.Fatal(err)
	}
	device.records.approvalLedger, device.clock = world.ledger, world.clock
	earlierId := NewId()
	listed := func(label string, pendingIds []Id, waitingIds []Id, raisedId Id) {
		t.Helper()
		grant := &GatewayGrant{Raises: []*GatewayGrantRaise{{Period: gatewayBudgetDay, AmountNanoUsd: 10_000_000_000, ApprovalId: earlierId}}}
		for _, approvalId := range pendingIds {
			grant.PendingRaises = append(grant.PendingRaises, &GatewayGrantRaise{Period: gatewayBudgetDay, AmountNanoUsd: 20_000_000_000, ApprovalId: approvalId})
		}
		device.settleGrantRaises(grant)
		if !slices.EqualFunc(grant.PendingRaises, waitingIds, func(raise *GatewayGrantRaise, id Id) bool { return raise.ApprovalId == id }) {
			t.Errorf("%s: %d raises wait, want %d", label, len(grant.PendingRaises), len(waitingIds))
		}
		if len(grant.Raises) != 1 || grant.Raises[0].ApprovalId != raisedId {
			t.Errorf("%s: the day is raised by %+v, want %s", label, grant.Raises, raisedId)
		}
	}
	// the broker's answer to a raise of agentId's day
	made := func(approvalId Id, agentId Id) {
		now := world.clock.Now()
		device.noteComputeBudgetRaise(&protocol.ComputeBudgetRaiseAnswer{ApprovalId: approvalId.Bytes(), SubjectId: agentId.Bytes(),
			Period: uint32(ComputeBudgetPeriodDay), Amount: testBudgetUsd(20), CreateMs: now.UnixMilli(), ExpireMs: now.AddDate(0, 2, 0).UnixMilli()})
	}

	args := testDayRaise()
	madeId := world.pending(args)
	world.decide(madeId, true)
	world.done(args, 1)
	made(madeId, *args.AgentId)
	refusedId := world.pending(testDayRaise())
	world.decide(refusedId, false)
	waitingId := world.pending(testDayRaise())
	listed("the day they were asked", []Id{madeId, refusedId, waitingId}, []Id{waitingId}, madeId)

	world.tomorrow()
	// another agent's, at which the device forgets the raises that ended
	made(NewId(), NewId())
	laterId := world.pending(testDayRaise())
	listed("the day after", []Id{madeId, refusedId, laterId}, []Id{laterId}, earlierId)

	request, err := ParseStoredApprovalRequest(world.state(laterId).Request)
	if err != nil {
		t.Fatal(err)
	}
	world.clock.advance(time.UnixMilli(request.Request.GetNotAfterMillis()).Sub(world.clock.Now()) + time.Second)
	listed("once nobody decided it in its time", []Id{laterId}, nil, earlierId)
}
