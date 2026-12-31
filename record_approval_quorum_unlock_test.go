//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The approval that a computer gives by its own unlock, among the approvers that a rule wants (§16.6, owner decisions 1151 and
// 1472). The unlock is of a computer alone, and so is this file.
package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A public name asks for an admin among its approvers, and the admin at the asking computer approves with its unlock. The
// requester keeps that approval as it reads its log and runs the action on it alone, where another approver answered
// before as well. One that the rule counts only with others is passed over, and the request goes on waiting.
func TestRequesterTakesAnUnlockWhereItsRuleAsksAnAdmin(t *testing.T) {
	for _, test := range []struct {
		name        string
		count       int
		named       func(world *testSpendWorld) []Id
		evidence    []protocol.ApprovalChannel
		otherBefore bool
		runs        bool
	}{
		{name: "the admin alone", count: 1, named: func(world *testSpendWorld) []Id { return []Id{world.member} }, runs: true},
		{name: "after another approver", count: 1, named: func(world *testSpendWorld) []Id { return []Id{world.member, world.other} }, otherBefore: true, runs: true},
		{name: "an admin the rule doesn't name", count: 1, named: func(world *testSpendWorld) []Id { return []Id{world.other} }},
		{name: "a list that leaves an unlock out", count: 1, named: func(world *testSpendWorld) []Id { return []Id{world.member} },
			evidence: []protocol.ApprovalChannel{protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE}},
		{name: "one of two", count: 2, named: func(world *testSpendWorld) []Id { return []Id{world.member, world.other} }},
	} {
		world := newTestApprovalWorld(t)
		rule := world.states.rule
		rule.count, rule.named, rule.adminNeeded, rule.admins = test.count, test.named(world.spend), true, []Id{world.spend.member}
		if test.evidence != nil {
			rule.evidence = test.evidence
		}
		world.states.approvers = []Id{world.spend.member, world.spend.other}
		log := &testQuorumAnswers{testApprovalLog: world.log, approvalIdLater: map[Id][][]byte{}}
		world.args.Approvals = log
		stored := world.mailAction("someone@example.com")
		request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil))
		approvalId := request.ApprovalId()
		put := func(storedSigned []byte) {
			t.Helper()
			log.approvalIdLater[approvalId] = append(log.approvalIdLater[approvalId], storedSigned)
			if err := world.inbox.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if test.otherBefore {
			put(testQuorumDecision(t, world.spend, request, world.spend.other, world.spend.otherDevice, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE))
			if got := world.status(approvalId); got != ApprovalStatusPending {
				t.Fatalf("%s: before the unlock: status %s", test.name, got)
			}
		}
		put(testUnlockDecision(t, world.spend, request))

		want, wantRuns := ApprovalStatusPending, 0
		if test.runs {
			want, wantRuns = ApprovalStatusApproved, 1
		}
		if got := world.status(approvalId); got != want || world.inbox.waits() == test.runs {
			t.Errorf("%s: status %s, waits %t, want %s", test.name, got, world.inbox.waits(), want)
		}
		action := world.action(stored)
		err := world.gate.Authorize(t.Context(), action, nil)
		if world.effect.runCount != wantRuns || (err == nil) != test.runs {
			t.Errorf("%s: %v, the effect ran %d times, want %d", test.name, err, world.effect.runCount, wantRuns)
		}
		if !test.runs && world.pendingRequest(err).ApprovalId() != approvalId {
			t.Errorf("%s: another request was filed", test.name)
		}
		if admitted := approvalUnlockAdmitted(world.states, stored, world.spend.laptop, world.spend.member, world.clock.Now()); (admitted == nil) != test.runs {
			t.Errorf("%s: the computer offers its unlock: %v", test.name, admitted)
		}
	}
}
