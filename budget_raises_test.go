//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A raise the broker took lifts the device's own caps too, at once and after a restart, for its subject and period
// alone and until the period ends. The device once held an agent to $5 a day whatever its person approved.
func TestBudgetRaiseLiftsTheDevicesOwnCap(t *testing.T) {
	sidecar, instance, _ := newIdentityTestSidecar(t)
	now := sidecar.clock.Now()
	agentId, otherId, device := NewId(), NewId(), sidecar.Identity().SidecarId
	raised := func(subjectId Id, period ComputeBudgetPeriod, amount uint64, deviceOnly bool) *protocol.ComputeBudgetRaiseAnswer {
		return &protocol.ComputeBudgetRaiseAnswer{
			ApprovalId: NewId().Bytes(), SubjectId: subjectId.Bytes(), Period: uint32(period), Amount: amount,
			ExpireMs: now.AddDate(0, 2, 0).UnixMilli(), DeviceOnly: deviceOnly,
		}
	}
	// a use that finished before this process read the ledger
	ledger, err := sidecar.ApprovalLedger()
	if err != nil {
		t.Fatal(err)
	}
	approvalId := NewId()
	action := testBudgetRaiseStored(t, agentId, approvalComputeBudgetPeriodDay, testBudgetUsd(10))
	actionId, payload := action.ActionId(approvalId), action.PayloadSha256()
	effectKey := ApprovalEffectKey(approvalId, actionId)
	reference, err := proto.Marshal(raised(agentId, ComputeBudgetPeriodDay, testBudgetUsd(10), false))
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []ApprovalLedgerRowBody{
		&ApprovalReserve{ActionId: actionId[:], PayloadSha256: payload[:], EffectKey: effectKey[:], ReservedMillis: now.UnixMilli(), Canonical: action.Bytes},
		&ApprovalOutcome{ActionId: actionId[:], State: ApprovalOutcomeDone, EffectRef: reference, Millis: now.UnixMilli()},
	} {
		if err := ledger.appendRow(approvalId, row); err != nil {
			t.Fatal(err)
		}
	}
	caps := func(subject *Sidecar, agent *Id, at time.Time) map[string]uint64 {
		t.Helper()
		budgets, err := sidecarComputeComponent[sidecarBudgets](subject, budgetComponentName)
		if err != nil {
			t.Fatal(err)
		}
		call := &ComputeBudgetCall{SidecarId: device, MemberId: NewId(), AgentId: agent, Raises: budgets.raisesOf(subject.currentIdentity())}
		shown := map[string]uint64{}
		for _, budget := range ComputeBudgetsFor(call, nil, at) {
			shown[budget.Name+" "+budget.Period.String()] = budget.CapNanoUsd
		}
		return shown
	}
	if got := caps(sidecar, &agentId, now); got["agent day"] != testBudgetUsd(10) || got["agent month"] != testBudgetUsd(50) || got["ceiling day"] != testBudgetUsd(50) {
		t.Fatalf("after the stored raise: %v", got)
	}
	if got := caps(sidecar, &otherId, now); got["agent day"] != testBudgetUsd(5) {
		t.Fatalf("the raise lifted another agent: %v", got)
	}
	tomorrow := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day()+1, 0, 0, 0, 0, time.UTC)
	if got := caps(sidecar, &agentId, tomorrow); got["agent day"] != testBudgetUsd(5) {
		t.Fatalf("the day's raise outlived its day: %v", got)
	}

	// raises that finish now: the device's own, and a run's, which the ledger does not hold
	sidecar.noteComputeBudgetRaise(raised(device, ComputeBudgetPeriodDay, testBudgetUsd(80), false))
	sidecar.noteComputeBudgetRaise(raised(otherId, ComputeBudgetPeriodDay, testBudgetUsd(90), true))
	if got := caps(sidecar, &agentId, now); got["agent day"] != testBudgetUsd(10) || got["ceiling day"] != testBudgetUsd(80) {
		t.Fatalf("after the device's raise: %v", got)
	}
	if got := caps(sidecar, &otherId, now); got["agent day"] != testBudgetUsd(5) {
		t.Fatalf("a device-only raise lifted the ledger: %v", got)
	}

	// the same store under a new process
	restarted := newSidecarBase(nil, cheapKeychainSettings())
	if !restarted.applyTransition(sidecarTransition{to: SidecarStateUnenrolled}) {
		t.Fatal("no move to unenrolled")
	}
	if err := restarted.adoptIdentity(instance.secrets(sidecar.Identity().NetworkId, sidecarCoreSecretsNamespace)); err != nil {
		t.Fatal(err)
	}
	if got := caps(restarted, &agentId, now); got["agent day"] != testBudgetUsd(10) {
		t.Fatalf("a restart dropped the raise: %v", got)
	}
}
