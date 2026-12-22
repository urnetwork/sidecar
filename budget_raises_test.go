//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"maps"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Starts subject's budgets alone, over instance's store of the network.
func testStartBudgets(t *testing.T, subject *Sidecar, instance *SidecarInstance, networkId Id) {
	t.Helper()
	index := slices.IndexFunc(sidecarComputeRegistrations, func(registration *sidecarComputeRegistration) bool {
		return registration.name == budgetComponentName
	})
	subject.ctx, subject.instance, subject.networkId = t.Context(), instance, &networkId
	subject.compute.Store(newSidecarComputeComponents(subject, sidecarComputeRegistrations[index:index+1]))
}

// The same store under a new process, its budgets started.
func testRestartBudgets(t *testing.T, instance *SidecarInstance, networkId Id) *Sidecar {
	t.Helper()
	restarted := newSidecarBase(nil, cheapKeychainSettings())
	testStartBudgets(t, restarted, instance, networkId)
	if !restarted.applyTransition(sidecarTransition{to: SidecarStateUnenrolled}) {
		t.Fatal("no move to unenrolled")
	}
	if err := restarted.adoptIdentity(instance.secrets(networkId, sidecarCoreSecretsNamespace)); err != nil {
		t.Fatal(err)
	}
	return restarted
}

// Keeps in subject's approval ledger a use of agentId's day raise that finished at at with answer.
func testStoreBudgetRaise(t *testing.T, subject *Sidecar, agentId Id, answer *protocol.ComputeBudgetRaiseAnswer, at time.Time) {
	t.Helper()
	ledger, err := subject.ApprovalLedger()
	if err != nil {
		t.Fatal(err)
	}
	approvalId := NewId()
	action := testBudgetRaiseStored(t, agentId, approvalComputeBudgetPeriodDay, answer.GetAmount())
	actionId, payload := action.ActionId(approvalId), action.PayloadSha256()
	effectKey := ApprovalEffectKey(approvalId, actionId)
	reference, err := proto.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []ApprovalLedgerRowBody{
		&ApprovalReserve{ActionId: actionId[:], PayloadSha256: payload[:], EffectKey: effectKey[:], ReservedMillis: at.UnixMilli(), Canonical: action.Bytes},
		&ApprovalOutcome{ActionId: actionId[:], State: ApprovalOutcomeDone, EffectRef: reference, Millis: at.UnixMilli()},
	} {
		if err := ledger.appendRow(approvalId, row); err != nil {
			t.Fatal(err)
		}
	}
}

// The caps subject's device holds agentId's calls to at at, by budget and period.
func testBudgetCaps(t *testing.T, subject *Sidecar, agentId Id, at time.Time) map[string]uint64 {
	t.Helper()
	budgets, err := sidecarComputeComponent[sidecarBudgets](subject, budgetComponentName)
	if err != nil {
		t.Fatal(err)
	}
	identity := subject.currentIdentity()
	call := &ComputeBudgetCall{SidecarId: identity.SidecarId, MemberId: NewId(), AgentId: &agentId, Raises: budgets.raisesOf(identity)}
	shown := map[string]uint64{}
	for _, budget := range ComputeBudgetsFor(call, nil, at) {
		shown[budget.Name+" "+budget.Period.String()] = budget.CapNanoUsd
	}
	return shown
}

// A raise the broker took lifts the device's own caps too, at once and after a restart, for its subject and period
// alone and until the period ends. The device once held an agent to $5 a day whatever its person approved.
func TestBudgetRaiseLiftsTheDevicesOwnCap(t *testing.T) {
	sidecar, instance, _ := newIdentityTestSidecar(t)
	networkId := sidecar.Identity().NetworkId
	testStartBudgets(t, sidecar, instance, networkId)
	now := sidecar.clock.Now()
	agentId, otherId, device := NewId(), NewId(), sidecar.Identity().SidecarId
	raised := func(subjectId Id, period ComputeBudgetPeriod, amount uint64, deviceOnly bool) *protocol.ComputeBudgetRaiseAnswer {
		return &protocol.ComputeBudgetRaiseAnswer{
			ApprovalId: NewId().Bytes(), SubjectId: subjectId.Bytes(), Period: uint32(period), Amount: amount,
			ExpireMs: now.AddDate(0, 2, 0).UnixMilli(), DeviceOnly: deviceOnly,
		}
	}
	// a use that finished before this process read the ledger
	testStoreBudgetRaise(t, sidecar, agentId, raised(agentId, ComputeBudgetPeriodDay, testBudgetUsd(10), false), now)
	if got := testBudgetCaps(t, sidecar, agentId, now); got["agent day"] != testBudgetUsd(10) || got["agent month"] != testBudgetUsd(50) || got["ceiling day"] != testBudgetUsd(50) {
		t.Fatalf("after the stored raise: %v", got)
	}
	if got := testBudgetCaps(t, sidecar, otherId, now); got["agent day"] != testBudgetUsd(5) {
		t.Fatalf("the raise lifted another agent: %v", got)
	}
	tomorrow := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day()+1, 0, 0, 0, 0, time.UTC)
	if got := testBudgetCaps(t, sidecar, agentId, tomorrow); got["agent day"] != testBudgetUsd(5) {
		t.Fatalf("the day's raise outlived its day: %v", got)
	}

	// raises that finish now: the device's own, and a run's, which the ledger does not hold
	sidecar.noteComputeBudgetRaise(raised(device, ComputeBudgetPeriodDay, testBudgetUsd(80), false))
	sidecar.noteComputeBudgetRaise(raised(otherId, ComputeBudgetPeriodDay, testBudgetUsd(90), true))
	if got := testBudgetCaps(t, sidecar, agentId, now); got["agent day"] != testBudgetUsd(10) || got["ceiling day"] != testBudgetUsd(80) {
		t.Fatalf("after the device's raise: %v", got)
	}
	if got := testBudgetCaps(t, sidecar, otherId, now); got["agent day"] != testBudgetUsd(5) {
		t.Fatalf("a device-only raise lifted the ledger: %v", got)
	}

	// the same store under a new process
	restarted := testRestartBudgets(t, instance, networkId)
	if got := testBudgetCaps(t, restarted, agentId, now); got["agent day"] != testBudgetUsd(10) {
		t.Fatalf("a restart dropped the raise: %v", got)
	}
}

// A raise the broker took just before midnight lifts the day it took it in, on the device as at the broker, whenever its
// answer comes: at once in the new day, or read by a new process from a use that finished then. The device once lifted
// the day the answer came in.
func TestBudgetRaiseEndsWithTheDayTheBrokerTookIt(t *testing.T) {
	sidecar, instance, _ := newIdentityTestSidecar(t)
	networkId := sidecar.Identity().NetworkId
	testStartBudgets(t, sidecar, instance, networkId)
	midnight := time.Date(2026, time.November, 9, 0, 0, 0, 0, time.UTC)
	agentId, laterId := NewId(), NewId()
	raised := func(subjectId Id) *protocol.ComputeBudgetRaiseAnswer {
		return &protocol.ComputeBudgetRaiseAnswer{
			ApprovalId: NewId().Bytes(), SubjectId: subjectId.Bytes(), Period: approvalComputeBudgetPeriodDay, Amount: testBudgetUsd(20),
			ExpireMs: midnight.Add(12 * time.Hour).UnixMilli(), CreateMs: midnight.Add(-2 * time.Second).UnixMilli(),
		}
	}
	before, after := midnight.Add(-time.Second), midnight.Add(5*time.Second)
	sidecar.clock = &recordTestClock{at: after}
	sidecar.noteComputeBudgetRaise(raised(agentId))
	if got := testBudgetCaps(t, sidecar, agentId, after); got["agent day"] != testBudgetUsd(5) {
		t.Errorf("the day after the raise's: %v", got)
	}
	testStoreBudgetRaise(t, sidecar, laterId, raised(laterId), after)
	restarted := testRestartBudgets(t, instance, networkId)
	if got := testBudgetCaps(t, restarted, laterId, after); got["agent day"] != testBudgetUsd(5) {
		t.Errorf("the day after the raise's, from the ledger: %v", got)
	}
	// the day it was taken in, it lifts
	if got := testBudgetCaps(t, restarted, laterId, before); got["agent day"] != testBudgetUsd(20) {
		t.Errorf("the raise's own day: %v", got)
	}
}

// The list counts an agent by the id its calls are charged to, and names it. It once listed the Harness's own id of a
// registered agent, with its whole day left whatever the agent had spent.
func TestComputeBudgetAgentsAreTheOnesCharged(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	registered, asker, ended := NewId(), NewId(), NewId()
	inbox := world.agent(t, &HarnessAgentSpec{Name: "inbox", BillingAgentId: &registered})
	plain := world.agent(t, &HarnessAgentSpec{Name: "plain"})
	world.agent(t, &HarnessAgentSpec{Name: "helper", Asker: &RunAsker{AgentId: &asker, Depth: 1}, BillingAgentId: &asker})
	now := world.clock.Now()
	raises := []*ComputeBudgetRaise{
		{Name: ComputeBudgetNameAgent, SubjectId: registered, NotAfter: now.Add(time.Hour)},
		{Name: ComputeBudgetNameAgent, SubjectId: NewId(), NotAfter: now},
	}
	ids, names := computeBudgetAgents([]Id{ended, registered}, programLocalAgentsOf(world.harness, NewId()), raises, now)
	want := []Id{registered, asker, ended, plain.Id()}
	slices.SortFunc(want, func(a, b Id) int { return a.Cmp(b) })
	if !slices.Equal(ids, want) || slices.Contains(ids, inbox.Id()) {
		t.Fatalf("agents %v, want %v", ids, want)
	}
	if !maps.Equal(names, map[Id]string{registered: "inbox", plain.Id(): "plain"}) {
		t.Fatalf("names %v", names)
	}
}
