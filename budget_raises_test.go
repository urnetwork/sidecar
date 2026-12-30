//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A budget's raise on the device whose caps it lifts (budget_raises.go).

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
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
	// the broker's answer names the approval it raised on
	answer.ApprovalId = approvalId.Bytes()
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

// The broker's answer to a raise of subjectId's budget it took at at.
func testBudgetRaiseAnswer(subjectId Id, period ComputeBudgetPeriod, amount uint64, at time.Time) *protocol.ComputeBudgetRaiseAnswer {
	return &protocol.ComputeBudgetRaiseAnswer{ApprovalId: NewId().Bytes(), SubjectId: subjectId.Bytes(), Period: uint32(period),
		Amount: amount, ExpireMs: at.AddDate(0, 2, 0).UnixMilli(), CreateMs: at.UnixMilli()}
}

// An agent's own budget for a day follows its person's raise, whichever way it was asked: by the agent's own id alone,
// never by the id of the agent that asked for a subagent, whose raise is its own.
func TestBudgetRaiseLiftsTheAgentsOwnDay(t *testing.T) {
	sidecar, instance, _ := newIdentityTestSidecar(t)
	testStartBudgets(t, sidecar, instance, sidecar.Identity().NetworkId)
	harness := &Harness{settings: DefaultHarnessSettings(), clock: sidecar.clock, runBudgets: &sidecarRunBudgets{sidecar: sidecar}}
	asker := NewId()
	agent := func(spec *HarnessAgentSpec) *harnessAgent {
		agentId := NewId()
		spec.Budget = &HarnessBudget{Id: NewId(), DayNanoUsd: testBudgetUsd(1)}
		return &harnessAgent{harness: harness, id: agentId, spec: spec, run: &HarnessRun{runId: NewId(), agentId: agentId, billingAgentId: spec.BillingAgentId}}
	}
	raised, other, subagent := agent(&HarnessAgentSpec{}), agent(&HarnessAgentSpec{}), agent(&HarnessAgentSpec{BillingAgentId: &asker})
	for _, subjectId := range []Id{raised.id, asker} {
		sidecar.noteComputeBudgetRaise(testBudgetRaiseAnswer(subjectId, ComputeBudgetPeriodDay, testBudgetUsd(3), sidecar.clock.Now()))
	}
	for _, c := range []struct {
		agent *harnessAgent
		want  uint64
	}{{agent: raised, want: testBudgetUsd(3)}, {agent: other, want: testBudgetUsd(1)}, {agent: subagent, want: testBudgetUsd(1)}} {
		if got := c.agent.periodBudgetCap(ComputeBudgetPeriodDay); got != c.want {
			t.Fatalf("the day's cap is %d, want %d", got, c.want)
		}
		if got := c.agent.periodBudgetCap(ComputeBudgetPeriodMonth); got != 0 {
			t.Fatalf("an agent with no month's budget is held to %d", got)
		}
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

// A compute client's host whose raises go through a real approval gate.
type testRaiseGateHost struct {
	*testComputeHost
	world *testApprovalWorld
}

// See SidecarGate.
func (self *testRaiseGateHost) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	return self.world.gate.Authorize(ctx, action, decision)
}

// See computeBudgetRaiseFiler.
func (self *testRaiseGateHost) filedBudgetRaises(args *ComputeBudgetRaiseArgs) []*StoredCanonicalAction {
	return self.world.gate.filedBudgetRaises(args)
}

// The broker's half of kind 21: each use's raise once, its answer kept by the use's key.
type testRaiseBroker struct {
	clock      Clock
	keyAnswers map[string][]byte
	// what a use answers in place of a raise, and what one answers whose raise is taken and whose answer is lost
	refusal error
	lost    error
	// why the broker can't be asked what came of a use, nil while it can
	away error
}

// Kind 21's effect for one stored action.
type testRaiseEffect struct {
	broker *testRaiseBroker
	action *StoredCanonicalAction
}

// See SidecarEffect.
func (self *testRaiseEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	if self.broker.refusal != nil {
		return nil, self.broker.refusal
	}
	reference, ok := self.broker.keyAnswers[string(effectKey)]
	if !ok {
		budget := self.action.Action.GetBudget()
		var err error
		reference, err = proto.Marshal(&protocol.ComputeBudgetRaiseAnswer{
			SubjectId: budget.GetAgentId(), Period: budget.GetPeriod(), Amount: budget.GetAmount(),
			CreateMs: self.broker.clock.Now().UnixMilli(), DeviceOnly: len(budget.GetAgentId()) == 0,
		})
		if err != nil {
			return nil, err
		}
		self.broker.keyAnswers[string(effectKey)] = reference
	}
	if self.broker.lost != nil {
		return nil, self.broker.lost
	}
	return reference, nil
}

// Kind 21's lookup: the use's answer where the broker took it, which alone it can prove.
func (self *testRaiseBroker) lookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	if self.away != nil {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain, Err: self.away}, nil
	}
	if reference, ok := self.keyAnswers[string(effectKey)]; ok {
		return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: reference}, nil
	}
	return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
}

// A person's raises through a real gate to a broker that counts them.
type testRaiseWorld struct {
	*testApprovalWorld
	client *ComputeClient
	broker *testRaiseBroker
}

// A broker behind the approval world, asked for a raise of the budget.
func newTestRaiseWorld(t *testing.T) *testRaiseWorld {
	t.Helper()
	approvals := newTestApprovalWorld(t)
	broker := &testRaiseBroker{clock: approvals.clock, keyAnswers: map[string][]byte{}}
	approvals.lookups[SidecarActionComputeBudgetRaise] = broker.lookup
	registered := computeBudgetRaiseEffectSource
	t.Cleanup(func() { computeBudgetRaiseEffectSource = registered })
	computeBudgetRaiseEffectSource = func(client *ComputeClient, action *StoredCanonicalAction) SidecarEffect {
		return &testRaiseEffect{broker: broker, action: action}
	}
	host := &testRaiseGateHost{testComputeHost: newTestComputeHost(t, testComputeApi(nil)), world: approvals}
	client, err := NewComputeClient(&ComputeClientArgs{Host: host, Clock: approvals.clock, manual: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return &testRaiseWorld{testApprovalWorld: approvals, client: client, broker: broker}
}

// Asks for args, a person's own ask marked as theirs, as the daemon and the apps mark it.
func (self *testRaiseWorld) raise(args *ComputeBudgetRaiseArgs) (*ComputeBudgetRaiseResult, error) {
	ctx := self.t.Context()
	if args.RunId == nil && args.RunAgentId == nil {
		ctx = WithPersonStart(ctx, SidecarActionComputeBudgetRaise)
	}
	return self.client.RaiseBudget(ctx, args)
}

// Asks for args, which must wait for a person, and answers the approval it waits on.
func (self *testRaiseWorld) pending(args *ComputeBudgetRaiseArgs) Id {
	self.t.Helper()
	result, err := self.raise(args)
	if err != nil || result.Outcome != ComputeBudgetRaisePending || result.ApprovalId == nil {
		self.t.Fatalf("not pending: %+v, %v", result, err)
	}
	return *result.ApprovalId
}

// The person's yes or no to approvalId, which the device then holds.
func (self *testRaiseWorld) decide(approvalId Id, approve bool) {
	self.t.Helper()
	request, err := ParseStoredApprovalRequest(self.state(approvalId).Request)
	if err != nil {
		self.t.Fatal(err)
	}
	decision := self.approve(request)
	if !approve {
		decision = self.decision(request, self.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, 0)
	}
	self.log.putDecision(approvalId, decision)
	if err := self.inbox.Poll(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
}

// Asks for args, which must be done, the broker having taken raises in all.
func (self *testRaiseWorld) done(args *ComputeBudgetRaiseArgs, raises int) {
	self.t.Helper()
	result, err := self.raise(args)
	if err != nil || result.Outcome != ComputeBudgetRaiseDone || len(self.broker.keyAnswers) != raises {
		self.t.Fatalf("not done after %d raises, of which the broker took %d: %+v, %v", raises, len(self.broker.keyAnswers), result, err)
	}
}

// Asks for args, which must be refused with want.
func (self *testRaiseWorld) refused(args *ComputeBudgetRaiseArgs, want error) {
	self.t.Helper()
	if result, err := self.raise(args); result != nil || !errors.Is(err, want) {
		self.t.Fatalf("%+v, %v, want %v", result, err, want)
	}
}

// Asks for args, whose approved use nothing answered: nobody knows whether it raised the budget.
func (self *testRaiseWorld) uncertain(args *ComputeBudgetRaiseArgs) {
	self.t.Helper()
	if result, err := self.raise(args); err != nil || result.Outcome != ComputeBudgetRaiseUncertain {
		self.t.Fatalf("%+v, %v, want uncertain", result, err)
	}
}

// Moves the clock to a second into the next UTC day.
func (self *testRaiseWorld) tomorrow() {
	now := self.clock.Now().UTC()
	self.clock.advance(time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 1, 0, time.UTC).Sub(now))
}

// An agent's day raise from $5 to $20, asked by the person.
func testDayRaise() *ComputeBudgetRaiseArgs {
	agentId := NewId()
	return &ComputeBudgetRaiseArgs{AgentId: &agentId, Period: "day", AmountNanoUsd: 20_000_000_000, CurrentNanoUsd: 5_000_000_000}
}

// The same day raise asked on another day is another raise, which its person decides. It once answered done from the
// first day's use, with nobody asked and nothing raised.
func TestBudgetRaiseAskedTheNextDayIsANewOne(t *testing.T) {
	world := newTestRaiseWorld(t)
	args := testDayRaise()
	first := world.pending(args)
	if again := world.pending(args); again != first {
		t.Fatalf("a second ask filed %s beside %s", again, first)
	}
	world.decide(first, true)
	world.done(args, 1)
	// a retry the same day, its first answer lost, say
	world.clock.advance(time.Second)
	world.done(args, 1)

	world.tomorrow()
	second := world.pending(args)
	if second == first {
		t.Fatal("the next day's raise waits on the first day's approval")
	}
	// a caller that still asks about the first day's hears that it raises nothing now
	named := *args
	named.ApprovalId = &first
	world.refused(&named, ErrComputeBudgetRaiseNotDone)
	world.decide(second, true)
	world.done(args, 2)
}

// A person who denied a raise may ask for it again, while whoever waits on the denied one hears the denial, and a run's
// or an agent's ask stays denied.
func TestBudgetRaiseAskedAfterADenial(t *testing.T) {
	world := newTestRaiseWorld(t)
	args := testDayRaise()
	first := world.pending(args)
	world.decide(first, false)
	named := *args
	named.ApprovalId = &first
	world.refused(&named, ErrApprovalDenied)
	again := world.pending(args)
	if again == first {
		t.Fatal("a new ask waits on the denied approval")
	}
	// approved, it raises that day's budget; the next day's is a new one, though the denied request is not over yet
	world.decide(again, true)
	world.done(args, 1)
	world.tomorrow()
	if next := world.pending(args); next == first || next == again {
		t.Fatalf("the next day's raise waits on %s", next)
	}
	raises := len(world.broker.keyAnswers)

	asked := testDayRaise()
	asked.RunId, asked.RunAgentId = &world.runId, &world.agentId
	world.decide(world.pending(asked), false)
	world.refused(asked, ErrApprovalDenied)

	// an approval that is another raise's, or none, answers nothing and files nothing
	filed := world.log.filedCount()
	other := testDayRaise()
	other.ApprovalId = &first
	world.refused(other, ErrComputeBudgetRaiseInvalid)
	if count := world.log.filedCount(); count != filed || len(world.broker.keyAnswers) != raises {
		t.Fatalf("%d requests filed after %d, %d raises", count, filed, len(world.broker.keyAnswers))
	}
}

// A raise the broker refused can be asked for again once the broker takes it.
func TestBudgetRaiseAskedAfterItCameToNothing(t *testing.T) {
	world := newTestRaiseWorld(t)
	args := testDayRaise()
	first := world.pending(args)
	world.decide(first, true)
	world.broker.refusal = ErrSidecarEffectNotDone
	world.refused(args, ErrComputeBudgetRaiseNotDone)
	world.broker.refusal = nil
	second := world.pending(args)
	if second == first {
		t.Fatal("a new ask waits on the approval already spent")
	}
	world.decide(second, true)
	world.done(args, 1)
}

// A raise whose answer was lost is finished by the next ask: done while its day lasts, and once that has ended, no raise
// of the new day, which the ask after it asks the person for.
func TestBudgetRaiseWhoseAnswerWasLost(t *testing.T) {
	world := newTestRaiseWorld(t)
	for _, nextDay := range []bool{false, true} {
		world.broker.keyAnswers = map[string][]byte{}
		args := testDayRaise()
		first := world.pending(args)
		world.decide(first, true)
		world.broker.lost = errors.New("connection lost")
		world.uncertain(args)
		world.broker.lost = nil
		if !nextDay {
			world.done(args, 1)
			continue
		}
		world.tomorrow()
		world.refused(args, ErrComputeBudgetRaiseNotDone)
		if again := world.pending(args); again == first || len(world.broker.keyAnswers) != 1 {
			t.Fatalf("the new day waits on %s after %d raises", again, len(world.broker.keyAnswers))
		}
	}
}

// An approval that can no longer be spent holds no raise back. A use whose answer never came is done if the broker took it
// after all, and the person is asked anew if it did not, or if the approval was not spent in time. A grant's raise that
// met an unreachable broker once stayed refused for the month the approval's file is kept.
func TestBudgetRaiseAskedAfterItsApprovalRanOut(t *testing.T) {
	for label, c := range map[string]struct {
		// how the one use before the expiry ends; none is made where both are nil
		refusal error
		lost    error
		after   time.Duration
	}{
		"a use never taken":     {refusal: errors.New("unreachable"), after: 25 * time.Hour},
		"a use's answer lost":   {lost: errors.New("connection lost"), after: 25 * time.Hour},
		"an approval not spent": {after: 24*time.Hour - time.Second},
	} {
		world := newTestRaiseWorld(t)
		grantId := NewId()
		args := &ComputeBudgetRaiseArgs{GrantId: &grantId, Period: "month", AmountNanoUsd: 90_000_000_000, CurrentNanoUsd: 50_000_000_000}
		first := world.pending(args)
		world.decide(first, true)
		if c.refusal != nil || c.lost != nil {
			world.broker.refusal, world.broker.lost = c.refusal, c.lost
			world.uncertain(args)
			world.broker.refusal, world.broker.lost = nil, nil
		}
		world.clock.advance(c.after)
		if c.lost != nil {
			world.done(args, 1)
			continue
		}
		// a caller that still asks about the first approval hears what became of it
		named := *args
		named.ApprovalId = &first
		world.refused(&named, ErrApprovalExpired)
		second := world.pending(args)
		if again := world.pending(args); second == first || again != second {
			t.Fatalf("%s: asked on %s, then on %s, after %s", label, second, again, first)
		}
		world.decide(second, true)
		world.done(args, 1)
	}
}

// A broker that is still away once the approval's time is over keeps nobody from asking anew, though it may have taken the
// raise. Whoever waits on the first approval hears that it was done as soon as the broker answers.
func TestBudgetRaiseAskedAnewWhileTheBrokerIsAway(t *testing.T) {
	world := newTestRaiseWorld(t)
	grantId := NewId()
	args := &ComputeBudgetRaiseArgs{GrantId: &grantId, Period: "month", AmountNanoUsd: 90_000_000_000, CurrentNanoUsd: 50_000_000_000}
	first := world.pending(args)
	world.decide(first, true)
	world.broker.lost = errors.New("connection lost")
	world.uncertain(args)
	world.broker.lost, world.broker.away = nil, errors.New("unreachable")
	world.clock.advance(25 * time.Hour)
	named := *args
	named.ApprovalId = &first
	world.refused(&named, ErrApprovalExpired)
	second := world.pending(args)
	if again := world.pending(args); second == first || again != second {
		t.Fatalf("asked on %s, then on %s, after %s", second, again, first)
	}
	world.broker.away = nil
	world.done(&named, 1)
}

// A grant's raise that names no agent, as each did before QD-1436, keeps its amount, so asking again months later asks
// nobody.
func TestBudgetRaiseOfAGrantStands(t *testing.T) {
	world := newTestRaiseWorld(t)
	grantId := NewId()
	args := &ComputeBudgetRaiseArgs{GrantId: &grantId, Period: "month", AmountNanoUsd: 90_000_000_000, CurrentNanoUsd: 50_000_000_000}
	world.decide(world.pending(args), true)
	world.done(args, 1)
	world.clock.advance(62 * 24 * time.Hour)
	world.done(args, 1)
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
