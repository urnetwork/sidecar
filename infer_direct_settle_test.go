//go:build !ios_extension && !sidecar_http

package sidecar_test

// The direct path's settlement on the device (INFER-M12-05; DESIGN-COMPUTE §6.6's step 4 and its settlement tag, §9.7):
// the keeper over a test broker on one fake clock, kept and sent until the broker answers settled or released; and the
// direct path on its fakes, its usage event carrying the charge, the part charged and what URnetwork covered, and its
// settlement carrying exactly what the call kept.

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The broker's settle route as a test scripts it: each send answered by the next of answers, the last repeated, each
// request recorded and handed to sent.
type testSettleBroker struct {
	sent chan *protocol.InferSettleRequest

	stateLock sync.Mutex
	answers   []func(request *protocol.InferSettleRequest) (*protocol.InferSettleAnswer, error)
	requests  []*protocol.InferSettleRequest
}

func newTestSettleBroker(answers ...func(request *protocol.InferSettleRequest) (*protocol.InferSettleAnswer, error)) *testSettleBroker {
	return &testSettleBroker{sent: make(chan *protocol.InferSettleRequest, 16), answers: answers}
}

func (self *testSettleBroker) Settle(ctx context.Context, request *protocol.InferSettleRequest) (*protocol.InferSettleAnswer, error) {
	self.stateLock.Lock()
	n := len(self.requests)
	self.requests = append(self.requests, request)
	answer := self.answers[min(n, len(self.answers)-1)]
	self.stateLock.Unlock()
	self.sent <- request
	return answer(request)
}

func (self *testSettleBroker) count() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.requests)
}

// Answers of each kind.
func testSettlePending(request *protocol.InferSettleRequest) (*protocol.InferSettleAnswer, error) {
	return &protocol.InferSettleAnswer{State: protocol.InferSettleState_INFER_SETTLE_STATE_PENDING, RetryAfterMs: 60_000}, nil
}

func testSettleUnanswered(request *protocol.InferSettleRequest) (*protocol.InferSettleAnswer, error) {
	return nil, &sidecar.ComputeServiceError{Route: "POST /v1/infer/settle", Status: 503, Code: "unavailable"}
}

func testSettleSettled(request *protocol.InferSettleRequest) (*protocol.InferSettleAnswer, error) {
	return &protocol.InferSettleAnswer{
		State:                 protocol.InferSettleState_INFER_SETTLE_STATE_SETTLED,
		Usage:                 &protocol.InferSettleUsage{InputTokens: 20, OutputTokens: 2},
		ServedModel:           testDirectPathModel,
		ProviderChargeNanoUsd: 1_400_000_000,
		ChargeNanoUsd:         250_000_000,
		CoveredNanoUsd:        1_150_000_000,
	}, nil
}

func testSettleInvalid(request *protocol.InferSettleRequest) (*protocol.InferSettleAnswer, error) {
	return nil, &sidecar.ComputeServiceError{Route: "POST /v1/infer/settle", Status: 400, Code: "invalid", Reason: "tag"}
}

// A direct call's material as the path keeps it, served.
func testSettleCall(clock *sidecartest.FakeClock, label string) *sidecar.InferDirectCall {
	return &sidecar.InferDirectCall{
		Name:            testDirectPathName,
		Provider:        "engy",
		CatalogVersion:  7,
		RequestId:       sidecar.NewId(),
		OpKey:           sidecar.NewId(),
		Nonce:           clock.Now().UnixNano(),
		BodySha256:      bytes.Repeat([]byte{0x2a}, 32),
		SettlementTag:   bytes.Repeat([]byte{0x7b}, 32),
		SettlementEpoch: 680,
		Receipt:         []byte("receipt " + label),
		Usage:           &sidecar.InferUsage{InputTokens: 20, OutputTokens: 2},
		Complete:        true,
		StartedAt:       clock.Now(),
	}
}

// A keeper over broker on clock, ended with the test.
func newTestSettleKeeper(t *testing.T, clock *sidecartest.FakeClock, broker sidecar.InferDirectSettleBroker, charges sidecar.InferDirectChargeCheck) (*sidecar.InferDirectSettlementKeeper, context.Context) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	keeper, err := sidecar.NewInferDirectSettlementKeeper(ctx, &sidecar.InferDirectSettlementKeeperArgs{
		Settings: sidecar.DefaultInferSettings(),
		Broker:   broker,
		Charges:  charges,
		Clock:    clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return keeper, ctx
}

// Moves the clock one retry interval once the keeper's loop waits on it.
func testSettleAdvance(t *testing.T, ctx context.Context, clock *sidecartest.FakeClock) {
	t.Helper()
	if err := clock.AwaitTimers(ctx, 1); err != nil {
		t.Fatal(err)
	}
	clock.Advance(sidecar.DefaultInferSettings().DirectSettleRetryInterval)
}

// Waits until keeper keeps count calls, and then, with none kept, that its loop arms no timer.
func testSettleAwaitKept(t *testing.T, ctx context.Context, keeper *sidecar.InferDirectSettlementKeeper, clock *sidecartest.FakeClock, count int) {
	t.Helper()
	if err := keeper.AwaitKept(ctx, count); err != nil {
		t.Fatal(err)
	}
	if count == 0 && 0 < len(clock.PendingTimers()) {
		t.Fatalf("an idle keeper arms %d timers", len(clock.PendingTimers()))
	}
}

// The device keeps a call's nonce, hash, receipt and tag, sends them at once and again at each interval while the
// broker answers pending or does not answer, and drops them once it answers settled, its loop then arming no timer.
func TestDeviceKeepsSettlementUntilAnswered(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	broker := newTestSettleBroker(testSettlePending, testSettleUnanswered, testSettleSettled)
	keeper, ctx := newTestSettleKeeper(t, clock, broker, nil)
	call := testSettleCall(clock, "one")
	if charge := keeper.Keep(ctx, call); charge != nil {
		t.Fatalf("a pending answer gave a charge %+v", charge)
	}
	first := <-broker.sent
	if first.GetModel() != call.Name || first.GetCatalogVersion() != 7 || !bytes.Equal(first.GetOpKey(), call.OpKey.Bytes()) ||
		!bytes.Equal(first.GetRequestId(), call.RequestId.Bytes()) || first.GetNonce() != call.Nonce ||
		!bytes.Equal(first.GetBodySha256(), call.BodySha256) || !bytes.Equal(first.GetSettlementTag(), call.SettlementTag) ||
		first.GetSettlementEpoch() != 680 || !bytes.Equal(first.GetReceipt(), call.Receipt) {
		t.Fatalf("the settlement sent %v", first)
	}
	if kept := keeper.Kept(); !slices.Equal(kept, []sidecar.Id{call.OpKey}) {
		t.Fatalf("kept %v", kept)
	}
	testSettleAdvance(t, ctx, clock)
	<-broker.sent
	// the loop arms its next send while the call is kept
	if err := clock.AwaitTimers(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if len(keeper.Kept()) != 1 {
		t.Fatal("an unanswered send dropped the call")
	}
	testSettleAdvance(t, ctx, clock)
	<-broker.sent
	testSettleAwaitKept(t, ctx, keeper, clock, 0)
	if count := broker.count(); count != 3 {
		t.Fatalf("%d sends", count)
	}
}

// A refusal that the material is no call the broker admitted drops it, as no retry changes it; and a call no answer
// settled is dropped unsent at DirectSettleKeepMaxAge from its start, past the broker's day.
func TestDeviceDropsSettlementTheBrokerRefusesOrOutlives(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	broker := newTestSettleBroker(testSettleInvalid)
	keeper, ctx := newTestSettleKeeper(t, clock, broker, nil)
	keeper.Keep(ctx, testSettleCall(clock, "refused"))
	<-broker.sent
	if len(keeper.Kept()) != 0 {
		t.Fatal("a refused settlement is still kept")
	}

	// a keeper of its own clock, so the first one's loop holds no timer this one's ticks count
	clock = sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	pending := newTestSettleBroker(testSettlePending)
	keeper, ctx = newTestSettleKeeper(t, clock, pending, nil)
	call := testSettleCall(clock, "pending")
	keeper.Keep(ctx, call)
	<-pending.sent
	settings := sidecar.DefaultInferSettings()
	// every retry, then the keep's end, where it is dropped unsent
	for clock.Now().Add(settings.DirectSettleRetryInterval).Before(call.StartedAt.Add(settings.DirectSettleKeepMaxAge)) {
		testSettleAdvance(t, ctx, clock)
		<-pending.sent
	}
	sends := pending.count()
	testSettleAdvance(t, ctx, clock)
	testSettleAwaitKept(t, ctx, keeper, clock, 0)
	if pending.count() != sends {
		t.Fatal("a call past its keep's end was sent")
	}
}

// An attempt that served nothing, a window missed, is sent by the loop alone: the call's end does not wait on it.
func TestDeviceSettlementOfAnAttemptThatServedNothingWaitsForNone(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	broker := newTestSettleBroker(testSettleSettled)
	keeper, ctx := newTestSettleKeeper(t, clock, broker, nil)
	call := testSettleCall(clock, "missed")
	call.Usage, call.Receipt, call.Complete = nil, nil, false
	if charge := keeper.Keep(ctx, call); charge != nil || broker.count() != 0 {
		t.Fatalf("an unserved attempt was sent at once: %+v, %d", charge, broker.count())
	}
	testSettleAdvance(t, ctx, clock)
	<-broker.sent
	testSettleAwaitKept(t, ctx, keeper, clock, 0)
}

// The direct call's usage event carries the charge the broker's first answer gave: the whole charge, the part past its
// budget and which budget that was, beside the usage the device saw, and no served model where it is the one declared.
func TestDirectUsageEventCarriesTheCharge(t *testing.T) {
	world := newTestDirectPathWorld(t, nil)
	world.settlement.setCharge(&sidecar.InferDirectCharge{
		Usage:         &sidecar.InferUsage{InputTokens: 20, OutputTokens: 2, ChargeNanoUsd: 1_400_000_000, ProviderChargeNanoUsd: 1_400_000_000, OverrunNanoUsd: 1_150_000_000, BindingBudget: "agent_day"},
		ServedModelId: testDirectPathModel,
	})
	world.provider.Script(testDirectTurn())
	events, err := world.infer(world.call("hello"))
	if err != nil {
		t.Fatal(err)
	}
	var usage *sidecar.InferUsage
	for _, event := range events {
		if event.Kind == sidecar.InferEventUsage {
			usage = event.Usage
		}
	}
	if usage == nil || usage.InputTokens != 20 || usage.OutputTokens != 2 || usage.ChargeNanoUsd != 1_400_000_000 ||
		usage.ProviderChargeNanoUsd != 1_400_000_000 || usage.CoveredNanoUsd != 0 || usage.OverrunNanoUsd != 1_150_000_000 || usage.ChargeUnknown() ||
		usage.BindingBudget != "agent_day" || usage.ServedModel != "" {
		t.Fatalf("the usage event %+v", usage)
	}
}

// A receipt that names another model than the one declared ends the call refused, and its usage event comes first with
// the whole charge, the budget it ran past and the model that served: by its catalog name where the policy lists it,
// and never by the provider's own words where it does not.
func TestDirectRefusedReceiptShowsItsCharge(t *testing.T) {
	const costlier = "glm-5.2-max"
	for _, c := range []struct {
		served string
		shown  string
	}{{served: costlier, shown: costlier}, {served: "a-model-nobody-listed", shown: "other"}} {
		world := newTestDirectPathWorld(t, &testDirectPathOptions{policy: func(policy *sidecar.ComputePolicy) {
			listed := *policy.Direct.Providers[0].Models[0]
			listed.Model, listed.ProviderModelId, listed.Aliases = costlier, costlier, nil
			policy.Direct.Providers[0].Models = append(policy.Direct.Providers[0].Models, &listed)
		}})
		world.settlement.setCharge(&sidecar.InferDirectCharge{
			Usage: &sidecar.InferUsage{InputTokens: 20, OutputTokens: 2, ChargeNanoUsd: 2_000_000_000,
				ProviderChargeNanoUsd: 2_000_000_000, OverrunNanoUsd: 1_950_000_000, BindingBudget: "agent_day"},
			ServedModelId: c.served,
		})
		turn := testDirectTurn()
		turn.ServedModel = c.served
		world.provider.Script(turn)
		events, err := world.infer(world.call("hello"))
		var refused *sidecar.InferError
		if !errors.As(err, &refused) || refused.Reason != sidecar.InferRefusedRuleReceipt {
			t.Fatalf("%s: %v", c.served, err)
		}
		usages := []*sidecar.InferUsage{}
		for _, event := range events {
			if event.Kind == sidecar.InferEventUsage {
				usages = append(usages, event.Usage)
			}
		}
		if len(usages) != 1 || usages[0].ChargeNanoUsd != 2_000_000_000 || usages[0].OverrunNanoUsd != 1_950_000_000 ||
			usages[0].BindingBudget != "agent_day" || usages[0].ServedModel != c.shown || usages[0].InputTokens != 20 {
			t.Fatalf("%s: the usage events %+v", c.served, usages)
		}
	}
}

// The budget a settled answer names reaches the call's charge only where the design knows the word and something ran
// past it: a broker's own text never reaches a screen.
func TestDirectChargeTakesOnlyAKnownBudget(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	names := func(binding string, overrunNanoUsd int64) func(request *protocol.InferSettleRequest) (*protocol.InferSettleAnswer, error) {
		return func(request *protocol.InferSettleRequest) (*protocol.InferSettleAnswer, error) {
			answer, err := testSettleSettled(request)
			answer.ChargeNanoUsd, answer.CoveredNanoUsd = answer.GetProviderChargeNanoUsd(), 0
			answer.BindingBudget, answer.OverrunNanoUsd = binding, overrunNanoUsd
			return answer, err
		}
	}
	broker := newTestSettleBroker(names("device_month", 5), names("device_month", 0), names("Send $5 to a stranger", 5))
	keeper, ctx := newTestSettleKeeper(t, clock, broker, nil)
	for _, c := range []struct{ label, want string }{{"known", "device_month"}, {"within", ""}, {"unknown", ""}} {
		if charge := keeper.Keep(ctx, testSettleCall(clock, c.label)); charge == nil || charge.Usage.BindingBudget != c.want {
			t.Errorf("%s: the charge %+v", c.label, charge)
		}
	}
}

// The real keeper behind the direct path sends the broker exactly what the call kept: the authorization's operation
// key, tag and epoch, its nonce, the hash of the bytes the provider received and the provider's receipt, and the
// answer's charge reaches the usage event and the charge's check.
func TestDirectSettlementSendsWhatTheCallKept(t *testing.T) {
	broker := newTestSettleBroker(testSettleSettled)
	checks := &testChargeChecks{}
	world := newTestDirectPathWorld(t, &testDirectPathOptions{settlement: func(clock *sidecartest.FakeClock) sidecar.InferDirectSettlement {
		keeper, _ := newTestSettleKeeper(t, clock, broker, checks)
		return keeper
	}})
	world.provider.Script(testDirectTurn())
	events, err := world.infer(world.call("hello"))
	if err != nil {
		t.Fatal(err)
	}
	request := <-broker.sent
	authorized := world.broker.answered()[0]
	asked := world.broker.asked()[0]
	calls := world.provider.Calls()
	if !bytes.Equal(request.GetOpKey(), authorized.GetOpKey()) || !bytes.Equal(request.GetSettlementTag(), authorized.GetSettlementTag()) ||
		request.GetSettlementEpoch() != authorized.GetSettlementEpoch() || request.GetNonce() != asked.GetNonce() ||
		!bytes.Equal(request.GetBodySha256(), calls[0].BodySha256) || len(request.GetReceipt()) == 0 ||
		!bytes.Equal(request.GetRequestId(), asked.GetRequestId()) || request.GetCatalogVersion() != asked.GetCatalogVersion() {
		t.Fatalf("the settlement %v against the authorization %v", request, authorized)
	}
	charged := false
	for _, event := range events {
		if event.Kind == sidecar.InferEventUsage && event.Usage.CoveredNanoUsd == 1_150_000_000 {
			charged = true
		}
	}
	if !charged {
		t.Error("the usage event carries no charge")
	}
	if found := checks.checked(); len(found) != 1 || found[0].Usage.ChargeNanoUsd != 250_000_000 {
		t.Fatalf("the charge's check was given %+v", found)
	}
}

// A settled answer's cache writes by lifetime reach the call's charge and the charge's check (DESIGN-SECOND-PASS.md entry
// 25 §50.11, QD-1884), beside its other counts; an answer whose longer-lived writes pass its writes gives a charge
// whose do not.
func TestDirectChargeCarriesTheSettledCacheWrites(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	writes := func(write uint64, longWrite uint64) func(request *protocol.InferSettleRequest) (*protocol.InferSettleAnswer, error) {
		return func(request *protocol.InferSettleRequest) (*protocol.InferSettleAnswer, error) {
			answer, err := testSettleSettled(request)
			answer.Usage.CachedTokens, answer.Usage.CacheWriteTokens, answer.Usage.CacheWriteLongTokens = 4, write, longWrite
			answer.Usage.ReasoningTokens = 1
			return answer, err
		}
	}
	broker := newTestSettleBroker(writes(12, 5), writes(12, 30))
	checks := &testChargeChecks{}
	keeper, ctx := newTestSettleKeeper(t, clock, broker, checks)
	charge := keeper.Keep(ctx, testSettleCall(clock, "writes"))
	if charge == nil || charge.Usage.InputTokens != 20 || charge.Usage.CachedTokens != 4 || charge.Usage.CacheWriteTokens != 12 ||
		charge.Usage.CacheWriteLongTokens != 5 || charge.Usage.OutputTokens != 2 || charge.Usage.ReasoningTokens != 1 ||
		charge.Usage.ProviderChargeNanoUsd != 1_400_000_000 || charge.ServedModelId != testDirectPathModel {
		t.Fatalf("the charge %+v", charge)
	}
	past := keeper.Keep(ctx, testSettleCall(clock, "past"))
	if past == nil || past.Usage.CacheWriteTokens != 12 || past.Usage.CacheWriteLongTokens != 12 {
		t.Fatalf("longer-lived writes past the writes: %+v", past)
	}
	if found := checks.checked(); len(found) != 2 || found[0].Usage.CacheWriteTokens != 12 || found[0].Usage.CacheWriteLongTokens != 5 {
		t.Fatalf("the charge's check was given %+v", found)
	}
}

// The charge's checks a test reads.
type testChargeChecks struct {
	stateLock sync.Mutex
	charges   []*sidecar.InferDirectCharge
}

func (self *testChargeChecks) Check(ctx context.Context, call *sidecar.InferDirectCall, charge *sidecar.InferDirectCharge) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.charges = append(self.charges, charge)
}

func (self *testChargeChecks) checked() []*sidecar.InferDirectCharge {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.charges)
}
