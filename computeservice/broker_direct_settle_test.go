package computeservice

// compute_direct_settle and the settlement's rules (INFER-M12-05; DESIGN-COMPUTE §6.6's step 4 and its bullets, §9.7,
// §9.11, §14.5): the job over the settlement world's Redis, clock and ledger fake, its lookups in N2's three states on a
// fake clock, the pending set while the lookups fail, the mismatch and substitution rules, the receipt rule's share, and
// the charge's arithmetic.

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The process env compute_direct_settle runs in, over the fixture's Redis and clock: no database, no metrics.
type testSettleEnv struct {
	operator.Env
	world *testSettleWorld
}

func (self *testSettleEnv) Redis() (operator.Redis, error) {
	return self.world.fixture.redis, nil
}

func (self *testSettleEnv) Clock() (operator.Clock, error) {
	return self.world.fixture.clock, nil
}

func (self *testSettleEnv) Db() (operator.Db, error) {
	return nil, errors.New("a test env holds no database")
}

func (self *testSettleEnv) Metrics() (operator.Metrics, error) {
	return nil, errors.New("a test env holds no metrics")
}

// The job over the world.
func (self *testSettleWorld) job() *ComputeDirectSettleJob {
	self.t.Helper()
	return self.jobOver(&testSettleProviders{adapter: self.adapter})
}

// The job over the world, reaching its providers through providers.
func (self *testSettleWorld) jobOver(providers ComputeDirectSettleProviders) *ComputeDirectSettleJob {
	self.t.Helper()
	job, err := NewComputeDirectSettleJob(&ComputeDirectSettleJobArgs{
		Env:          &testSettleEnv{world: self},
		Providers:    providers,
		Hotkeys:      self.signer,
		Ledger:       self.ledger,
		catalogStore: self.catalog,
		Gamma: func(ctx context.Context, provider ComputeProviderId) (int64, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return testSettleGammaNanoUsd, self.gammaError
		},
		Suspend:  self.suspend,
		Settings: self.settings.Broker,
		Log:      self.logger,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return job
}

// Runs the job once.
func (self *testSettleWorld) run() {
	self.t.Helper()
	if err := self.job().Run(context.Background()); err != nil {
		self.t.Fatal(err)
	}
}

// Whether the pending set holds the call of nonce, and whether the in-flight index does.
func (self *testSettleWorld) where(nonce int64) (pending bool, inFlight bool) {
	self.t.Helper()
	flights := self.flights()
	_, pending, err := flights.pendingCall(context.Background(), nonce)
	if err != nil {
		self.t.Fatal(err)
	}
	_, inFlight, err = flights.call(context.Background(), nonce)
	if err != nil {
		self.t.Fatal(err)
	}
	return pending, inFlight
}

// Whether the ledger released opKey.
func (self *testSettleWorld) released(opKey []byte) bool {
	self.ledger.stateLock.Lock()
	defer self.ledger.stateLock.Unlock()
	id, _ := sidecar.IdFromBytes(opKey)
	return slices.Contains(self.ledger.released, id)
}

// A lookup's unknown keeps the hold until a minute past the provider's window, then releases it at no charge; in
// progress keeps it, asked at every run; finished settles it, all on the fake clock and no device's word.
func TestLookupUnknownReleasesAfterAMinute(t *testing.T) {
	world := newTestSettleWorld(t, nil)
	unknown, unknownAuthorized := world.admit(testComputeId("request-1"), `{"n":1}`, 1)
	running, runningAuthorized := world.admit(testComputeId("request-2"), `{"n":2}`, 1)
	finished, finishedAuthorized := world.admit(testComputeId("request-3"), `{"n":3}`, 1)
	world.adapter.answer(running.GetNonce(), &ComputeUsage{State: ComputeUsageInProgress, ModelId: testDirectModel})
	world.adapter.answer(finished.GetNonce(), &ComputeUsage{State: ComputeUsageFinished, ModelId: testDirectModel, InputTokens: 2000, OutputTokens: 1000})

	// inside the window nothing is asked: the provider may still take the body
	world.run()
	if 0 < len(world.adapter.asked()) {
		t.Fatalf("asked inside the window: %v", world.adapter.asked())
	}
	world.fixture.clock.Advance(world.settings.Broker.DirectProviderWindow)
	world.run()
	if !world.open(unknownAuthorized.GetOpKey()) || !world.open(runningAuthorized.GetOpKey()) {
		t.Fatal("a hold went before a minute past the window")
	}
	if settled, answer := world.settled(finishedAuthorized.GetOpKey()); settled == nil || answer.AmountNanoUsd != 2000*600+1000*2400 {
		t.Fatalf("the finished call settled %+v %+v", settled, answer)
	}
	if _, inFlight := world.where(finished.GetNonce()); inFlight {
		t.Error("a settled call stayed in flight")
	}
	releaseTime := time.Unix(0, unknown.GetNonce()).Add(world.settings.Broker.DirectProviderWindow + world.settings.Broker.DirectUnknownGrace)
	world.fixture.clock.Advance(releaseTime.Sub(world.fixture.clock.Now()) - time.Millisecond)
	world.run()
	if !world.open(unknownAuthorized.GetOpKey()) {
		t.Fatal("released before a minute past the window")
	}
	world.fixture.clock.Advance(time.Millisecond)
	world.run()
	if world.open(unknownAuthorized.GetOpKey()) || !world.released(unknownAuthorized.GetOpKey()) {
		t.Fatal("an unknown call was not released a minute past the window")
	}
	if settled, _ := world.settled(unknownAuthorized.GetOpKey()); settled != nil {
		t.Fatal("an unknown call was charged")
	}
	if !world.open(runningAuthorized.GetOpKey()) {
		t.Fatal("a call in progress was released")
	}
	asked := 0
	for _, lookup := range world.adapter.asked() {
		if lookup.nonce == strconv.FormatInt(running.GetNonce(), 10) {
			asked += 1
		}
	}
	if asked != 3 {
		t.Errorf("the call in progress was asked %d times in 3 runs", asked)
	}
	// it ends: the next run settles it
	world.adapter.answer(running.GetNonce(), &ComputeUsage{State: ComputeUsageFinished, ModelId: testDirectModel, InputTokens: 1, OutputTokens: 1})
	world.run()
	if settled, _ := world.settled(runningAuthorized.GetOpKey()); settled == nil {
		t.Fatal("the call that finished was not settled")
	}
	if _, released := world.where(unknown.GetNonce()); released {
		t.Error("a released call stayed in flight")
	}
}

// A lookup that fails leaves the call pending in {cmpp_<k_p>}, neither charged nor released, and the authorization
// signs the provider no new call; one still pending at its day's last run is released at no charge.
func TestFailingLookupKeepsPendingAndStopsSigning(t *testing.T) {
	world := newTestSettleWorld(t, nil)
	request, authorized := world.admit(testComputeId("request-1"), `{}`, 1)
	world.adapter.fail(true)
	world.fixture.clock.Advance(world.settings.Broker.DirectProviderWindow + world.settings.Broker.DirectUnknownGrace)
	world.run()
	pending, inFlight := world.where(request.GetNonce())
	if !pending || inFlight {
		t.Fatalf("pending %t, in flight %t", pending, inFlight)
	}
	if !world.open(authorized.GetOpKey()) || world.released(authorized.GetOpKey()) {
		t.Fatal("a failing lookup released the hold")
	}
	if settled, _ := world.settled(authorized.GetOpKey()); settled != nil {
		t.Fatal("a failing lookup charged")
	}
	requireDirectRefusal(t, world.authorize(world.request(testComputeId("request-2"), `{}`)), ComputeRefusalCapacity, ComputeDirectCapacityLookup)
	// the device's own settlement meets the pending call and leaves it pending
	answer := world.settleAnswer(world.settle(testSettleRequestOf(request, authorized, nil)))
	if answer.GetState() != protocol.InferSettleState_INFER_SETTLE_STATE_PENDING {
		t.Fatalf("the device's settlement answered %v", answer)
	}

	// failing all day: released at no charge by the run a minute before its 24 hours end, its cost URnetwork's
	lastRun := time.Unix(0, request.GetNonce()).Add(world.settings.Broker.DirectPendingMaxAge - world.settings.Broker.DirectSettleRetryAfter)
	world.fixture.clock.Advance(lastRun.Sub(world.fixture.clock.Now()) - time.Second)
	world.run()
	if !world.open(authorized.GetOpKey()) {
		t.Fatal("released before its day")
	}
	world.fixture.clock.Advance(time.Second)
	world.run()
	if !world.released(authorized.GetOpKey()) {
		t.Fatal("a call pending a day was not released")
	}
	if settled, _ := world.settled(authorized.GetOpKey()); settled != nil {
		t.Fatal("a call pending a day was charged")
	}
	if pending, _ := world.where(request.GetNonce()); pending {
		t.Error("a released call stayed pending")
	}
}

// A request whose earlier call went pending while the lookups failed is still one call: its retry is refused while the
// provider serves the earlier one, and signed only once the lookup answers unknown, which releases the earlier hold.
func TestAuthorizeRetryOfAPendingCallWaitsForItsLookup(t *testing.T) {
	world := newTestSettleWorld(t, nil)
	requestId := testComputeId("request-1")
	first, firstAuthorized := world.admit(requestId, `{}`, 1)
	world.adapter.fail(true)
	world.fixture.clock.Advance(world.settings.Broker.DirectProviderWindow)
	world.run()
	if pending, inFlight := world.where(first.GetNonce()); !pending || inFlight {
		t.Fatalf("pending %t, in flight %t", pending, inFlight)
	}
	world.fixture.clock.Advance(world.settings.Broker.DirectLookupFailingHold)

	world.adapter.fail(false)
	// the authorization's own adapter, beside the settlement's
	provider := world.testDirectWorld.adapter
	provider.setState(first.GetNonce(), ComputeUsageInProgress)
	requireDirectRefusal(t, world.authorize(world.request(requestId, `{}`)), ComputeRefusalInvalid, ComputeDirectInvalidServed)
	if holds, _, openCount := world.ledger.state(); len(holds) != 1 || openCount != 1 {
		t.Fatalf("a retry while the provider served: %d holds, %d open", len(holds), openCount)
	}

	provider.setState(first.GetNonce(), ComputeUsageUnknown)
	world.fixture.clock.Advance(time.Millisecond)
	world.answer(world.authorize(world.request(requestId, `{}`)))
	if !world.released(firstAuthorized.GetOpKey()) {
		t.Fatal("the earlier call's hold stands beside its retry's")
	}
	if holds, released, openCount := world.ledger.state(); len(holds) != 2 || len(released) != 1 || openCount != 1 {
		t.Fatalf("%d holds, %d released, %d open", len(holds), len(released), openCount)
	}
	if pending, _ := world.where(first.GetNonce()); pending {
		t.Error("the released call stayed pending")
	}
}

// An earlier call that is charged already, its charge standing or booked and its row gone, is never signed again: a
// provider that has forgotten it answers unknown, and the retry is refused as served, with no second hold.
func TestAuthorizeRetryOfAChargedCallIsRefused(t *testing.T) {
	for _, booked := range []bool{false, true} {
		world := newTestSettleWorld(t, nil)
		requestId := testComputeId("request-1")
		first, authorized := world.admit(requestId, `{}`, 1)
		opKey, err := sidecar.IdFromBytes(authorized.GetOpKey())
		if err != nil {
			t.Fatal(err)
		}
		// the broker that charged it stopped before it forgot the call
		if booked {
			world.ledger.book(opKey)
		} else if _, err := world.ledger.SettleDirect(t.Context(), &ComputeDirectSettleRequest{OpKey: opKey, ChargeNanoUsd: 1}); err != nil {
			t.Fatal(err)
		}
		world.fixture.clock.Advance(world.settings.Broker.DirectProviderWindow)
		world.adapter.answer(first.GetNonce(), &ComputeUsage{State: ComputeUsageUnknown})
		requireDirectRefusal(t, world.authorize(world.request(requestId, `{}`)), ComputeRefusalInvalid, ComputeDirectInvalidServed)
		if holds, _, openCount := world.ledger.state(); len(holds) != 1 || openCount != 0 {
			t.Errorf("booked %t: %d holds, %d open", booked, len(holds), openCount)
		}
	}
}

// A call that was served and settled is forgotten with its nonce, but not that its request was served: a device whose
// stream broke asks for it again, often just after the settlement, and is refused as it was a moment before, also by a
// provider that has forgotten the call. Settled by the job or by the device's own word, one call is held and charged.
func TestAuthorizeRetryOfASettledCallIsRefused(t *testing.T) {
	for _, byDevice := range []bool{false, true} {
		world := newTestSettleWorld(t, nil)
		requestId := testComputeId("request-1")
		first, authorized := world.admit(requestId, `{}`, 1)
		world.adapter.answer(first.GetNonce(), &ComputeUsage{State: ComputeUsageFinished, ModelId: testDirectModel, InputTokens: 2000, OutputTokens: 1000})
		if byDevice {
			world.settleAnswer(world.settle(testSettleRequestOf(first, authorized, nil)))
		}
		world.fixture.clock.Advance(world.settings.Broker.DirectProviderWindow)
		world.run()
		if settled, _ := world.settled(authorized.GetOpKey()); settled == nil {
			t.Fatalf("by the device %t: the served call was not settled", byDevice)
		}
		if pending, inFlight := world.where(first.GetNonce()); pending || inFlight {
			t.Fatalf("by the device %t: the settled call is still recorded", byDevice)
		}
		if nonce, found, err := world.flights().requestNonce(t.Context(), world.fixture.networkId, requestId); err != nil || !found || nonce != computeDirectServedNonce {
			t.Fatalf("by the device %t: the request's pointer names %d, %t, %v", byDevice, nonce, found, err)
		}
		world.adapter.answer(first.GetNonce(), &ComputeUsage{State: ComputeUsageUnknown})
		for range 2 {
			requireDirectRefusal(t, world.authorize(world.request(requestId, `{}`)), ComputeRefusalInvalid, ComputeDirectInvalidServed)
			world.fixture.clock.Advance(time.Millisecond)
		}
		if holds, _, openCount := world.ledger.state(); len(holds) != 1 || openCount != 0 {
			t.Errorf("by the device %t: %d holds, %d open", byDevice, len(holds), openCount)
		}
		// another request of the network is signed as ever
		world.answer(world.authorize(world.request(testComputeId("request-2"), `{}`)))
	}
}

// A Redis that lets something else happen once, between a retry's read of its request's pointer and that of the call.
type testSettleBetweenReads struct {
	sidecar.Redis
	once    sync.Once
	between func()
}

func (self *testSettleBetweenReads) HashGet(ctx context.Context, key string, field string) ([]byte, bool, error) {
	self.once.Do(self.between)
	return self.Redis.HashGet(ctx, key, field)
}

// What forgets the earlier call between a retry's two reads is judged as if it had come before the first: a settlement
// refuses the retry as served, another retry that was signed meanwhile holds it for its own window, and a release lets it
// be signed.
func TestAuthorizeRetryJudgesWhatForgotTheCallMeanwhile(t *testing.T) {
	for _, c := range []struct {
		name    string
		usage   *ComputeUsage
		between func(world *testSettleWorld, requestId sidecar.Id)
		code    ComputeRefusalCode
		reason  string
	}{
		{name: "settled", usage: &ComputeUsage{State: ComputeUsageFinished, ModelId: testDirectModel, InputTokens: 2000, OutputTokens: 1000},
			between: func(world *testSettleWorld, requestId sidecar.Id) { world.run() },
			code:    ComputeRefusalInvalid, reason: ComputeDirectInvalidServed},
		{name: "signed again", usage: &ComputeUsage{State: ComputeUsageUnknown},
			between: func(world *testSettleWorld, requestId sidecar.Id) {
				world.answer(world.authorize(world.request(requestId, `{}`)))
			},
			code: ComputeRefusalHeld, reason: ComputeDirectHeldWindow},
		{name: "released", usage: &ComputeUsage{State: ComputeUsageUnknown},
			between: func(world *testSettleWorld, requestId sidecar.Id) { world.run() }},
	} {
		world := newTestSettleWorld(t, nil)
		requestId := testComputeId("request-1")
		first, _ := world.admit(requestId, `{}`, 1)
		world.adapter.answer(first.GetNonce(), c.usage)
		world.fixture.clock.Advance(world.settings.Broker.DirectProviderWindow + world.settings.Broker.DirectUnknownGrace)
		redis := &testSettleBetweenReads{Redis: world.fixture.redis, between: func() { c.between(world, requestId) }}
		flights := &computeDirectFlights{
			redis:    func(keys ...string) (sidecar.Redis, error) { return redis, nil },
			hotkey:   world.signer.publicKey(),
			settings: world.settings.Broker,
		}
		now := world.fixture.clock.Now()
		call := &computeDirectCall{requestId: requestId, nonce: now.Add(time.Millisecond).UnixNano()}
		refusal := world.fixture.engine.direct.retire(&ComputeRequest{Ctx: t.Context()}, flights, world.adapter, world.fixture.networkId, call, now)
		if _, inFlight := world.where(first.GetNonce()); inFlight {
			t.Fatalf("%s: the earlier call still stands, so nothing came between", c.name)
		}
		switch {
		case c.code == "" && refusal != nil:
			t.Errorf("%s: the retry is refused: %+v", c.name, refusal)
		case c.code != "" && (refusal == nil || refusal.Code != c.code || refusal.Reason != c.reason):
			t.Errorf("%s: the retry's refusal is %+v, want %s %s", c.name, refusal, c.code, c.reason)
		}
	}
}

// A call whose charge is booked, its row gone with it, by a broker that stopped before it forgot the call, is no released
// one, though the provider has forgotten it: the job and the device's own word both leave the request marked as served,
// the device is told that it was settled, and its retry is refused with no second hold.
func TestSettleOfABookedCallTheProviderForgotIsNoRelease(t *testing.T) {
	for _, byDevice := range []bool{false, true} {
		world := newTestSettleWorld(t, nil)
		requestId := testComputeId("request-1")
		first, authorized := world.admit(requestId, `{}`, 1)
		opKey, err := sidecar.IdFromBytes(authorized.GetOpKey())
		if err != nil {
			t.Fatal(err)
		}
		world.ledger.book(opKey)
		world.adapter.answer(first.GetNonce(), &ComputeUsage{State: ComputeUsageUnknown})
		world.fixture.clock.Advance(world.settings.Broker.DirectProviderWindow + world.settings.Broker.DirectUnknownGrace)
		if byDevice {
			answer := world.settleAnswer(world.settle(testSettleRequestOf(first, authorized, nil)))
			if answer.GetState() != protocol.InferSettleState_INFER_SETTLE_STATE_SETTLED {
				t.Errorf("the device is told %v of a call it was charged for", answer.GetState())
			}
		} else {
			world.run()
		}
		if pending, inFlight := world.where(first.GetNonce()); pending || inFlight {
			t.Fatalf("by the device %t: the charged call is still recorded", byDevice)
		}
		requireDirectRefusal(t, world.authorize(world.request(requestId, `{}`)), ComputeRefusalInvalid, ComputeDirectInvalidServed)
		if holds, _, openCount := world.ledger.state(); len(holds) != 1 || openCount != 0 {
			t.Errorf("by the device %t: %d holds, %d open", byDevice, len(holds), openCount)
		}
	}
}

// A settlement whose word that the request was served does not reach Redis forgets nothing: the settled call stands, so a
// retry is refused by it, and the next run, which finds it charged, marks the request and forgets the call.
func TestSettledCallStandsUntilItsRequestIsMarkedServed(t *testing.T) {
	world := newTestSettleWorld(t, nil)
	requestId := testComputeId("request-1")
	first, authorized := world.admit(requestId, `{}`, 1)
	world.adapter.answer(first.GetNonce(), &ComputeUsage{State: ComputeUsageFinished, ModelId: testDirectModel, InputTokens: 2000, OutputTokens: 1000})
	world.fixture.clock.Advance(world.settings.Broker.DirectProviderWindow)
	requestKey := computeDirectRequestKey(world.signer.publicKey(), world.fixture.networkId, requestId)
	world.fixture.faults.Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpRedis, KeyPrefix: requestKey, Result: sidecartest.FailBeforeApply, WritesOnly: true})
	world.run()
	if settled, _ := world.settled(authorized.GetOpKey()); settled == nil {
		t.Fatal("the served call was not settled")
	}
	if _, inFlight := world.where(first.GetNonce()); !inFlight {
		t.Fatal("the call is forgotten, and its request was not marked served")
	}
	requireDirectRefusal(t, world.authorize(world.request(requestId, `{}`)), ComputeRefusalInvalid, ComputeDirectInvalidServed)
	world.run()
	if _, inFlight := world.where(first.GetNonce()); inFlight {
		t.Error("the next run did not forget the settled call")
	}
	if nonce, found, err := world.flights().requestNonce(t.Context(), world.fixture.networkId, requestId); err != nil || !found || nonce != computeDirectServedNonce {
		t.Errorf("after the next run the request's pointer names %d, %t, %v", nonce, found, err)
	}
	if holds, _, openCount := world.ledger.state(); len(holds) != 1 || openCount != 0 {
		t.Errorf("%d holds, %d open", len(holds), openCount)
	}
}

// An earlier call that was released at no charge, by a broker that stopped before it forgot the call, is signed again also
// once its row is deleted, as a charged call's row is: nobody was charged, so the retry is no second payment.
func TestAuthorizeRetryOfAReleasedCallWhoseRowIsGoneIsSigned(t *testing.T) {
	world := newTestSettleWorld(t, nil)
	requestId := testComputeId("request-1")
	first, authorized := world.admit(requestId, `{}`, 1)
	opKey, err := sidecar.IdFromBytes(authorized.GetOpKey())
	if err != nil {
		t.Fatal(err)
	}
	if state, err := world.ledger.Release(t.Context(), sidecar.Id{}, opKey); err != nil || state != controller.ComputeReleaseReleased {
		t.Fatalf("the first release: %v, %v", state, err)
	}
	world.fixture.clock.Advance(world.settings.Broker.DirectProviderWindow)
	world.adapter.answer(first.GetNonce(), &ComputeUsage{State: ComputeUsageUnknown})
	world.answer(world.authorize(world.request(requestId, `{}`)))
	if holds, _, openCount := world.ledger.state(); len(holds) != 2 || openCount != 1 {
		t.Errorf("%d holds, %d open", len(holds), openCount)
	}
	if _, inFlight := world.where(first.GetNonce()); inFlight {
		t.Error("the released call is still recorded")
	}
}

// A pending call settles by its nonce once the lookup answers, its hash gone at 10 minutes and never asked for.
func TestPendingSettledByNonceAfterHashGone(t *testing.T) {
	world := newTestSettleWorld(t, nil)
	request, authorized := world.admit(testComputeId("request-1"), `{}`, 1)
	world.adapter.fail(true)
	world.fixture.clock.Advance(world.settings.Broker.DirectProviderWindow)
	world.run()
	world.fixture.clock.Advance(world.settings.Broker.DirectHashTtl)
	if _, found, _ := world.flights().hash(context.Background(), request.GetNonce()); found {
		t.Fatal("the hash outlived its 10 minutes")
	}
	world.adapter.fail(false)
	world.adapter.answer(request.GetNonce(), &ComputeUsage{State: ComputeUsageFinished, ModelId: testDirectModel, InputTokens: 300, OutputTokens: 30})
	world.run()
	settled, answer := world.settled(authorized.GetOpKey())
	if settled == nil || answer.AmountNanoUsd != 300*600+30*2400 {
		t.Fatalf("settled %+v %+v", settled, answer)
	}
	lookups := world.adapter.asked()
	last := lookups[len(lookups)-1]
	if last.nonce != strconv.FormatInt(request.GetNonce(), 10) || last.withHash {
		t.Fatalf("the last lookup %+v", last)
	}
	if pending, _ := world.where(request.GetNonce()); pending {
		t.Error("a settled call stayed pending")
	}
}

// A finished call that cannot be priced yet outlives the in-flight index's hour: while no gamma value reads, it stands
// uncharged with its hold, and the first run that reads one charges it once.
func TestFinishedCallPricedPastTheInFlightHour(t *testing.T) {
	world := newTestSettleWorld(t, nil)
	request, authorized := world.admit(testComputeId("request-1"), `{}`, 1)
	// 2 gamma at $1.05: $2.10, times 1.20
	world.adapter.answer(request.GetNonce(), &ComputeUsage{State: ComputeUsageFinished, ModelId: "unlisted-model", InputTokens: 5, OutputTokens: 5, ChargeNanoGamma: 2_000_000_000})
	world.stateLock.Lock()
	world.gammaError = errors.New("no price read")
	world.stateLock.Unlock()
	broker := world.settings.Broker
	for _, wait := range []time.Duration{broker.DirectProviderWindow, broker.DirectHashTtl, broker.DirectCallTtl} {
		world.fixture.clock.Advance(wait)
		world.run()
		if settled, _ := world.settled(authorized.GetOpKey()); settled != nil {
			t.Fatalf("settled with no gamma value: %+v", settled)
		}
		if !world.open(authorized.GetOpKey()) || world.released(authorized.GetOpKey()) {
			t.Fatalf("a finished call's hold went after another %s", wait)
		}
	}
	if pending, _ := world.where(request.GetNonce()); !pending {
		t.Fatal("a finished call that has no price yet was lost with the in-flight index's hour")
	}
	world.stateLock.Lock()
	world.gammaError = nil
	world.stateLock.Unlock()
	world.run()
	settled, answer := world.settled(authorized.GetOpKey())
	if settled == nil || settled.ChargeNanoUsd != 2_520_000_000 || answer.AmountNanoUsd != 2_520_000_000 {
		t.Fatalf("settled %+v %+v", settled, answer)
	}
	if pending, inFlight := world.where(request.GetNonce()); pending || inFlight {
		t.Errorf("a settled call stayed pending %t, in flight %t", pending, inFlight)
	}
	balance := world.balance()
	world.run()
	if again := world.balance(); again != balance {
		t.Errorf("another run moved the balance from %d to %d", balance, again)
	}
}

// A call whose broker lost its cache is finished from the nonce and hash its device returns with its settlement tag
// (§9.7's recovery of a direct call): the lookup finds the provider served a costlier model than declared, $1.40
// against a budget's last $0.25, and the network is charged all of it, the $1.15 past the call's budget reservation
// too, nothing absorbed (Q-BAL-16 by the owner, QD-1678); a second delivery is a repeat, answered the same whole charge
// with nothing covered, and charges nothing more.
func TestLookupAfterCacheLossChargesAnOverrunWhole(t *testing.T) {
	world := newTestSettleWorld(t, func(world *testDirectWorld) {
		world.ledger.roomNanoUsd = 250_000_000
	})
	world.publishModels(2)
	request, authorized := world.admit(testComputeId("request-1"), `{"model":"glm-5.2-max"}`, 2)
	world.adapter.answer(request.GetNonce(), &ComputeUsage{State: ComputeUsageFinished, ModelId: "glm-5.2-max", InputTokens: 100_000, OutputTokens: 10_000})
	world.fixture.redis.LoseKeys("{cmpd_")
	world.fixture.clock.Advance(world.settings.Broker.DirectProviderWindow)
	world.run()
	if settled, _ := world.settled(authorized.GetOpKey()); settled != nil {
		// the cache lost the call's record: the job has no nonce to ask until the device brings it
		t.Fatalf("a lost call settled without its record: %+v", settled)
	}
	const whole = 100_000*10_000 + 10_000*40_000
	for _, delivery := range []string{"the device's settlement", "a repeat"} {
		answer := world.settleAnswer(world.settle(testSettleRequestOf(request, authorized, nil)))
		if answer.GetState() != protocol.InferSettleState_INFER_SETTLE_STATE_SETTLED || answer.GetProviderChargeNanoUsd() != whole ||
			answer.GetChargeNanoUsd() != whole || answer.GetCoveredNanoUsd() != 0 || answer.GetOverrunNanoUsd() != whole-250_000_000 ||
			answer.GetBindingBudget() != "agent_day" {
			t.Fatalf("%s answered %v", delivery, answer)
		}
	}
	if settled, charged := world.settled(authorized.GetOpKey()); settled == nil || settled.ChargeNanoUsd != whole || charged.AmountNanoUsd != whole {
		t.Fatalf("the ledger settled %+v %+v, want the whole charge", settled, charged)
	}
	if overrun := world.overrun(authorized.GetOpKey()); overrun != whole-250_000_000 {
		t.Errorf("the overrun charged %d", overrun)
	}
	if balance := world.balance(); balance != 10*1_000_000_000-whole {
		t.Errorf("the balance is %d after one whole charge of %d", balance, whole)
	}
}

// compute_direct_settle's own lookup finishes a call its device never settled: a costlier model served past the call's
// budget reservation is charged whole to the network, nothing absorbed, as the device's settlement would charge it
// (QD-1678), and the network is flagged for the mismatch.
func TestDirectSettleJobChargesAnOverrunWhole(t *testing.T) {
	world := newTestSettleWorld(t, func(world *testDirectWorld) {
		world.ledger.roomNanoUsd = 250_000_000
	})
	world.publishModels(2)
	request, authorized := world.admit(testComputeId("request-1"), `{"model":"glm-5.2-max"}`, 2)
	world.adapter.answer(request.GetNonce(), &ComputeUsage{State: ComputeUsageFinished, ModelId: "glm-5.2-max", InputTokens: 100_000, OutputTokens: 10_000})
	world.fixture.clock.Advance(world.settings.Broker.DirectProviderWindow)
	world.run()
	const whole = 100_000*10_000 + 10_000*40_000
	if settled, charged := world.settled(authorized.GetOpKey()); settled == nil || settled.ChargeNanoUsd != whole || charged.AmountNanoUsd != whole {
		t.Fatalf("the job settled %+v %+v, want the whole charge", settled, charged)
	}
	if overrun := world.overrun(authorized.GetOpKey()); overrun != whole-250_000_000 {
		t.Errorf("the overrun charged %d", overrun)
	}
	if _, inFlight := world.where(request.GetNonce()); inFlight {
		t.Error("a settled call stayed in flight")
	}
	world.ledger.stateLock.Lock()
	mismatches := len(world.ledger.mismatches)
	world.ledger.stateLock.Unlock()
	if mismatches != 1 {
		t.Errorf("%d mismatches flagged, want the costlier model's one", mismatches)
	}
}

// A served model the policy does not map to the declared entry flags the network through BAL and alarms; an alias the
// gate recorded is the declared model, charged at its price and flagged nowhere; and an id the provider listed only
// after the call's catalog version is its substitution, alarmed and never the network's.
func TestMismatchFlagsNetwork(t *testing.T) {
	world := newTestSettleWorld(t, nil)
	world.publishModels(2)
	mismatches := func() []*ComputeDirectMismatch {
		world.ledger.stateLock.Lock()
		defer world.ledger.stateLock.Unlock()
		return slices.Clone(world.ledger.mismatches)
	}

	alias, aliasAuthorized := world.admit(testComputeId("request-1"), `{"n":1}`, 2)
	receipt := world.adapter.issue(alias.GetBodySha256(), &ComputeUsage{ModelId: "glm-5.2-1017", InputTokens: 1000, OutputTokens: 1000})
	answer := world.settleAnswer(world.settle(testSettleRequestOf(alias, aliasAuthorized, receipt)))
	if answer.GetChargeNanoUsd() != 1000*600+1000*2400 || len(mismatches()) != 0 {
		t.Fatalf("an alias: %v, %d mismatches", answer, len(mismatches()))
	}

	lied, liedAuthorized := world.admit(testComputeId("request-2"), `{"n":2}`, 2)
	receipt = world.adapter.issue(lied.GetBodySha256(), &ComputeUsage{ModelId: "glm-5.2-max", InputTokens: 1000, OutputTokens: 1000})
	answer = world.settleAnswer(world.settle(testSettleRequestOf(lied, liedAuthorized, receipt)))
	if answer.GetProviderChargeNanoUsd() != 1000*10_000+1000*40_000 {
		t.Fatalf("the served model's price: %v", answer)
	}
	if found := mismatches(); len(found) != 1 || found[0].ServedModelId != "glm-5.2-max" || found[0].NetworkId != world.fixture.networkId {
		t.Fatalf("mismatches %+v", found)
	}

	// the provider lists a new model after the next call was admitted
	substituted, substitutedAuthorized := world.admit(testComputeId("request-3"), `{"n":3}`, 2)
	newer := testDirectCatalogModel()
	newer.Model = "glm-5.3"
	newer.ProviderModelId = "glm-5.3"
	world.publishModels(3, newer)
	receipt = world.adapter.issue(substituted.GetBodySha256(), &ComputeUsage{ModelId: "glm-5.3", InputTokens: 10, OutputTokens: 10})
	world.settleAnswer(world.settle(testSettleRequestOf(substituted, substitutedAuthorized, receipt)))
	if found := mismatches(); len(found) != 1 {
		t.Fatalf("a substitution counted toward the network: %+v", found)
	}
	if lines := world.logger.text(); !strings.Contains(lines, "listed after a direct call was admitted") || !strings.Contains(lines, "served another model") {
		t.Fatalf("alarms: %s", lines)
	}
}

// Two charges past their reservations pause only this network's calls to
// the direct provider, and the refusal persists beyond the counting window.
func TestDirectProviderPausesAfterUnansweredOverruns(t *testing.T) {
	world := newTestSettleWorld(t, func(world *testDirectWorld) { world.ledger.roomNanoUsd = 250_000_000 })
	world.publishModels(2)
	for _, label := range []string{"request-1", "request-2"} {
		request, authorized := world.admit(testComputeId(label), "{\"model\":\"glm-5.2-max\"}", 2)
		receipt := world.adapter.issue(request.GetBodySha256(), &ComputeUsage{ModelId: "glm-5.2-max", InputTokens: 100_000, OutputTokens: 10_000})
		answer := world.settleAnswer(world.settle(testSettleRequestOf(request, authorized, receipt)))
		if answer.GetOverrunNanoUsd() != 1_150_000_000 {
			t.Fatalf("wrong settled excess %v", answer)
		}
	}
	world.fixture.clock.Advance(45 * 24 * time.Hour)
	world.publishModels(3)
	request := world.request(testComputeId("request-3"), "{}")
	request.CatalogVersion = 3
	requireDirectRefusal(t, world.authorize(request), ComputeRefusalModelRefused, ComputeDirectRefusedPaused)
}

// Two within-reservation mismatches leave direct calls enabled (§44.7).
func TestSecondMismatchWithinReservationsKeepsDirectCalls(t *testing.T) {
	world := newTestSettleWorld(t, nil)
	world.publishModels(2)
	lie := func(label string) {
		request, authorized := world.admit(testComputeId(label), `{"`+label+`":1}`, 2)
		receipt := world.adapter.issue(request.GetBodySha256(), &ComputeUsage{ModelId: "glm-5.2-max", InputTokens: 1, OutputTokens: 1})
		world.settleAnswer(world.settle(testSettleRequestOf(request, authorized, receipt)))
	}
	lie("request-1")
	world.answer(world.authorize(world.request(testComputeId("request-2"), `{}`)))
	world.fixture.clock.Advance(time.Millisecond)
	lie("request-3")
	request := world.request(testComputeId("request-4"), `{}`)
	request.CatalogVersion = 2
	world.answer(world.authorize(request))
	// 30 days on, the first has aged out of the window
	world.fixture.clock.Advance(30 * 24 * time.Hour)
	world.publishModels(3)
	request = world.request(testComputeId("request-5"), `{}`)
	request.CatalogVersion = 3
	if recorder := world.authorize(request); recorder.Code != http.StatusOK {
		t.Fatalf("30 days on: %d %s", recorder.Code, recorder.Body.String())
	}
}

// Receipts failing the policy's rule in more than the settings' share of a UTC day's settled calls, from at least 3
// networks, take the provider out once, until a person reviews it (QD-1475); within the share, or from fewer networks,
// nothing changes, and one network's failures past its 10 a day count no further. Here the policy requires zero
// retention, and a failing receipt does not show it, which counts against the provider and flags no network.
func TestReceiptFailureRateTakesProviderOut(t *testing.T) {
	world := newTestSettleWorld(t, func(world *testDirectWorld) {
		// a fifth of the day's calls, so the share is reached in a handful
		world.settings.Broker.DirectReceiptFailureBasisPoints = 2000
		world.policy.Direct.Providers[0].Models[0].ZeroRetention = true
	})
	world.publishModels(2)
	settle := func(token string, label string, zeroRetention bool) {
		request := world.request(testComputeId(label), `{"`+label+`":1}`)
		request.CatalogVersion = 2
		recorder := world.fixture.serve(http.MethodPost, "/v1/infer/authorize", token, string(testSettleMarshal(t, request)), map[string]string{
			"Content-Type": computeContentTypeProtobuf,
		})
		authorized := world.answer(recorder)
		world.fixture.clock.Advance(time.Millisecond)
		receipt := world.adapter.issue(request.GetBodySha256(), &ComputeUsage{ModelId: testDirectModel, InputTokens: 1, OutputTokens: 1, ZeroRetention: zeroRetention})
		body := testSettleMarshal(t, testSettleRequestOf(request, authorized, receipt))
		world.settleAnswer(world.fixture.serve(http.MethodPost, "/v1/infer/settle", token, string(body), map[string]string{
			"Content-Type": computeContentTypeProtobuf,
		}))
	}
	first := world.fixture.token()
	second, third := world.networkToken("b"), world.networkToken("c")
	for i := range 40 {
		settle(first, "request-good-"+strconv.Itoa(i), true)
	}
	// one network's failures, past the share and past its own day's 10: never alone, and its eleventh and twelfth
	// count no further toward its provider
	counted := func() string {
		day := world.fixture.clock.Now().UTC().Format("20060102")
		value, _, err := world.fixture.redis.Get(context.Background(), computeDirectDayKey(world.signer.publicKey(), day, "r"))
		if err != nil {
			t.Fatal(err)
		}
		return string(value)
	}
	for i := range 12 {
		settle(first, "request-a-"+strconv.Itoa(i), false)
		if i == 9 && counted() != "10" {
			t.Fatalf("the tenth failure counted %q", counted())
		}
	}
	if counted() != "10" {
		t.Fatalf("one network's 12 failures counted %q, at most 10", counted())
	}
	if suspended := world.suspensions(); len(suspended) != 0 {
		t.Fatalf("one network's failures suspended %v", suspended)
	}
	settle(second, "request-b-0", false)
	if suspended := world.suspensions(); len(suspended) != 0 {
		t.Fatalf("two networks' failures suspended %v", suspended)
	}
	// the third network: 12 counted failures (10, 1 and 1) in 54 calls is past a fifth
	settle(third, "request-c-0", false)
	suspended := world.suspensions()
	if len(suspended) != 1 || !strings.HasPrefix(suspended[0], string(testDirectProvider)+": ") {
		t.Fatalf("suspended %v", suspended)
	}
	settle(third, "request-c-1", false)
	if len(world.suspensions()) != 1 {
		t.Fatal("suspended twice in one day")
	}
	if alarms := strings.Count(world.logger.text(), "did not show zero retention"); alarms != 15 {
		t.Errorf("%d zero-retention alarms for 15 failed receipts", alarms)
	}
	if !strings.Contains(world.logger.text(), "leaves the catalog until reviewed") {
		t.Error("the suspension raised no alarm")
	}
	world.ledger.stateLock.Lock()
	flagged := len(world.ledger.mismatches)
	world.ledger.stateLock.Unlock()
	if flagged != 0 {
		t.Errorf("zero retention not shown flagged the network %d times", flagged)
	}
	// the design's share: one failure in 200 calls is 0.5%, not past it; two in 201 are
	if computeDirectReceiptsPastShare(1, 200, 50) || !computeDirectReceiptsPastShare(2, 201, 50) || computeDirectReceiptsPastShare(0, 0, 50) {
		t.Error("the share at 50 basis points")
	}
}

// A message's deterministic bytes.
func testSettleMarshal(t *testing.T, message proto.Message) []byte {
	t.Helper()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// A token of a member device in the network of label, admitted, its gate open and its standing standard, beside the
// fixture's own.
func (self *testSettleWorld) networkToken(label string) string {
	fixture := self.fixture
	networkId, sidecarId := testComputeId("network-"+label), testComputeId("sidecar-"+label)
	clientId, memberId := testComputeId("client-"+label), testComputeId("member-"+label)
	fixture.authState.load(networkId, 0)
	// Each additional network needs its own loaded projection for direct authorization.
	gate := newTestComputeGate()
	gate.install(self.t, networkId, &protocol.AclRows{}, sidecartest.NewFakeAclView())
	fixture.authState.admit(&ComputeCaller{
		NetworkId: networkId,
		ClientId:  clientId,
		SidecarId: sidecarId,
		MemberId:  memberId,
		Consented: true,
		Snapshot:  gate.snapshots[networkId],
	})
	fixture.gates.AddServiceNetworks(sidecar.ServiceGateCompute, connect.Id(networkId))
	fixture.abuse.Set(connect.Id(networkId), sidecar.AbuseStandingStandard, true)
	connectSidecarId, connectMemberId := connect.Id(sidecarId), connect.Id(memberId)
	return fixture.authenticator.Issue(&sidecar.Principal{
		NetworkId:   connect.Id(networkId),
		ClientId:    connect.Id(clientId),
		SidecarId:   &connectSidecarId,
		MemberId:    &connectMemberId,
		Audience:    ComputeAudience,
		ProjVersion: 1,
		IssuedAt:    fixture.clock.Now(),
		ExpiresAt:   fixture.clock.Now().Add(15 * time.Minute),
	})
}

// The charge's arithmetic: cached input at its own price, the rest of the input and the output at theirs, rounded up to
// the nano-USD; past int64 an error, never a wrong amount.
func TestDirectUsageChargeRoundsUp(t *testing.T) {
	entry := testDirectCatalogModel()
	entry.CachedInputNanoUsdPerMillion = 150_000_000
	charge, err := computeDirectUsageCharge(&ComputeUsage{InputTokens: 1001, CachedInputTokens: 1000, OutputTokens: 1}, entry)
	// 1 at $0.60, 1,000 at $0.15 and 1 at $2.40 a million: 600 + 150,000 + 2,400 nano-USD
	if err != nil || charge != 600+150_000+2_400 {
		t.Fatalf("%d %v", charge, err)
	}
	charge, err = computeDirectUsageCharge(&ComputeUsage{InputTokens: 1}, &protocol.InferCatalogModel{InputNanoUsdPerMillion: 1})
	if err != nil || charge != 1 {
		t.Fatalf("a part of a nano-USD rounds up: %d %v", charge, err)
	}
	if _, err := computeDirectUsageCharge(&ComputeUsage{OutputTokens: 1 << 62}, &protocol.InferCatalogModel{OutputNanoUsdPerMillion: 1 << 62}); !errors.Is(err, model.ErrComputePrice) {
		t.Fatalf("past int64: %v", err)
	}
	// the markup on a cost outside the catalog, 1.20 rounded up
	marked, err := computeDirectMarkup(1_000_000_001, model.DefaultComputeLedgerSettings())
	if err != nil || marked != 1_200_000_002 {
		t.Fatalf("markup %d %v", marked, err)
	}
}

// A model outside the call's catalog version is charged the provider's own charge, at the gamma's newest value, times
// the markup; with no gamma value read, the call stays pending, never charged at a guess.
func TestSettleOutsideCatalogChargesProviderChargeTimesMarkup(t *testing.T) {
	world := newTestSettleWorld(t, nil)
	request, authorized := world.admit(testComputeId("request-1"), `{}`, 1)
	// 2 gamma at $1.05: $2.10, times 1.20
	receipt := world.adapter.issue(request.GetBodySha256(), &ComputeUsage{ModelId: "unlisted-model", InputTokens: 5, OutputTokens: 5, ChargeNanoGamma: 2_000_000_000})
	world.stateLock.Lock()
	world.gammaError = errors.New("no price read")
	world.stateLock.Unlock()
	answer := world.settleAnswer(world.settle(testSettleRequestOf(request, authorized, receipt)))
	if answer.GetState() != protocol.InferSettleState_INFER_SETTLE_STATE_PENDING {
		t.Fatalf("with no gamma value: %v", answer)
	}
	world.stateLock.Lock()
	world.gammaError = nil
	world.stateLock.Unlock()
	answer = world.settleAnswer(world.settle(testSettleRequestOf(request, authorized, receipt)))
	if answer.GetProviderChargeNanoUsd() != 2_520_000_000 {
		t.Fatalf("answer %v", answer)
	}
	settled, _ := world.settled(authorized.GetOpKey())
	if settled == nil || settled.CostNanoUsd != 2_100_000_000 {
		t.Fatalf("settled %+v", settled)
	}
}

// The job reads only direct providers it reaches and whose K_P it holds, and a K_P with nothing open costs one read
// of each set.
func TestDirectSettleJobSkipsWhatItCannotReach(t *testing.T) {
	world := newTestSettleWorld(t, nil)
	world.signer.stateLock.Lock()
	world.signer.none = true
	world.signer.stateLock.Unlock()
	if err := world.job().Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(world.adapter.asked()) != 0 {
		t.Fatal("asked a provider whose K_P this process holds none of")
	}
	if _, err := NewComputeDirectSettleJob(&ComputeDirectSettleJobArgs{Env: &testSettleEnv{world: world}}); err == nil {
		t.Fatal("a job with no providers or hotkeys was built")
	}
}

// A process that can ask no provider.
type testUnreadProviders struct{ err error }

var errTestUnreadProvider = errors.New("this process holds no signer")

func (self *testUnreadProviders) Reachable(ctx context.Context, id ComputeProviderId) (ComputeProvider, error) {
	return nil, self.err
}

// A process that cannot ask the provider about a due call says so at each run, charges nobody and stops no new call,
// since the provider failed no lookup. The call outlives its hash by nonce, so a process that can ask still settles
// it, and one nobody asks about is released when its day ends. A process still waiting for its policy pages nobody.
func TestDirectSettleJobSaysWhatItCannotAsk(t *testing.T) {
	world := newTestSettleWorld(t, nil)
	unread := world.jobOver(&testUnreadProviders{err: errTestUnreadProvider})
	if err := unread.Run(t.Context()); err != nil {
		t.Fatalf("with no call open: %v", err)
	}
	asked, askedAuthorized := world.admit(testComputeId("request-1"), `{"n":1}`, 1)
	expired, expiredAuthorized := world.admit(testComputeId("request-2"), `{"n":2}`, 1)
	if err := unread.Run(t.Context()); err != nil {
		t.Fatalf("with no call due: %v", err)
	}
	world.fixture.clock.Advance(world.settings.Broker.DirectProviderWindow + world.settings.Broker.DirectUnknownGrace)
	const alarmed = "2 direct calls of engy are due and cannot be asked about here"
	waiting := world.jobOver(&testUnreadProviders{err: sidecar.ErrComputePolicyUnconfirmed})
	if err := waiting.Run(t.Context()); !errors.Is(err, sidecar.ErrComputePolicyUnconfirmed) || strings.Contains(world.logger.text(), alarmed) {
		t.Fatalf("two calls due before the policy is confirmed: %v", err)
	}
	if err := unread.Run(t.Context()); !errors.Is(err, errTestUnreadProvider) || !strings.Contains(world.logger.text(), alarmed) {
		t.Fatalf("two calls due at a provider it cannot ask: %v", err)
	}
	if _, inFlight := world.where(asked.GetNonce()); !inFlight {
		t.Fatal("a call whose hash is kept left the in-flight index")
	}
	world.answer(world.authorize(world.request(testComputeId("request-3"), `{"n":3}`)))

	world.fixture.clock.Advance(world.settings.Broker.DirectHashTtl)
	if err := unread.Run(t.Context()); !errors.Is(err, errTestUnreadProvider) {
		t.Fatalf("calls past their hashes: %v", err)
	}
	for _, request := range []*protocol.InferAuthorizeRequest{asked, expired} {
		if pending, inFlight := world.where(request.GetNonce()); !pending || inFlight {
			t.Fatalf("past its hash a call is pending %t, in flight %t", pending, inFlight)
		}
	}
	if !world.open(askedAuthorized.GetOpKey()) || !world.open(expiredAuthorized.GetOpKey()) {
		t.Fatal("a call nobody asked about was settled or released")
	}

	// a process that can ask settles it from the provider's own record
	world.adapter.answer(asked.GetNonce(), &ComputeUsage{State: ComputeUsageFinished, ModelId: testDirectModel, InputTokens: 2000, OutputTokens: 1000})
	world.adapter.answer(expired.GetNonce(), &ComputeUsage{State: ComputeUsageInProgress, ModelId: testDirectModel})
	world.run()
	if settled, answer := world.settled(askedAuthorized.GetOpKey()); settled == nil || answer.AmountNanoUsd != 2000*600+1000*2400 {
		t.Fatalf("the call asked about later settled %+v %+v", settled, answer)
	}

	lastRun := time.Unix(0, expired.GetNonce()).Add(world.settings.Broker.DirectPendingMaxAge - world.settings.Broker.DirectSettleRetryAfter)
	world.fixture.clock.Advance(lastRun.Sub(world.fixture.clock.Now()) - time.Millisecond)
	unread.Run(t.Context())
	if !world.open(expiredAuthorized.GetOpKey()) {
		t.Fatal("released before its day ended")
	}
	world.fixture.clock.Advance(time.Millisecond)
	unread.Run(t.Context())
	if !world.released(expiredAuthorized.GetOpKey()) {
		t.Fatal("a call nobody could ask about outlived its day")
	}
	if settled, _ := world.settled(expiredAuthorized.GetOpKey()); settled != nil {
		t.Fatal("a call nobody could ask about was charged")
	}
}
