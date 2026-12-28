package computeservice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

var errTestChutesUsdcStore = errors.New("test chutes usdc store did not answer")

// One account's records in memory, standing in for the durable store no deployment has yet: the fixture ledger of
// prepaid_usdc_test.go behind one lock, each method one transaction under it.
type testChutesUsdcStore struct {
	stateLock sync.Mutex
	ledger    *testComputeUsdcAccount
	// the requests released with no served cost, which are never reserved again
	releasedRequestIds map[operator.Id]bool
	// the served requests a balance reflects, whose cost has left the exposure
	reflectedRequestIds map[operator.Id]bool
	// whose each reservation under a share is, which the real store reads from the operation's row
	requestIdNetworkIds map[operator.Id]operator.Id
	// a balance answered in place of the ledger's, as a store that read another account's would; nil for none
	foreignBalance *computeUsdcBalance
	// the store does not answer
	failing bool
	// other calls keep the account's row past the lock's wait, so a reservation rolls back
	busy bool
}

func newTestChutesUsdcStore(ledger *testComputeUsdcAccount) *testChutesUsdcStore {
	return &testChutesUsdcStore{
		ledger:              ledger,
		releasedRequestIds:  map[operator.Id]bool{},
		reflectedRequestIds: map[operator.Id]bool{},
		requestIdNetworkIds: map[operator.Id]operator.Id{},
	}
}

// Whether the network's reservations still held leave no room for units in share. The caller holds stateLock.
func (self *testChutesUsdcStore) shareFull(share *model.ComputeUsdcNetworkShare, units computeUsdcUnits) bool {
	open := int64(0)
	for requestId, networkId := range self.requestIdNetworkIds {
		if networkId == share.NetworkId {
			open += int64(self.ledger.heldRequestIdUnits[requestId])
		}
	}
	return 0 < open && share.OpenUnits < open+int64(units)
}

func (self *testChutesUsdcStore) networkFull(ctx context.Context, account computeUsdcAccountRef, share *model.ComputeUsdcNetworkShare,
	units computeUsdcUnits) (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failing {
		return false, errTestChutesUsdcStore
	}
	return self.shareFull(share, units), nil
}

func (self *testChutesUsdcStore) reserve(ctx context.Context, account computeUsdcAccountRef, requestId operator.Id,
	units computeUsdcUnits, share *model.ComputeUsdcNetworkShare, check func(balance *computeUsdcBalance, exposure computeUsdcExposure) error) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failing {
		return errTestChutesUsdcStore
	}
	if self.busy {
		return fmt.Errorf("test chutes usdc store: %w", operator.ErrDbLockTimeout)
	}
	ledger := self.ledger
	if account != ledger.ref {
		return errComputeUsdcInput
	}
	if _, held := ledger.heldRequestIdUnits[requestId]; held {
		return errComputeUsdcRequestReserved
	}
	if _, settled := ledger.reconciledRequestIds[requestId]; settled || self.releasedRequestIds[requestId] {
		return errComputeUsdcRequestReserved
	}
	balance := ledger.balance
	if self.foreignBalance != nil {
		balance = self.foreignBalance
	}
	if err := check(balance, ledger.exposure); err != nil {
		return err
	}
	if share != nil {
		if self.shareFull(share, units) {
			return errComputeUsdcNetworkShare
		}
		self.requestIdNetworkIds[requestId] = share.NetworkId
	}
	ledger.heldRequestIdUnits[requestId] = units
	ledger.exposure.heldUnits += units
	return nil
}

func (self *testChutesUsdcStore) settle(ctx context.Context, charge computeUsdcRequestCharge,
	reconcile func(billingRequest func(computeUsdcBillingKey) (operator.Id, error)) computeUsdcReconcileResult) (computeUsdcReconcileResult, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failing {
		return computeUsdcReconcileUnavailable, errTestChutesUsdcStore
	}
	ledger := self.ledger
	result := reconcile(ledger.billingRequest)
	if result != computeUsdcReconcileMatched {
		return result, nil
	}
	requestId := charge.key.requestId
	if previous, settled := ledger.reconciledRequestIds[requestId]; settled {
		if previous == charge {
			return computeUsdcReconcileMatched, nil
		}
		return computeUsdcReconcileMismatch, nil
	}
	held, exists := ledger.heldRequestIdUnits[requestId]
	if !exists {
		return computeUsdcReconcileUnavailable, errComputeUsdcRequestNotReserved
	}
	if held < charge.units {
		return computeUsdcReconcileMismatch, nil
	}
	delete(ledger.heldRequestIdUnits, requestId)
	ledger.exposure.heldUnits -= held
	ledger.exposure.unreflectedUnits += charge.units
	ledger.reconciledRequestIds[requestId] = charge
	ledger.billingKeyRequestIds[charge.key.billingKey()] = requestId
	return computeUsdcReconcileMatched, nil
}

func (self *testChutesUsdcStore) release(ctx context.Context, account computeUsdcAccountRef, requestId operator.Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failing {
		return errTestChutesUsdcStore
	}
	ledger := self.ledger
	if account != ledger.ref {
		return errComputeUsdcInput
	}
	held, exists := ledger.heldRequestIdUnits[requestId]
	if !exists {
		return errComputeUsdcRequestNotReserved
	}
	delete(ledger.heldRequestIdUnits, requestId)
	ledger.exposure.heldUnits -= held
	self.releasedRequestIds[requestId] = true
	return nil
}

func (self *testChutesUsdcStore) observeBalance(ctx context.Context, balance computeUsdcBalance, reflectedRequestIds []operator.Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failing {
		return errTestChutesUsdcStore
	}
	ledger := self.ledger
	if balance.account != ledger.ref {
		return errComputeUsdcInput
	}
	if ledger.balance == nil || ledger.balance.observedAt.Before(balance.observedAt) {
		ledger.balance = &balance
	}
	for _, requestId := range reflectedRequestIds {
		charge, settled := ledger.reconciledRequestIds[requestId]
		if !settled || self.reflectedRequestIds[requestId] {
			continue
		}
		self.reflectedRequestIds[requestId] = true
		ledger.exposure.unreflectedUnits -= charge.units
	}
	return nil
}

// The ledger's exposure and open reservations, read under the store's lock.
func (self *testChutesUsdcStore) exposure() (computeUsdcExposure, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.ledger.exposure, len(self.ledger.heldRequestIdUnits)
}

// What the synthetic device sends of a Chutes TEE call, in JSON standing in for ComputeInferHeader's request_id and
// model.
type testChutesUsdcTeeCall struct {
	RequestId []byte `json:"request_id"`
	Model     string `json:"model"`
}

// One broker with a Chutes account whose two checks pass and whose fresh balance is 100 units, its TEE route standing
// in for the broker relay's (teep-m12b-broker-relay builds the real one): each test takes away what it refuses. The
// route admits a call against the account, has the fake provider serve it, and settles the cost the broker priced from
// the call's clear usage against the provider's usage record.
type testChutesUsdcTeeWorld struct {
	t           *testing.T
	fixture     *computeFixture
	ledger      *testComputeUsdcAccount
	store       *testChutesUsdcStore
	authorities *testChutesUsdcAuthorities
	account     *computeChutesUsdcAccount
	// the newest verified policy the broker holds
	policy *sidecar.ComputePolicy
	// the price contract's worst case for one call, in the account's unit, by the model part of the name
	modelWorstUnits map[string]computeUsdcUnits

	// the fake provider: what it serves the next call for, by the broker's pricing of its clear usage and by its own
	// usage record, and whether that record exists
	servedUnits  computeUsdcUnits
	billedUnits  computeUsdcUnits
	usageState   ComputeUsageState
	usageMissing bool
	// the calls the provider received, and each settlement's answer and charge, by request id
	invokedRequestIds []operator.Id
	requestIdResults  map[operator.Id]computeUsdcReconcileResult
	requestIdCharges  map[operator.Id]computeUsdcRequestCharge
}

// The newest verified policy, current for a day from now, with Chutes' TEE line pinning one synthetic model.
func testChutesUsdcTeePolicy(now time.Time) *sidecar.ComputePolicy {
	return &sidecar.ComputePolicy{
		Version:    1,
		NotAfterMs: now.Add(24 * time.Hour).UnixMilli(),
		Providers: []*sidecar.ComputePolicyProvider{{
			Id:     string(ComputeProviderIdChutes),
			Models: []*sidecar.ComputePolicyModel{{Model: "test-model-27b", ProviderModelId: "chute-test-0001"}},
		}},
	}
}

func newTestChutesUsdcTeeWorld(t *testing.T, editSettings func(settings *ComputeChutesUsdcSettings)) *testChutesUsdcTeeWorld {
	self := &testChutesUsdcTeeWorld{
		t:                t,
		ledger:           newTestComputeUsdcAccount(ComputeProviderIdChutes),
		modelWorstUnits:  map[string]computeUsdcUnits{"test-model-27b": 8},
		servedUnits:      5,
		billedUnits:      5,
		usageState:       ComputeUsageFinished,
		requestIdResults: map[operator.Id]computeUsdcReconcileResult{},
		requestIdCharges: map[operator.Id]computeUsdcRequestCharge{},
	}
	self.fixture = newComputeFixture(t, &computeFixtureOptions{
		handlers: map[string]ComputeHandler{ComputeRouteInfer: self.serveInfer},
	})
	now := self.fixture.clock.Now()
	self.store = newTestChutesUsdcStore(self.ledger)
	self.ledger.readBalance(now, 100)
	ref := self.ledger.ref
	self.authorities = &testChutesUsdcAuthorities{
		account:          ref,
		accountExpires:   now.Add(4 * time.Hour),
		technical:        ref,
		technicalExpires: now.Add(4 * time.Hour),
		technicalModel:   "test-model-27b",
		technicalModelId: "chute-test-0001",
	}
	settings := DefaultComputeChutesUsdcSettings()
	settings.AccountId = ref.accountId
	settings.UnitId = ref.unitId
	if editSettings != nil {
		editSettings(settings)
	}
	verifiers := self.authorities.gate(ref, self.fixture.clock.Now)
	account, err := newComputeChutesUsdcAccount(&computeChutesUsdcAccountArgs{
		settings:            settings,
		now:                 self.fixture.clock.Now,
		policy:              func() *sidecar.ComputePolicy { return self.policy },
		verifyAccount:       verifiers.verifyAccount,
		verifyTechnicalGate: verifiers.verifyTechnicalGate,
		store:               self.store,
	})
	if err != nil {
		t.Fatal(err)
	}
	self.account = account
	self.policy = testChutesUsdcTeePolicy(now)
	return self
}

// The stand-in for POST /v1/infer's Chutes part.
func (self *testChutesUsdcTeeWorld) serveInfer(request *ComputeRequest) {
	body, ok := request.ReadBody()
	if !ok {
		return
	}
	call := &testChutesUsdcTeeCall{}
	if err := json.Unmarshal(body, call); err != nil {
		request.RefuseCode(ComputeRefusalInvalid)
		return
	}
	requestId, err := sidecar.IdFromBytes(call.RequestId)
	worstUnits, priced := self.modelWorstUnits[call.Model]
	if err != nil || !priced {
		request.RefuseCode(ComputeRefusalInvalid)
		return
	}
	if refusal := self.account.admit(request.Ctx, request.Caller.NetworkId, requestId, worstUnits); refusal != nil {
		request.Refuse(refusal)
		return
	}
	// the provider serves the call; its record is linked by the broker's request id and the provider's own
	self.invokedRequestIds = append(self.invokedRequestIds, requestId)
	charge := computeUsdcRequestCharge{
		key: computeUsdcRequestRef{
			account:           self.account.account(),
			railId:            "test-billing-rail",
			requestId:         requestId,
			providerRequestId: fmt.Sprintf("test-provider-request-%d", len(self.invokedRequestIds)),
		},
		units: self.servedUnits,
	}
	var usage *computeUsdcRequestUsage
	if !self.usageMissing {
		usage = &computeUsdcRequestUsage{key: charge.key, state: self.usageState, units: self.billedUnits}
	}
	result, err := self.account.settle(request.Ctx, charge, usage)
	if err != nil {
		request.Unavailable()
		return
	}
	self.requestIdResults[requestId] = result
	self.requestIdCharges[requestId] = charge
	request.Reply(nil)
}

// One synthetic Chutes TEE call for model under requestId, through the engine's route and guard.
func (self *testChutesUsdcTeeWorld) call(requestId sidecar.Id, model string) *httptest.ResponseRecorder {
	self.t.Helper()
	body, err := json.Marshal(&testChutesUsdcTeeCall{RequestId: requestId.Bytes(), Model: model})
	if err != nil {
		self.t.Fatal(err)
	}
	return self.fixture.serve("POST", "/v1/infer", self.fixture.token(), string(body), nil)
}

// Fails unless recorder refused capacity for reason, with the account's retry time, and the provider got nothing new.
func (self *testChutesUsdcTeeWorld) requireCapacity(recorder *httptest.ResponseRecorder, reason string, invokedCount int) {
	self.t.Helper()
	requireComputeRefusal(self.t, recorder, http.StatusServiceUnavailable, ComputeRefusalCapacity)
	if got := testComputeRefusalReason(recorder); got != reason {
		self.t.Fatalf("capacity for %q, want %q", got, reason)
	}
	if got := recorder.Header().Get("Retry-After"); got != "30" {
		self.t.Fatalf("Retry-After %q, want the account's 30 seconds", got)
	}
	if len(self.invokedRequestIds) != invokedCount {
		self.t.Fatalf("the provider got %d calls, want %d", len(self.invokedRequestIds), invokedCount)
	}
}

func TestComputeChutesUsdcTeeCallNeedsBothGateChecks(t *testing.T) {
	world := newTestChutesUsdcTeeWorld(t, nil)
	ref := world.ledger.ref

	world.authorities.account, world.authorities.technical = computeUsdcAccountRef{}, computeUsdcAccountRef{}
	world.requireCapacity(world.call(testComputeId("chutes-call-1"), "test-model-27b"), ComputeChutesUsdcCapacityProvider, 0)
	world.authorities.account = ref
	world.requireCapacity(world.call(testComputeId("chutes-call-1"), "test-model-27b"), ComputeChutesUsdcCapacityProvider, 0)
	world.authorities.account, world.authorities.technical = computeUsdcAccountRef{}, ref
	world.requireCapacity(world.call(testComputeId("chutes-call-1"), "test-model-27b"), ComputeChutesUsdcCapacityProvider, 0)
	if exposure, heldCount := world.store.exposure(); exposure.heldUnits != 0 || heldCount != 0 {
		t.Fatalf("a refused call reserved %+v", exposure)
	}

	world.authorities.account = ref
	requestId := testComputeId("chutes-call-1")
	if recorder := world.call(requestId, "test-model-27b"); recorder.Code != http.StatusOK {
		t.Fatalf("both checks passed and the call answered %d %s", recorder.Code, recorder.Body.String())
	}
	if len(world.invokedRequestIds) != 1 || world.requestIdResults[requestId] != computeUsdcReconcileMatched {
		t.Fatalf("invoked %d, settled %v", len(world.invokedRequestIds), world.requestIdResults[requestId])
	}
	if exposure, heldCount := world.store.exposure(); exposure.heldUnits != 0 || heldCount != 0 || exposure.unreflectedUnits != 5 {
		t.Fatalf("the matched usage left %+v with %d reservations", exposure, heldCount)
	}
}

func TestComputeChutesUsdcTeeCallNeedsCurrentChutesPolicyLine(t *testing.T) {
	world := newTestChutesUsdcTeeWorld(t, nil)
	current := world.policy

	world.policy = nil
	world.requireCapacity(world.call(testComputeId("chutes-call-1"), "test-model-27b"), ComputeChutesUsdcCapacityProvider, 0)
	world.policy = &sidecar.ComputePolicy{Version: 2, NotAfterMs: current.NotAfterMs}
	world.requireCapacity(world.call(testComputeId("chutes-call-1"), "test-model-27b"), ComputeChutesUsdcCapacityProvider, 0)
	world.policy = current
	world.fixture.clock.Advance(25 * time.Hour)
	world.authorities.accountExpires = world.fixture.clock.Now().Add(time.Hour)
	world.authorities.technicalExpires = world.fixture.clock.Now().Add(time.Hour)
	world.ledger.readBalance(world.fixture.clock.Now(), 100)
	world.requireCapacity(world.call(testComputeId("chutes-call-1"), "test-model-27b"), ComputeChutesUsdcCapacityProvider, 0)

	world.policy = testChutesUsdcTeePolicy(world.fixture.clock.Now())
	if recorder := world.call(testComputeId("chutes-call-1"), "test-model-27b"); recorder.Code != http.StatusOK {
		t.Fatalf("a current policy's call answered %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestComputeChutesUsdcTeeCallRefusesMissingOrWrongAccount(t *testing.T) {
	for _, settings := range []func(settings *ComputeChutesUsdcSettings){
		func(settings *ComputeChutesUsdcSettings) { settings.AccountId = "" },
		func(settings *ComputeChutesUsdcSettings) { settings.UnitId = "" },
		func(settings *ComputeChutesUsdcSettings) { settings.AccountId = "another-test-account" },
		func(settings *ComputeChutesUsdcSettings) { settings.UnitId = "another-test-unit" },
	} {
		// the evidence binds the ledger's account, which the configured one is not
		world := newTestChutesUsdcTeeWorld(t, settings)
		world.requireCapacity(world.call(testComputeId("chutes-call-1"), "test-model-27b"), ComputeChutesUsdcCapacityProvider, 0)
	}

	world := newTestChutesUsdcTeeWorld(t, nil)
	wrongAccount := world.ledger.ref
	wrongAccount.accountId = "another-test-account"
	world.authorities.account = wrongAccount
	world.requireCapacity(world.call(testComputeId("chutes-call-1"), "test-model-27b"), ComputeChutesUsdcCapacityProvider, 0)
	world.authorities.account = world.ledger.ref
	wrongUnit := world.ledger.ref
	wrongUnit.unitId = "another-test-unit"
	world.authorities.technical = wrongUnit
	world.requireCapacity(world.call(testComputeId("chutes-call-1"), "test-model-27b"), ComputeChutesUsdcCapacityProvider, 0)
	world.authorities.technical = world.ledger.ref

	// a balance the store read for another account admits nothing
	world.store.foreignBalance = &computeUsdcBalance{account: wrongAccount, units: 100, observedAt: world.fixture.clock.Now()}
	requireComputeRefusal(t, world.call(testComputeId("chutes-call-1"), "test-model-27b"), http.StatusServiceUnavailable, ComputeRefusalUnavailable)
	world.store.foreignBalance = nil
	world.store.failing = true
	requireComputeRefusal(t, world.call(testComputeId("chutes-call-1"), "test-model-27b"), http.StatusServiceUnavailable, ComputeRefusalUnavailable)
	world.store.failing = false
	if len(world.invokedRequestIds) != 0 {
		t.Fatal("a call reached the provider without a reservation")
	}
	if recorder := world.call(testComputeId("chutes-call-1"), "test-model-27b"); recorder.Code != http.StatusOK {
		t.Fatalf("the configured account's call answered %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestComputeChutesUsdcTeeCallRefusesInsufficientOrStaleBalance(t *testing.T) {
	world := newTestChutesUsdcTeeWorld(t, nil)
	now := world.fixture.clock.Now()

	world.ledger.balance = nil
	world.requireCapacity(world.call(testComputeId("chutes-call-1"), "test-model-27b"), ComputeChutesUsdcCapacityAccountStale, 0)
	world.ledger.readBalance(now.Add(-2*time.Hour), 100)
	world.requireCapacity(world.call(testComputeId("chutes-call-1"), "test-model-27b"), ComputeChutesUsdcCapacityAccountStale, 0)
	world.ledger.readBalance(now.Add(-2*time.Hour+time.Second), 7)
	world.requireCapacity(world.call(testComputeId("chutes-call-1"), "test-model-27b"), ComputeChutesUsdcCapacityAccount, 0)

	// exactly the worst case fits; the matched call then holds its served cost until a balance reflects it
	world.ledger.readBalance(now, 8)
	first := testComputeId("chutes-call-1")
	if recorder := world.call(first, "test-model-27b"); recorder.Code != http.StatusOK {
		t.Fatalf("an exact fit answered %d %s", recorder.Code, recorder.Body.String())
	}
	world.requireCapacity(world.call(testComputeId("chutes-call-2"), "test-model-27b"), ComputeChutesUsdcCapacityAccount, 1)

	// a credit of 8 counts only through a new balance, and the served 5 leaves the exposure only once a balance the
	// authority says includes it arrives: 11 read without that word leaves 6 of room, the same 11 with it 11
	world.fixture.clock.Advance(time.Minute)
	if err := world.account.observeBalance(world.fixture.ctx, computeUsdcBalance{account: world.ledger.ref, units: 11, observedAt: world.fixture.clock.Now()}, nil); err != nil {
		t.Fatal(err)
	}
	world.requireCapacity(world.call(testComputeId("chutes-call-2"), "test-model-27b"), ComputeChutesUsdcCapacityAccount, 1)
	world.fixture.clock.Advance(time.Minute)
	if err := world.account.observeBalance(world.fixture.ctx, computeUsdcBalance{account: world.ledger.ref, units: 11, observedAt: world.fixture.clock.Now()}, []operator.Id{first}); err != nil {
		t.Fatal(err)
	}
	if exposure, heldCount := world.store.exposure(); exposure.heldUnits != 0 || heldCount != 0 || exposure.unreflectedUnits != 0 {
		t.Fatalf("the reflected call left %+v with %d reservations", exposure, heldCount)
	}
	if recorder := world.call(testComputeId("chutes-call-2"), "test-model-27b"); recorder.Code != http.StatusOK {
		t.Fatalf("a balance reflecting the served call answered %d %s", recorder.Code, recorder.Body.String())
	}
	foreign := computeUsdcBalance{account: world.ledger.ref, units: 100, observedAt: world.fixture.clock.Now()}
	foreign.account.accountId = "another-test-account"
	if err := world.account.observeBalance(world.fixture.ctx, foreign, nil); !errors.Is(err, errComputeUsdcInput) {
		t.Fatalf("another account's balance gave %v", err)
	}
}

func TestComputeChutesUsdcTeeCallClosesOnTechnicalFailure(t *testing.T) {
	world := newTestChutesUsdcTeeWorld(t, nil)

	// admitted while the provider is still serving it, so its reservation stands
	first := testComputeId("chutes-call-1")
	world.usageState = ComputeUsageInProgress
	if recorder := world.call(first, "test-model-27b"); recorder.Code != http.StatusOK {
		t.Fatalf("the first call answered %d %s", recorder.Code, recorder.Body.String())
	}
	if world.requestIdResults[first] != computeUsdcReconcilePending {
		t.Fatalf("an unfinished call settled %v", world.requestIdResults[first])
	}

	world.authorities.technicalFail = true
	world.requireCapacity(world.call(testComputeId("chutes-call-2"), "test-model-27b"), ComputeChutesUsdcCapacityProvider, 1)
	world.authorities.technicalFail = false
	world.fixture.clock.Advance(4 * time.Hour)
	world.ledger.readBalance(world.fixture.clock.Now(), 100)
	world.authorities.accountExpires = world.fixture.clock.Now().Add(time.Hour)
	world.requireCapacity(world.call(testComputeId("chutes-call-2"), "test-model-27b"), ComputeChutesUsdcCapacityProvider, 1)

	// work under way settles though the gate is closed
	charge := world.requestIdCharges[first]
	usage := &computeUsdcRequestUsage{key: charge.key, state: ComputeUsageFinished, units: charge.units}
	result, err := world.account.settle(world.fixture.ctx, charge, usage)
	if err != nil || result != computeUsdcReconcileMatched {
		t.Fatalf("settling admitted work after the gate closed gave %v, %v", result, err)
	}
	if exposure, heldCount := world.store.exposure(); exposure.heldUnits != 0 || heldCount != 0 || exposure.unreflectedUnits != charge.units {
		t.Fatalf("the settlement left %+v with %d reservations", exposure, heldCount)
	}
}

func TestComputeChutesUsdcTeeCallSettlesOnlyMatchingUsage(t *testing.T) {
	world := newTestChutesUsdcTeeWorld(t, nil)
	world.ledger.readBalance(world.fixture.clock.Now(), 20)

	// the provider bills more than the broker priced: the reservation stands for review
	mismatched := testComputeId("chutes-call-1")
	world.billedUnits = 6
	if recorder := world.call(mismatched, "test-model-27b"); recorder.Code != http.StatusOK {
		t.Fatalf("the call answered %d %s", recorder.Code, recorder.Body.String())
	}
	if world.requestIdResults[mismatched] != computeUsdcReconcileMismatch {
		t.Fatalf("mismatched usage settled %v", world.requestIdResults[mismatched])
	}
	world.billedUnits = 5

	// the provider has no record of the call: the reservation stands until the call is released
	missing := testComputeId("chutes-call-2")
	world.usageMissing = true
	if recorder := world.call(missing, "test-model-27b"); recorder.Code != http.StatusOK {
		t.Fatalf("the call answered %d %s", recorder.Code, recorder.Body.String())
	}
	world.usageMissing = false
	if world.requestIdResults[missing] != computeUsdcReconcileMissing {
		t.Fatalf("missing usage settled %v", world.requestIdResults[missing])
	}
	if exposure, heldCount := world.store.exposure(); exposure.heldUnits != 16 || heldCount != 2 || exposure.unreflectedUnits != 0 {
		t.Fatalf("unsettled calls left %+v with %d reservations", exposure, heldCount)
	}
	world.requireCapacity(world.call(testComputeId("chutes-call-3"), "test-model-27b"), ComputeChutesUsdcCapacityAccount, 2)

	if err := world.account.release(world.fixture.ctx, missing); err != nil {
		t.Fatal(err)
	}
	if err := world.account.release(world.fixture.ctx, missing); !errors.Is(err, errComputeUsdcRequestNotReserved) {
		t.Fatalf("a second release gave %v", err)
	}
	if recorder := world.call(testComputeId("chutes-call-3"), "test-model-27b"); recorder.Code != http.StatusOK {
		t.Fatalf("the released room answered %d %s", recorder.Code, recorder.Body.String())
	}

	// a request id is reserved once, whether it settled, stands or was released, and a settled one settled again
	// charges nothing twice
	settled := testComputeId("chutes-call-3")
	for _, requestId := range []sidecar.Id{settled, mismatched, missing} {
		recorder := world.call(requestId, "test-model-27b")
		requireComputeRefusal(t, recorder, http.StatusBadRequest, ComputeRefusalInvalid)
		if reason := testComputeRefusalReason(recorder); reason != ComputeChutesUsdcInvalidRequestReused {
			t.Fatalf("a reused request id refused for %q", reason)
		}
	}
	if len(world.invokedRequestIds) != 3 {
		t.Fatalf("the provider got %d calls, want 3", len(world.invokedRequestIds))
	}
	charge := world.requestIdCharges[settled]
	usage := &computeUsdcRequestUsage{key: charge.key, state: ComputeUsageFinished, units: charge.units}
	if result, err := world.account.settle(world.fixture.ctx, charge, usage); err != nil || result != computeUsdcReconcileMatched {
		t.Fatalf("a repeated settlement gave %v, %v", result, err)
	}
	if exposure, heldCount := world.store.exposure(); exposure.heldUnits != 8 || heldCount != 1 || exposure.unreflectedUnits != 5 {
		t.Fatalf("the settled call counted twice: %+v with %d reservations", exposure, heldCount)
	}
	foreign := charge
	foreign.key.account.accountId = "another-test-account"
	if result, err := world.account.settle(world.fixture.ctx, foreign, usage); err != nil || result != computeUsdcReconcileMismatch {
		t.Fatalf("another account's charge gave %v, %v", result, err)
	}
	requireComputeRefusal(t, world.call(testComputeId("chutes-call-4"), "unpriced-test-model"), http.StatusBadRequest, ComputeRefusalInvalid)
}

func TestComputeChutesUsdcTeeCallRefusesWhatTheAccountCannotCheck(t *testing.T) {
	world := newTestChutesUsdcTeeWorld(t, nil)

	recorder := world.call(sidecar.Id{}, "test-model-27b")
	requireComputeRefusal(t, recorder, http.StatusBadRequest, ComputeRefusalInvalid)
	if reason := testComputeRefusalReason(recorder); reason != ComputeChutesUsdcInvalidRequest {
		t.Fatalf("a call with no request id refused for %q", reason)
	}
	// a worst case the price contract does not bound is the broker's fault
	world.modelWorstUnits["unbounded-test-model"] = 0
	requireComputeRefusal(t, world.call(testComputeId("chutes-call-1"), "unbounded-test-model"), http.StatusServiceUnavailable, ComputeRefusalUnavailable)

	qualified := world.account
	noStore := *qualified
	noStore.store = nil
	world.account = &noStore
	requireComputeRefusal(t, world.call(testComputeId("chutes-call-1"), "test-model-27b"), http.StatusServiceUnavailable, ComputeRefusalUnavailable)
	noPolicy := *qualified
	noPolicy.policy = nil
	world.account = &noPolicy
	world.requireCapacity(world.call(testComputeId("chutes-call-1"), "test-model-27b"), ComputeChutesUsdcCapacityProvider, 0)
	noClock := *qualified
	noClock.gate.now = nil
	world.account = &noClock
	world.requireCapacity(world.call(testComputeId("chutes-call-1"), "test-model-27b"), ComputeChutesUsdcCapacityProvider, 0)
	if exposure, heldCount := world.store.exposure(); exposure.heldUnits != 0 || heldCount != 0 {
		t.Fatalf("a refused call reserved %+v", exposure)
	}

	world.account = qualified
	if recorder := world.call(testComputeId("chutes-call-1"), "test-model-27b"); recorder.Code != http.StatusOK {
		t.Fatalf("the qualified account's call answered %d %s", recorder.Code, recorder.Body.String())
	}
}

// Admission and a catalog boundary judge Chutes alike: a synthetic call through the engine's route is admitted exactly
// while the gate passes the line the catalog would list, and refused capacity, reason provider, while it passes none.
func TestComputeChutesUsdcTeeCallAgreesWithTheCatalogLine(t *testing.T) {
	world := newTestChutesUsdcTeeWorld(t, nil)
	ref := world.ledger.ref
	line := world.policy.Provider(string(ComputeProviderIdChutes))
	invokedCount := 0
	for i, state := range []struct {
		account   computeUsdcAccountRef
		technical computeUsdcAccountRef
		fail      bool
		eligible  bool
	}{
		{account: ref, technical: ref, eligible: true},
		{account: ref},
		{technical: ref},
		{account: ref, technical: ref, fail: true},
		{account: ref, technical: ref, eligible: true},
	} {
		world.authorities.account, world.authorities.technical = state.account, state.technical
		world.authorities.technicalFail = state.fail
		until := world.account.gate.eligibleUntil(world.fixture.ctx, world.policy, line)
		recorder := world.call(testComputeId(fmt.Sprintf("chutes-call-%d", i+1)), "test-model-27b")
		if !state.eligible {
			if !until.IsZero() {
				t.Fatalf("state %d: the line passed until %s", i, until)
			}
			world.requireCapacity(recorder, ComputeChutesUsdcCapacityProvider, invokedCount)
			continue
		}
		invokedCount++
		if !until.Equal(world.authorities.accountExpires) {
			t.Fatalf("state %d: the line passed until %s, want the results' %s", i, until, world.authorities.accountExpires)
		}
		if recorder.Code != http.StatusOK || len(world.invokedRequestIds) != invokedCount {
			t.Fatalf("state %d: an eligible line's call answered %d %s", i, recorder.Code, recorder.Body.String())
		}
	}
}

// The engine's own account, under a current policy carrying Chutes' TEE line, admits no call and reserves nothing:
// no deployment has installed K-112's authorities, an account or a store.
func TestComputeChutesUsdcEngineAccountRefusesEveryCall(t *testing.T) {
	var policy *sidecar.ComputePolicy
	fixture := newComputeFixture(t, &computeFixtureOptions{
		handlers: map[string]ComputeHandler{
			ComputeRouteInfer: func(request *ComputeRequest) {
				account, err := request.Engine().chutesUsdcAccount()
				if err != nil {
					request.Unavailable()
					return
				}
				if refusal := account.admit(request.Ctx, request.Caller.NetworkId, request.RequestId, 8); refusal != nil {
					request.Refuse(refusal)
					return
				}
				request.Reply(nil)
			},
		},
		editDeps: func(deps *ComputeEngineDeps) {
			deps.Policy = func() *sidecar.ComputePolicy { return policy }
		},
	})
	policy = testChutesUsdcTeePolicy(fixture.clock.Now())
	recorder := fixture.serve("POST", "/v1/infer", fixture.token(), "", nil)
	requireComputeRefusal(t, recorder, http.StatusServiceUnavailable, ComputeRefusalCapacity)
	if reason := testComputeRefusalReason(recorder); reason != ComputeChutesUsdcCapacityProvider {
		t.Fatalf("the engine's account refused for %q", reason)
	}
	if recorder.Header().Get("Retry-After") != "30" {
		t.Fatalf("Retry-After %q, want the default 30 seconds", recorder.Header().Get("Retry-After"))
	}

	account, err := fixture.engine.chutesUsdcAccount()
	if err != nil {
		t.Fatal(err)
	}
	if account.account().valid() || account.store != nil || account.gate.verifyAccount != nil || account.gate.verifyTechnicalGate != nil {
		t.Fatal("the engine's account holds an authority, account or store no deployment installed")
	}
	charge := computeUsdcRequestCharge{key: computeUsdcRequestRef{account: account.account(), railId: "test-billing-rail",
		requestId: testComputeId("chutes-call-1"), providerRequestId: "test-provider-request-1"}, units: 5}
	usage := &computeUsdcRequestUsage{key: charge.key, state: ComputeUsageFinished, units: 5}
	if result, err := account.settle(fixture.ctx, charge, usage); result != computeUsdcReconcileUnavailable || !errors.Is(err, errComputeChutesUsdcNoStore) {
		t.Fatalf("settling without a store gave %v, %v", result, err)
	}
	if err := account.release(fixture.ctx, testComputeId("chutes-call-1")); !errors.Is(err, errComputeChutesUsdcNoStore) {
		t.Fatalf("releasing without a store gave %v", err)
	}
	if err := account.observeBalance(fixture.ctx, computeUsdcBalance{account: account.account(), units: 1, observedAt: fixture.clock.Now()}, nil); !errors.Is(err, errComputeUsdcInput) {
		t.Fatalf("a balance for no configured account gave %v", err)
	}
}

// The engine's gate, as the compute host installs it for a catalog boundary, passes no Chutes line under a current
// policy carrying it: no deployment has installed K-112's authorities or an account.
func TestComputeChutesUsdcEngineGateUntilPassesNoLine(t *testing.T) {
	fixture := newComputeFixture(t, nil)
	policy := testChutesUsdcTeePolicy(fixture.clock.Now())
	if until := fixture.engine.ChutesUsdcGateUntil(fixture.ctx, policy, policy.Provider(string(ComputeProviderIdChutes))); !until.IsZero() {
		t.Fatalf("the engine's gate passed Chutes' line until %s", until)
	}
	if until := fixture.engine.ChutesUsdcGateUntil(fixture.ctx, nil, nil); !until.IsZero() {
		t.Fatalf("the engine's gate passed no line until %s", until)
	}
}

func TestComputeChutesUsdcSettingsValidate(t *testing.T) {
	if err := DefaultComputeChutesUsdcSettings().Validate(); err != nil {
		t.Fatal(err)
	}
	if DefaultComputeChutesUsdcSettings().AccountId != "" || DefaultComputeChutesUsdcSettings().UnitId != "" {
		t.Fatal("the defaults configure an account")
	}
	for _, change := range []func(settings *ComputeChutesUsdcSettings){
		func(settings *ComputeChutesUsdcSettings) { settings.BalanceMaxAge = 0 },
		func(settings *ComputeChutesUsdcSettings) { settings.BalanceMaxAge = -time.Second },
		func(settings *ComputeChutesUsdcSettings) { settings.CapacityRetryAfter = 0 },
	} {
		settings := DefaultComputeChutesUsdcSettings()
		change(settings)
		if settings.Validate() == nil {
			t.Errorf("%+v validated", settings)
		}
		if _, err := newComputeChutesUsdcAccount(&computeChutesUsdcAccountArgs{settings: settings}); err == nil {
			t.Errorf("an account over %+v was built", settings)
		}
	}
}
