//go:build sidecar_testhooks

// One in-memory operation for the device-to-broker integration test. The guarded routes,
// signed-policy checks, Chutes adapter, hold calculation, reconciliation and charge calculation
// are the broker's. This fixture supplies the deployment facts and the two rows under one lock.
// The installed host has separate coverage against PostgreSQL and Redis in server/computet3.
package computeservice

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"time"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// One synthetic provider's endpoints and clear billing read.
type ComputeTeeFixtureArgs struct {
	Model     string
	Policy    *sidecar.ComputePolicy
	Clock     sidecar.Clock
	Transport http.RoundTripper
	Usage     func() *ComputeUsage
}

// One prepared request, exactly one claim, and its receipt.
type ComputeTeeFixture struct {
	terms       computeTeeTerms
	args        *ComputeTeeFixtureArgs
	stateLock   sync.Mutex
	grants      []computeTeeGrant
	op          computeTeeOperation
	reservation computeTeeReservation
	dispatched  bool
	decision    *computeTeeOutcome
	paid        bool
	finished    bool
	// whether the request may be claimed again, since nothing ran for it, and the nonces it spent
	reopened bool
	spent    []computeTeePick
}

// Attach one synthetic Chutes deployment before the engine starts. Supplying no
// transport cannot cause a request to fall through to the default HTTP client.
func SetComputeTeeFixture(deps *ComputeEngineDeps, args *ComputeTeeFixtureArgs) (*ComputeTeeFixture, error) {
	if deps == nil || args == nil || args.Clock == nil || args.Policy == nil || args.Transport == nil || args.Usage == nil {
		return nil, errComputeTeeRefused
	}
	provider := args.Policy.Provider(string(ComputeProviderIdChutes))
	if provider == nil {
		return nil, errComputeTeeRefused
	}
	route, ok := computeTeeRouteOf(provider, provider.ProviderModelId(args.Model))
	if !ok {
		return nil, errComputeTeeRefused
	}
	settings := DefaultComputeChutesProviderSettings()
	settings.Tee.InvocationIdHeader = "X-Test-Invocation"
	settings.UsdcFallback = true
	policy := func() *sidecar.ComputePolicy { return args.Policy }
	chutes, err := newChutesProvider(&ComputeProviderArgs{
		paymentStopped: func(context.Context) (bool, error) { return false, nil },
		Settings:       DefaultComputeProviderSettings(), Policy: policy, Clock: args.Clock, HttpClient: &http.Client{Transport: args.Transport},
		Credentials: func() ([]byte, error) { return []byte("api_key: fixture-key\n"), nil },
	}, settings)
	if err != nil {
		return nil, err
	}
	adapter, err := chutes.teeAdapter(route)
	if err != nil {
		return nil, err
	}
	usdc := DefaultComputeChutesUsdcSettings()
	usdc.AccountId, usdc.UnitId = "test-account", "test-unit"
	ref := computeUsdcAccountRef{provider: ComputeProviderIdChutes, accountId: usdc.AccountId, unitId: usdc.UnitId}
	evidence := computeChutesUsdcEvidence{account: ref, expiresAt: args.Policy.NotAfter()}
	self := &ComputeTeeFixture{args: args, terms: computeTeeTerms{
		account: ref, route: route, policyVersion: args.Policy.Version, until: evidence.expiresAt,
		contractId: "test-contract", billingScope: "test-scope", reserveUnits: 8,
		contextWindow: 8192, maxOutput: 4096, inputPrice: 1_000_000_000, outputPrice: 1_000_000_000,
	}}
	account, err := newComputeChutesUsdcAccount(&computeChutesUsdcAccountArgs{
		settings: usdc, now: args.Clock.Now, policy: policy, store: self,
		verifyAccount: func(context.Context, computeUsdcAccountRef, time.Time) (computeChutesUsdcEvidence, error) {
			return evidence, nil
		},
		verifyTechnicalGate: func(context.Context, computeUsdcAccountRef, *sidecar.ComputePolicyProvider, time.Time) (computeChutesUsdcEvidence, error) {
			return evidence, nil
		},
	})
	if err != nil {
		return nil, err
	}
	deps.testPaymentStopped = func(context.Context) (bool, error) { return false, nil }
	deps.Policy = policy
	deps.testTee = &computeTeeBroker{settings: *settings.Broker, now: args.Clock.Now, account: account, adapter: adapter, operations: self, authority: self}
	return self, nil
}

// The charge confirmed by both ledgers, never the seal's own counts.
func (self *ComputeTeeFixture) Receipt() (held int64, charged int64, finished bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.decision == nil {
		return self.op.holdNanoUsd, 0, false
	}
	return self.op.holdNanoUsd, self.decision.chargeNanoUsd, self.paid && self.finished
}

// Apply the one approved fixture price to the exact authenticated selection.
func (self *ComputeTeeFixture) authorize(ctx context.Context, request computeTeeRequest) (computeTeeTerms, error) {
	terms := self.terms
	terms.request = request
	return terms, ctx.Err()
}

// Confirm the fixture operation before the relay can hand it off.
func (self *ComputeTeeFixture) canRecover(ctx context.Context, op computeTeeOperation) (computeTeeDispatch, error) {
	return op.dispatch(), ctx.Err()
}

// Read the provider side of the call independently of the device counts.
func (self *ComputeTeeFixture) authenticate(ctx context.Context, op computeTeeOperation) (computeTeeRecord, error) {
	usage := self.args.Usage()
	if usage == nil {
		return computeTeeRecord{}, errComputeTeePending
	}
	key := computeUsdcRequestRef{account: self.terms.account, railId: self.terms.billingScope, requestId: op.opKey, providerRequestId: usage.RequestId}
	return computeTeeRecord{operation: op, usage: *usage, billing: computeUsdcRequestUsage{key: key, state: usage.State, units: 5}}, ctx.Err()
}

// The synthetic billing contract charges five units per completed request.
func (self *ComputeTeeFixture) priceUnits(ctx context.Context, terms computeTeeTerms, usage ComputeUsage) (computeUsdcUnits, error) {
	return 5, ctx.Err()
}

// One batch of grants belongs to one fixture call.
func (self *ComputeTeeFixture) issue(ctx context.Context, grants []computeTeeGrant) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.grants) > 0 {
		return errComputeTeeRefused
	}
	self.grants = grants
	return ctx.Err()
}

// Lets the request be claimed again under a grant it did not spend.
func (self *ComputeTeeFixture) reopen(ctx context.Context, op computeTeeOperation, outcome computeTeeOutcome) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if op != self.op || !self.finished || self.decision == nil || *self.decision != outcome || !outcome.release {
		return errComputeTeePending
	}
	self.reopened = true
	return ctx.Err()
}

// Only one claimant of the matching grant can establish a hold.
func (self *ComputeTeeFixture) consumeAndHold(ctx context.Context, pick computeTeePick, hold int64, check func(computeTeeGrant, time.Time) bool) (computeTeeOperation, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, grant := range self.grants {
		if (self.op == (computeTeeOperation{}) || self.reopened) && !slices.Contains(self.spent, pick) && grant.pick == pick &&
			check(grant, self.args.Clock.Now()) {
			self.spent = append(self.spent, pick)
			self.reservation, self.dispatched, self.decision = computeTeeReservation{}, false, nil
			self.paid, self.finished, self.reopened = false, false, false
			self.op = computeTeeOperation{grant: grant, opKey: sidecar.NewId(), lookupId: "fixture", holdNanoUsd: hold}
			return self.op, ctx.Err()
		}
	}
	return computeTeeOperation{}, errComputeTeeRefused
}

// Check both reservations before handing any bytes to the provider.
func (self *ComputeTeeFixture) beginDispatch(ctx context.Context, op computeTeeOperation) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if op != self.op || self.dispatched || self.reservation.state != computeTeeReservationHeld || self.decision != nil {
		return errComputeTeeRefused
	}
	self.dispatched = true
	return ctx.Err()
}

// Preserve one settlement decision for this operation.
func (self *ComputeTeeFixture) record(ctx context.Context, op computeTeeOperation, outcome computeTeeOutcome) (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if op != self.op || !self.dispatched && !outcome.release || self.decision != nil && *self.decision != outcome {
		return false, errComputeTeePending
	}
	self.decision = &outcome
	return self.finished, ctx.Err()
}

// Read the original decision by operation key.
func (self *ComputeTeeFixture) recorded(ctx context.Context, key sidecar.Id) (computeTeeOperation, computeTeeOutcome, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.decision == nil || self.op.opKey != key {
		return computeTeeOperation{}, computeTeeOutcome{}, errComputeTeePending
	}
	return self.op, *self.decision, ctx.Err()
}

// No charge is complete before the prepaid balance has settled.
func (self *ComputeTeeFixture) finish(ctx context.Context, op computeTeeOperation, outcome computeTeeOutcome) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.decision == nil || *self.decision != outcome || self.op != op || !outcome.release && !self.paid {
		return errComputeTeePending
	}
	self.finished = true
	return ctx.Err()
}

// The fixture starts with one hundred prepaid units.
func (self *ComputeTeeFixture) reserve(ctx context.Context, account computeUsdcAccountRef, key operator.Id, units computeUsdcUnits,
	share *model.ComputeUsdcNetworkShare, check func(*computeUsdcBalance, computeUsdcExposure) error) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if key != self.op.opKey || self.reservation != (computeTeeReservation{}) {
		return errComputeTeeRefused
	}
	if err := check(&computeUsdcBalance{account: account, units: 100, observedAt: self.args.Clock.Now()}, computeUsdcExposure{account: account}); err != nil {
		return err
	}
	self.reservation = computeTeeReservation{account: account, requestId: key, reserveUnits: units, state: computeTeeReservationHeld}
	return ctx.Err()
}

// The fixture makes one call, which no share holds.
func (self *ComputeTeeFixture) networkFull(ctx context.Context, account computeUsdcAccountRef, share *model.ComputeUsdcNetworkShare,
	units computeUsdcUnits) (bool, error) {
	return false, ctx.Err()
}

// Reconcile the provider billing id before moving the account.
func (self *ComputeTeeFixture) settle(ctx context.Context, charge computeUsdcRequestCharge,
	reconcile func(func(computeUsdcBillingKey) (operator.Id, error)) computeUsdcReconcileResult) (computeUsdcReconcileResult, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.dispatched || self.decision == nil || self.decision.release || self.op.opKey != charge.key.requestId ||
		self.reservation.reserveUnits < charge.units {
		return computeUsdcReconcileMismatch, errComputeTeePending
	}
	result := reconcile(func(computeUsdcBillingKey) (operator.Id, error) { return operator.Id{}, nil })
	self.paid = result == computeUsdcReconcileMatched
	return result, ctx.Err()
}

// Expose the exact reservation for a release readback.
func (self *ComputeTeeFixture) disposition(ctx context.Context, account computeUsdcAccountRef, key operator.Id) (computeTeeReservation, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.reservation, ctx.Err()
}

// Release an unserved request only if it was held.
func (self *ComputeTeeFixture) release(ctx context.Context, account computeUsdcAccountRef, key operator.Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.reservation.requestId != key || self.paid {
		return errComputeTeePending
	}
	self.reservation.state = computeTeeReservationReleased
	return ctx.Err()
}

// A single-call fixture never accepts external balances.
func (self *ComputeTeeFixture) observeBalance(ctx context.Context, balance computeUsdcBalance, reflectedRequestIds []operator.Id) error {
	return errComputeTeeRefused
}
