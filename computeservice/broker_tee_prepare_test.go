// Scripted adapter, current policy, real prepaid account logic and a transaction fake shared by
// independent broker instances. No listener, external process, account, database or service.
package computeservice

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

var errTestTeeUnavailable = errors.New("synthetic unavailable authority")

// The fixture holds one network and one prepared call. The mutex stands in for durable transactions.
// Provider nonce claims survive both release and settlement.
type testTeeOperations struct {
	stateLock  sync.Mutex
	now        func() time.Time
	grants     []computeTeeGrant
	op         computeTeeOperation
	dispatched bool
	decision   *computeTeeOutcome
	finished   bool
	failFinish bool
	fault      string
	// the ledger's refusal of the claimed grant's hold, whose grant stays spent
	refusal *ComputeRefusal
	claimed bool
	onBegin func()
	// whether the request may be claimed again, since nothing ran for it, and the grants it spent
	reopened bool
	spent    []computeTeePick
}

// Refuse the whole batch if any nonce is already assigned, including under another caller.
func (self *testTeeOperations) issue(ctx context.Context, grants []computeTeeGrant) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ctx.Err() != nil || self.fault == "issue" {
		return errTestTeeUnavailable
	}
	for _, proposed := range grants {
		if !proposed.pick.valid(proposed, self.now()) {
			return errTestTeeUnavailable
		}
		for _, previous := range self.grants {
			if previous.pick.instance == proposed.pick.instance && previous.pick.nonceHash == proposed.pick.nonceHash {
				return errTestTeeUnavailable
			}
		}
	}
	self.grants = append(self.grants, grants...)
	return nil
}

// A single atomic grant and request claim for this one-call world. Never return a second winner.
func (self *testTeeOperations) consumeAndHold(ctx context.Context, pick computeTeePick, hold int64,
	check func(computeTeeGrant, time.Time) bool) (computeTeeOperation, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var empty computeTeeOperation
	if ctx.Err() != nil || self.op != empty && !self.reopened || slices.Contains(self.spent, pick) || self.claimed || self.fault == "hold" {
		return empty, errTestTeeUnavailable
	}
	for _, grant := range self.grants {
		if grant.pick != pick || !check(grant, self.now()) {
			continue
		}
		if self.refusal != nil {
			self.claimed = true
			return empty, &computeTeeHoldRefused{refusal: self.refusal}
		}
		self.spent = append(self.spent, pick)
		self.op = computeTeeOperation{grant: grant, opKey: sidecar.Id{4 + byte(len(self.spent))}, lookupId: "recovery", holdNanoUsd: hold}
		self.dispatched, self.decision, self.finished, self.reopened = false, nil, false, false
		if self.fault == "lost-claim" {
			return empty, errTestTeeUnavailable
		}
		if self.fault == "no-lookup" {
			self.op.lookupId = ""
		}
		answer := self.op
		if self.fault == "crossed-grant" {
			answer.grant.keyHash[0] ^= 1
		}
		return answer, nil
	}
	return empty, errTestTeeUnavailable
}

// Only a live grant that has no terminal decision can enter dispatch.
func (self *testTeeOperations) beginDispatch(ctx context.Context, op computeTeeOperation) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ctx.Err() != nil || op != self.op || self.dispatched || self.decision != nil || !op.grant.pick.valid(op.grant, self.now()) {
		return errTestTeeUnavailable
	}
	self.dispatched = true
	if self.onBegin != nil {
		self.onBegin()
	}
	if self.fault == "lost-dispatch" {
		return errTestTeeUnavailable
	}
	return nil
}

// Freeze an outcome before the account's state can change. A repeated delivery may only match.
func (self *testTeeOperations) record(ctx context.Context, op computeTeeOperation, outcome computeTeeOutcome) (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ctx.Err() != nil || self.fault == "record" || op != self.op || (!self.dispatched && !outcome.release) ||
		(self.decision != nil && *self.decision != outcome) {
		return false, errTestTeeUnavailable
	}
	self.decision = &outcome
	return self.finished, nil
}

// A durable receipt for the exact operation and decision.
func (self *testTeeOperations) finish(ctx context.Context, op computeTeeOperation, outcome computeTeeOutcome) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ctx.Err() != nil || self.failFinish || self.fault == "finish" || op != self.op || self.decision == nil || *self.decision != outcome {
		return errTestTeeUnavailable
	}
	self.finished = true
	return nil
}

// Only a finished release gives its request id back, and never its grant.
func (self *testTeeOperations) reopen(ctx context.Context, op computeTeeOperation, outcome computeTeeOutcome) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ctx.Err() != nil || self.fault == "reopen" || op != self.op || !self.finished || !outcome.release ||
		self.decision == nil || *self.decision != outcome {
		return errTestTeeUnavailable
	}
	self.reopened = true
	return nil
}

// Recover only an existing decision. Reading an uncommitted release can never create it.
func (self *testTeeOperations) recorded(ctx context.Context, opKey sidecar.Id) (computeTeeOperation, computeTeeOutcome, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ctx.Err() != nil || self.fault == "read" || self.op.opKey != opKey || self.decision == nil {
		return computeTeeOperation{}, computeTeeOutcome{}, errTestTeeUnavailable
	}
	return self.op, *self.decision, nil
}

// Extend the synthetic account ledger with committed original reservation amounts. The account
// itself owns release state. Never infer release from a missing hold or an attempted call.
type testTeeAccountHistory struct {
	*testChutesUsdcStore
	stateLock      sync.Mutex
	reservations   map[operator.Id]computeUsdcUnits
	releases       int
	lostReleaseAck bool
	readFails      bool
	edit           func(*computeTeeReservation)
}

// Keep the original units under the same lock as the fixture's admission.
func (self *testTeeAccountHistory) reserve(ctx context.Context, account computeUsdcAccountRef, requestId operator.Id,
	units computeUsdcUnits, share *model.ComputeUsdcNetworkShare, check func(*computeUsdcBalance, computeUsdcExposure) error) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.testChutesUsdcStore.reserve(ctx, account, requestId, units, share, check); err != nil {
		return err
	}
	self.reservations[requestId] = units
	return nil
}

// Preserve the existing store's non-idempotent release. Optionally lose a successful acknowledgment.
func (self *testTeeAccountHistory) release(ctx context.Context, account computeUsdcAccountRef, requestId operator.Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.releases++
	err := self.testChutesUsdcStore.release(ctx, account, requestId)
	if err == nil && self.lostReleaseAck {
		return errTestTeeUnavailable
	}
	return err
}

// Report only a committed, matching account row. The caller must verify every field.
func (self *testTeeAccountHistory) disposition(ctx context.Context, account computeUsdcAccountRef,
	requestId sidecar.Id) (computeTeeReservation, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	store := self.testChutesUsdcStore
	store.stateLock.Lock()
	defer store.stateLock.Unlock()
	units, ok := self.reservations[requestId]
	if self.readFails || account != store.ledger.ref {
		return computeTeeReservation{}, errTestTeeUnavailable
	}
	if !ok {
		return computeTeeReservation{}, errComputeUsdcRequestNotReserved
	}
	row := computeTeeReservation{requestId: requestId, account: account, reserveUnits: units}
	switch {
	case store.releasedRequestIds[requestId]:
		row.state = computeTeeReservationReleased
	case store.ledger.heldRequestIdUnits[requestId] == units:
		row.state = computeTeeReservationHeld
	default:
		return computeTeeReservation{}, errTestTeeUnavailable
	}
	if self.edit != nil {
		self.edit(&row)
	}
	return row, ctx.Err()
}

// One synthetic approved provider, two eligible instances and two distinct settlement authorities.
type testTeeRelay struct {
	broker       computeTeeBroker
	operations   testTeeOperations
	accountStore *testTeeAccountHistory
	confirmed    computeTeeDispatch
	submitted    computeTeeDispatch
	caller       *ComputeCaller
	onInvoke     func()
	checks       testChutesUsdcAuthorities
	policy       *sidecar.ComputePolicy
	now          time.Time
	terms        computeTeeTerms
	pinned       computeTeeRoute
	keys         []*ComputeInstanceKey
	until        time.Time
	header       *protocol.ComputeInferHeader
	calls        []ComputeInvoke
	body         string
	respond      func() *computeInferRelayTestBody
	response     *computeInferRelayTestBody
	editRecord   func(*computeTeeRecord)
	onAuthorize  func()
	fault        string
	// what the last run's admission told the caller
	refusal *ComputeRefusal
}

// The synthetic authority grants this one exact selection.
func (self *testTeeRelay) authorize(ctx context.Context, request computeTeeRequest) (computeTeeTerms, error) {
	if self.onAuthorize != nil {
		self.onAuthorize()
	}
	if self.fault == "denied" || request != self.terms.request {
		return computeTeeTerms{}, errTestTeeUnavailable
	}
	return self.terms, ctx.Err()
}

// Recovery must work before dispatch, even if the adapter never returns a request id.
func (self *testTeeRelay) canRecover(ctx context.Context, op computeTeeOperation) (computeTeeDispatch, error) {
	if self.fault == "recovery" || op.lookupId != "recovery" {
		return computeTeeDispatch{}, errTestTeeUnavailable
	}
	self.confirmed = op.dispatch()
	if self.fault == "crossed-lookup" {
		self.confirmed.lookupId = "different"
	}
	return self.confirmed, ctx.Err()
}

// The adapter's immutable endpoint and codec contract.
func (self *testTeeRelay) route() computeTeeRoute {
	return self.pinned
}

// The exact instance-list endpoint, with nonce expiry supplied by the synthetic provider.
func (self *testTeeRelay) instanceKeys(ctx context.Context, route computeTeeRoute, until time.Time,
	limits computePrepareInstanceLimits) ([]*ComputeInstanceKey, time.Time, error) {
	if _, bounded := ctx.Deadline(); !bounded || !self.now.Before(until) || route != self.pinned || limits != self.broker.settings.Instances ||
		self.fault == "partial" {
		return self.keys, self.until, errTestTeeUnavailable
	}
	return self.keys, self.until, ctx.Err()
}

// The adapter sees the explicit confirmed identity and provider call. It cannot discover a
// missing lookup id, operation key or grant by consulting the broker's store.
func (self *testTeeRelay) invoke(ctx context.Context, dispatch computeTeeDispatch, until time.Time,
	call ComputeInvoke) (*ComputeInvokeStream, computeTeeDispatch, error) {
	self.calls = append(self.calls, call)
	if self.onInvoke != nil {
		self.onInvoke()
	}
	if _, bounded := ctx.Deadline(); !bounded || dispatch != self.confirmed || dispatch.route != self.pinned ||
		dispatch.opKey == (sidecar.Id{}) || dispatch.lookupId != "recovery" || until.After(self.until) ||
		until.After(self.checks.technicalExpires) || until.After(self.checks.accountExpires) ||
		!self.now.Before(until) || call.ModelId != dispatch.route.modelId ||
		call.InstanceId != dispatch.instance || sha256.Sum256([]byte(call.E2eNonce)) != dispatch.nonceHash ||
		call.Stream != self.header.Stream || !slices.Equal(call.Envelope, []byte{255, 0, 1}) {
		return nil, computeTeeDispatch{}, errTestTeeUnavailable
	}
	self.submitted = dispatch
	if self.fault == "crossed-submission" {
		self.submitted.opKey[0]++
	}
	self.response = &computeInferRelayTestBody{Reader: strings.NewReader(self.body)}
	if self.respond != nil {
		self.response = self.respond()
	}
	reply := &ComputeInvokeStream{Body: self.response, RequestId: "served"}
	if self.fault == "transport" {
		return reply, self.submitted, errTestTeeUnavailable
	}
	return reply, self.submitted, ctx.Err()
}

// No live authorities. All dates, prices, ids and account units are synthetic.
func newTestTeeRelay(t *testing.T) *testTeeRelay {
	t.Helper()
	now := time.Date(2027, time.January, 5, 1, 0, 0, 0, time.UTC)
	ledger := newTestComputeUsdcAccount(ComputeProviderIdChutes)
	ledger.readBalance(now, 100)
	request := computeTeeRequest{networkId: sidecar.Id{1}, sidecarId: sidecar.Id{2}, requestId: sidecar.Id{3},
		agentId: sidecar.Id{4}, model: "chutes-test-model-27b-low", catalogVersion: 7}
	route := computeTeeRoute{
		modelId:   "chute-test-0001",
		instances: sidecar.ComputePolicyTeeEndpoint{Host: "fixture.invalid", Path: "/instances/chute-test-0001"},
		invoke:    sidecar.ComputePolicyTeeEndpoint{Host: "fixture.invalid", Path: "/e2e/invoke"},
		envelope:  "synthetic",
	}
	self := &testTeeRelay{
		now: now, policy: testChutesUsdcTeePolicy(now), pinned: route,
		caller: &ComputeCaller{NetworkId: request.networkId, SidecarId: request.sidecarId},
		accountStore: &testTeeAccountHistory{testChutesUsdcStore: newTestChutesUsdcStore(ledger),
			reservations: map[operator.Id]computeUsdcUnits{}},
		until: now.Add(time.Minute),
		terms: computeTeeTerms{request: request, policyVersion: 1, route: route, account: ledger.ref,
			contractId: "prices", billingScope: "billing", until: now.Add(time.Hour),
			contextWindow: 1000, maxOutput: 200, inputPrice: 1_000_000, cachedPrice: 500_000,
			outputPrice: 2_000_000, reserveUnits: 8},
		keys: []*ComputeInstanceKey{
			{InstanceId: "first", E2ePublicKey: []byte{3}, Nonces: []string{"same", "second"}},
			{InstanceId: "other", E2ePublicKey: []byte{4}, Nonces: []string{"same"}},
		},
		header: &protocol.ComputeInferHeader{RequestId: request.requestId[:], AgentId: request.agentId[:],
			Model: request.model, CatalogVersion: request.catalogVersion, InstanceId: "first", E2ENonce: "same",
			MaxInputTokens: 1, MaxOutputTokens: 1, Stream: true},
		body: "event: sealed\ndata: opaque\n\n",
		checks: testChutesUsdcAuthorities{account: ledger.ref, technical: ledger.ref,
			accountExpires: now.Add(time.Hour), technicalExpires: now.Add(time.Hour),
			technicalModel: "test-model-27b", technicalModelId: route.modelId},
	}
	self.policy.Providers[0].Transport = &sidecar.ComputePolicyTeeTransport{
		InstanceList: sidecar.ComputePolicyTeeEndpoint{Host: route.instances.Host, Path: "/instances/{model}"},
		Invoke:       route.invoke, Envelope: route.envelope, BindingScheme: sidecar.ComputePolicySchemeChutesE2e,
		InvokeHeaders: []string{"x-chute-id", "x-instance-id", "x-e2e-nonce", "x-e2e-stream"},
	}
	self.operations.now = func() time.Time { return self.now }
	gate := self.checks.gate(ledger.ref, self.operations.now)
	settings := DefaultComputeChutesUsdcSettings()
	settings.AccountId, settings.UnitId = ledger.ref.accountId, ledger.ref.unitId
	account, err := newComputeChutesUsdcAccount(&computeChutesUsdcAccountArgs{
		settings: settings, now: self.operations.now, policy: func() *sidecar.ComputePolicy { return self.policy },
		store: self.accountStore, verifyAccount: gate.verifyAccount, verifyTechnicalGate: gate.verifyTechnicalGate,
	})
	if err != nil {
		t.Fatal(err)
	}
	self.broker = computeTeeBroker{settings: *DefaultComputeTeeBrokerSettings(), now: self.operations.now,
		account: account, operations: &self.operations, authority: self, adapter: self}
	return self
}

// Exercise the actual private orchestration, including the bounded downstream writer and SSE relay.
func (self *testTeeRelay) run(t *testing.T) (*computeTeeCharge, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), self.broker.settings.InvokeTimeout)
	defer cancel()
	recorder := httptest.NewRecorder()
	writer := &computeInferRelayTestWriter{ResponseRecorder: recorder}
	guarded := newComputeInferRelayTestRequest(ctx, &computeInferTestDeadlineWriter{ResponseWriter: writer})
	guarded.Caller = self.caller
	guarded.engine.deps = &ComputeEngineDeps{testPaymentStopped: func(context.Context) (bool, error) { return false, nil }}
	_, downstream := readComputeInferRequest(guarded)
	if downstream == nil {
		t.Fatal("could not read the sealed request")
	}
	admitted, refusal, err := self.broker.admitInvocation(ctx, self.terms.request, self.header, []byte{255, 0, 1}, guarded)
	self.refusal = refusal
	if err != nil {
		return nil, err
	}
	var result *computeTeeCharge
	err = downstream.serve(func(stream *ComputeStream) error {
		var err error
		result, err = self.broker.invoke(ctx, admitted, stream)
		return err
	})
	if err == nil && recorder.Body.String() != self.body {
		t.Fatal("the bounded relay changed a successful response")
	}
	return result, err
}

// Seed all eligible grants before any device selection.
func (self *testTeeRelay) prepare(t *testing.T) {
	t.Helper()
	prepared, err := self.broker.prepare(context.Background(), self.terms.request)
	keys := prepared.instances
	if err != nil || len(keys) != 2 || len(self.operations.grants) != 3 || !prepared.expires.Equal(self.until) ||
		prepared.policyVersion != self.terms.policyVersion {
		t.Fatalf("prepare failed or omitted grants: %v", err)
	}
	keys[0].E2ePublicKey[0] = 99
	keys[0].Nonces[0] = "changed"
	if self.operations.grants[0].keyHash != sha256.Sum256([]byte{3}) || self.keys[0].Nonces[0] != "same" {
		t.Fatal("mutable prepare bytes escaped into the grant")
	}
}

// Incomplete replies, stale authority and failed atomic publication expose no partial grant.
func TestComputeTeePrepareRequiresCompleteTrustedBatch(t *testing.T) {
	for _, change := range []func(*testTeeRelay){
		func(w *testTeeRelay) { w.broker.operations = nil },
		func(w *testTeeRelay) { w.broker.account.store = nil },
		func(w *testTeeRelay) { w.broker.account.store = w.accountStore.testChutesUsdcStore },
		func(w *testTeeRelay) { w.broker.settings.PrepareTimeout = 0 },
		func(w *testTeeRelay) { w.broker.settings.Instances.InstanceMaxCount = 1 },
		func(w *testTeeRelay) { w.checks.technicalFail = true },
		func(w *testTeeRelay) { w.fault = "partial" },
		func(w *testTeeRelay) { w.fault = "denied" },
		func(w *testTeeRelay) { w.operations.fault = "issue" },
		func(w *testTeeRelay) { w.until = time.Time{} },
		func(w *testTeeRelay) { w.until = w.now },
		func(w *testTeeRelay) { w.keys = nil },
		func(w *testTeeRelay) { w.keys[1].Nonces = nil },
		func(w *testTeeRelay) { w.pinned.instances.Host = "other.invalid" },
		func(w *testTeeRelay) { w.policy.Providers[0].Transport.Invoke.Path = "/other" },
	} {
		w := newTestTeeRelay(t)
		change(w)
		prepared, err := w.broker.prepare(context.Background(), w.terms.request)
		if err == nil || prepared.instances != nil || !prepared.expires.IsZero() || len(w.operations.grants) != 0 {
			t.Fatal("a partial or unauthorized prepare escaped")
		}
	}
}

// A nonce is scoped by provider and instance, independent of the request it was first assigned to.
func TestComputeTeePrepareCannotReassignNonce(t *testing.T) {
	w := newTestTeeRelay(t)
	w.prepare(t)
	w.terms.request.requestId = sidecar.Id{7}
	w.keys[0].Nonces = []string{"fresh"}
	if prepared, err := w.broker.prepare(context.Background(), w.terms.request); err == nil || prepared.instances != nil || len(w.operations.grants) != 3 {
		t.Fatal("a conflict in the last instance partially committed the fresh first instance")
	}
}

// Two replicas spending distinct grants for the same request still get just one dispatch right.
func TestComputeTeePrepareConsumesRequestOnceAcrossReplicas(t *testing.T) {
	w := newTestTeeRelay(t)
	w.prepare(t)
	first, second := w.broker, w.broker
	start := make(chan struct{})
	results := make(chan error, 2)
	for i, broker := range []*computeTeeBroker{&first, &second} {
		go func() {
			<-start
			_, err := broker.consume(context.Background(), w.operations.grants[i].pick)
			results <- err
		}()
	}
	close(start)
	a, b := <-results, <-results
	if (a == nil) == (b == nil) || w.operations.op.opKey == (sidecar.Id{}) {
		t.Fatal("atomic request consumption did not yield exactly one winner")
	}
}

// The TEE broker's settings validate as written, and each bound, limit or timeout that no broker could serve under is
// refused by the settings, by the engine's settings that carry them, at the engine's start and by the broker's own
// readiness. The engine hands its own TEE settings to the broker, the defaults where it names none.
func TestComputeTeeBrokerSettingsValidate(t *testing.T) {
	if err := DefaultComputeTeeBrokerSettings().Validate(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(DefaultComputeEngineSettings().TeeBroker, DefaultComputeTeeBrokerSettings()) {
		t.Fatal("the engine's defaults carry other TEE settings than the broker's defaults")
	}
	fixture := newComputeFixture(t, nil)
	for i, change := range []func(settings *ComputeTeeBrokerSettings){
		func(settings *ComputeTeeBrokerSettings) { settings.Instances.InstanceMaxCount = 0 },
		func(settings *ComputeTeeBrokerSettings) { settings.Instances.NonceMaxCount = -1 },
		func(settings *ComputeTeeBrokerSettings) { settings.Instances.ValueMaxByteCount = 0 },
		func(settings *ComputeTeeBrokerSettings) { settings.IdMaxByteCount = 0 },
		func(settings *ComputeTeeBrokerSettings) { settings.HeaderMaxByteCount = -1 },
		func(settings *ComputeTeeBrokerSettings) { settings.EnvelopeMaxByteCount = 0 },
		func(settings *ComputeTeeBrokerSettings) { settings.FrameMaxByteCount = 0 },
		func(settings *ComputeTeeBrokerSettings) { settings.AnswerMaxByteCount = 0 },
		func(settings *ComputeTeeBrokerSettings) { settings.PrepareTimeout = 0 },
		func(settings *ComputeTeeBrokerSettings) { settings.InvokeTimeout = -time.Second },
		func(settings *ComputeTeeBrokerSettings) { settings.SettleTimeout = 0 },
		func(settings *ComputeTeeBrokerSettings) { settings.UnpaidCallMaxCount = 0 },
		func(settings *ComputeTeeBrokerSettings) { settings.UnpaidCallWindow = 0 },
	} {
		settings := DefaultComputeTeeBrokerSettings()
		change(settings)
		if settings.Validate() == nil {
			t.Errorf("change %d validated: %+v", i, settings)
		}
		engineSettings := DefaultComputeEngineSettings()
		engineSettings.TeeBroker = settings
		if engineSettings.Validate() == nil {
			t.Errorf("an engine's settings with change %d validated", i)
		}
		if engine, err := NewComputeEngine(context.Background(), fixture.host, engineSettings, &ComputeEngineDeps{}); err == nil || engine != nil {
			t.Errorf("an engine started with change %d", i)
		}
		w := newTestTeeRelay(t)
		w.broker.settings = *settings
		if w.broker.ready() {
			t.Errorf("a broker with change %d is ready", i)
		}
	}
	// the smallest bounds still serve: an answer shorter than the longest frame bounds the relay first
	edge := DefaultComputeTeeBrokerSettings()
	edge.IdMaxByteCount, edge.HeaderMaxByteCount, edge.EnvelopeMaxByteCount, edge.AnswerMaxByteCount = 1, 1, 1, 1
	if err := edge.Validate(); err != nil {
		t.Fatal(err)
	}

	engine := &ComputeEngine{settings: &ComputeEngineSettings{}}
	if !reflect.DeepEqual(engine.teeBrokerSettings(), DefaultComputeTeeBrokerSettings()) {
		t.Fatal("an engine that names no TEE settings did not take the defaults")
	}
	engine.settings.TeeBroker = edge
	if engine.teeBrokerSettings() != edge {
		t.Fatal("an engine did not hand the broker its own TEE settings")
	}
}
