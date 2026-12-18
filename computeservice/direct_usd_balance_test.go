package computeservice

// The provider paid directly in US dollars, through its normal entries (TEE-LAUNCH-M12B's teep-m12b-direct-usd;
// INTEGRATION's TEEP-6): synthetic calls to POST /v1/infer through the engine's route and guard, with a stand-in for
// the TEE path's relay that admits and settles each through the account; compute_direct_topup's Run over a fake
// account at the provider whose transfers credit after a delay, or never, and a fake treasury an operator records
// transfers in; and compute_reconcile's direct step over the calls' charges and the provider's bill
// (direct_usd_reconcile_test.go). The provider is a synthetic stand-in under the reference provider's slug.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A dollar in nano-USD.
const testDirectUsdDollar = int64(1_000_000_000)

var errTestDirectUsd = errors.New("test direct usd: the fake did not answer")

// One call in the account's records.
type testDirectUsdRequest struct {
	heldNanoUsd   int64
	servedNanoUsd int64
	settledAt     time.Time
	settled       bool
	released      bool
	reflected     bool
}

// The account's records in memory, standing in for the durable store no deployment has yet: each method one
// transaction under one lock.
type testDirectUsdStore struct {
	stateLock    sync.Mutex
	account      computeDirectUsdAccountRef
	balance      *computeDirectUsdBalance
	exposure     computeDirectUsdExposure
	pause        *computeDirectUsdPause
	requestHolds map[operator.Id]*testDirectUsdRequest
	failing      bool
}

func newTestDirectUsdStore(account computeDirectUsdAccountRef) *testDirectUsdStore {
	return &testDirectUsdStore{
		account:      account,
		exposure:     computeDirectUsdExposure{account: account},
		requestHolds: map[operator.Id]*testDirectUsdRequest{},
	}
}

func (self *testDirectUsdStore) hold(ctx context.Context, account computeDirectUsdAccountRef, requestId operator.Id, holdNanoUsd int64,
	check func(state computeDirectUsdAccountState) error) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failing {
		return errTestDirectUsd
	}
	if account != self.account {
		return errComputeDirectUsdInput
	}
	if _, exists := self.requestHolds[requestId]; exists {
		return errComputeDirectUsdRequestHeld
	}
	if err := check(computeDirectUsdAccountState{balance: self.balance, exposure: self.exposure, pause: self.pause}); err != nil {
		return err
	}
	self.requestHolds[requestId] = &testDirectUsdRequest{heldNanoUsd: holdNanoUsd}
	self.exposure.heldNanoUsd += holdNanoUsd
	return nil
}

func (self *testDirectUsdStore) settle(ctx context.Context, account computeDirectUsdAccountRef, requestId operator.Id, servedNanoUsd int64,
	settledAt time.Time) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failing {
		return errTestDirectUsd
	}
	request, exists := self.requestHolds[requestId]
	if account != self.account || !exists || request.released {
		return errComputeDirectUsdRequestNotHeld
	}
	if request.settled {
		if request.servedNanoUsd == servedNanoUsd {
			return nil
		}
		return errComputeDirectUsdRequestSettled
	}
	self.exposure.heldNanoUsd -= request.heldNanoUsd
	self.exposure.unreflectedNanoUsd += servedNanoUsd
	request.settled, request.servedNanoUsd, request.settledAt = true, servedNanoUsd, settledAt
	return nil
}

func (self *testDirectUsdStore) release(ctx context.Context, account computeDirectUsdAccountRef, requestId operator.Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failing {
		return errTestDirectUsd
	}
	request, exists := self.requestHolds[requestId]
	if account != self.account || !exists || request.settled || request.released {
		return errComputeDirectUsdRequestNotHeld
	}
	self.exposure.heldNanoUsd -= request.heldNanoUsd
	request.released = true
	return nil
}

func (self *testDirectUsdStore) observeBalance(ctx context.Context, balance computeDirectUsdBalance, reflectedBefore time.Time) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failing {
		return errTestDirectUsd
	}
	if balance.account != self.account {
		return errComputeDirectUsdInput
	}
	if self.balance == nil || self.balance.observedAt.Before(balance.observedAt) {
		self.balance = &balance
	}
	for _, request := range self.requestHolds {
		if request.settled && !request.reflected && request.settledAt.Before(reflectedBefore) {
			request.reflected = true
			self.exposure.unreflectedNanoUsd -= request.servedNanoUsd
		}
	}
	return nil
}

func (self *testDirectUsdStore) setPause(ctx context.Context, account computeDirectUsdAccountRef, pause *computeDirectUsdPause) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failing {
		return errTestDirectUsd
	}
	if account != self.account {
		return errComputeDirectUsdInput
	}
	self.pause = pause
	return nil
}

// The exposure as the store holds it.
func (self *testDirectUsdStore) state() (computeDirectUsdExposure, *computeDirectUsdPause) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.exposure, self.pause
}

// A transfer URnetwork sent the provider, as the provider's account sees it.
type testDirectUsdTransfer struct {
	paymentId     operator.Id
	amountNanoUsd int64
	sentAt        time.Time
	credited      bool
	creditedAt    time.Time
}

// URnetwork's account at the provider, as the provider keeps it: its balance, debited by every call it serves and
// credited with each transfer creditDelay after it was sent, less creditShortNanoUsd, or never where creditDelay is
// negative; and its usage records, by URnetwork's request id, on the day each is billed.
type testDirectUsdProvider struct {
	ComputeProviderBase
	stateLock          sync.Mutex
	now                func() time.Time
	balanceNanoUsd     int64
	balanceErr         error
	creditDelay        time.Duration
	creditShortNanoUsd int64
	transfers          []*testDirectUsdTransfer
	billDayRecords     map[time.Time][]*ComputeDirectUsdUsage
	requestIdRecords   map[operator.Id]*ComputeDirectUsdUsage
	lookups            []operator.Id
}

func newTestDirectUsdProvider(now func() time.Time) *testDirectUsdProvider {
	return &testDirectUsdProvider{
		ComputeProviderBase: ComputeProviderBase{ProviderId: ComputeProviderIdReference},
		now:                 now,
		creditDelay:         48 * time.Hour,
		billDayRecords:      map[time.Time][]*ComputeDirectUsdUsage{},
		requestIdRecords:    map[operator.Id]*ComputeDirectUsdUsage{},
	}
}

// See ComputeProvider: the account's balance, each transfer due credited first.
func (self *testDirectUsdProvider) Balance(ctx context.Context) (operator.NanoCents, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.balanceErr != nil {
		return 0, self.balanceErr
	}
	now := self.now()
	for _, transfer := range self.transfers {
		if !transfer.credited && 0 <= self.creditDelay && !now.Before(transfer.sentAt.Add(self.creditDelay)) {
			transfer.credited, transfer.creditedAt = true, now
			self.balanceNanoUsd += transfer.amountNanoUsd - self.creditShortNanoUsd
		}
	}
	return self.balanceNanoUsd, nil
}

// The provider receives a transfer.
func (self *testDirectUsdProvider) receive(paymentId operator.Id, amountNanoUsd int64, sentAt time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.transfers = append(self.transfers, &testDirectUsdTransfer{paymentId: paymentId, amountNanoUsd: amountNanoUsd, sentAt: sentAt})
}

// The provider serves a call: its account is debited, and record kept and billed, count times, on the day of at.
func (self *testDirectUsdProvider) serve(record *ComputeDirectUsdUsage, at time.Time, count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.balanceNanoUsd -= record.ChargeNanoUsd
	self.requestIdRecords[record.RequestId] = record
	day := model.ComputeUtcDay(at)
	for range count {
		self.billDayRecords[day] = append(self.billDayRecords[day], record)
	}
}

// See ComputeDirectUsdUsageSource.
func (self *testDirectUsdProvider) RequestUsage(ctx context.Context, requestId operator.Id) (*ComputeDirectUsdUsage, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lookups = append(self.lookups, requestId)
	if record, exists := self.requestIdRecords[requestId]; exists {
		return record, nil
	}
	return &ComputeDirectUsdUsage{RequestId: requestId, State: ComputeUsageUnknown}, nil
}

// See ComputeDirectUsdUsageSource.
func (self *testDirectUsdProvider) BilledDay(ctx context.Context, dayStart time.Time, maxCount int) ([]*ComputeDirectUsdUsage, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	records := self.billDayRecords[model.ComputeUtcDay(dayStart)]
	if maxCount < len(records) {
		return nil, errTestDirectUsd
	}
	return slices.Clone(records), nil
}

// The treasury's rows in memory: the balance reads and the recorded payments.
type testDirectUsdTreasury struct {
	stateLock   sync.Mutex
	balances    []*model.ComputeProviderLedgerEntry
	paymentList []*model.ComputePayment
	failing     bool
}

func (self *testDirectUsdTreasury) appendBalance(ctx context.Context, entry *model.ComputeProviderLedgerEntry) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failing {
		return errTestDirectUsd
	}
	self.balances = append(self.balances, entry)
	return nil
}

// The uncredited first, then the newest, as compute_payout's read orders them.
func (self *testDirectUsdTreasury) payments(ctx context.Context, maxCount int) ([]*model.ComputePayment, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failing {
		return nil, errTestDirectUsd
	}
	payments := slices.Clone(self.paymentList)
	slices.SortStableFunc(payments, func(a *model.ComputePayment, b *model.ComputePayment) int {
		if a.Credited() != b.Credited() {
			if a.Credited() {
				return 1
			}
			return -1
		}
		return b.PaidTime.Compare(a.PaidTime)
	})
	return payments[:min(len(payments), maxCount)], nil
}

// An operator records a payment.
func (self *testDirectUsdTreasury) record(payment *model.ComputePayment) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.paymentList = append(self.paymentList, payment)
}

// An operator marks paymentId credited.
func (self *testDirectUsdTreasury) credit(paymentId operator.Id, creditedNanoUsd int64, creditedAt time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, payment := range self.paymentList {
		if payment.PaymentId == paymentId && !payment.Credited() {
			payment.CreditedTime, payment.CreditedNanoUsd = &creditedAt, &creditedNanoUsd
		}
	}
}

// The newest balance read.
func (self *testDirectUsdTreasury) newestBalance() *model.ComputeProviderLedgerEntry {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.balances) == 0 {
		return nil
	}
	return self.balances[len(self.balances)-1]
}

// A synthetic call to the stand-in route.
type testDirectUsdCall struct {
	RequestId []byte `json:"request_id"`
}

// The engine, the account, the provider's account, the treasury and the jobs over them.
type testDirectUsdWorld struct {
	t        *testing.T
	fixture  *computeFixture
	metrics  *sidecartest.FakeMetrics
	settings *ComputeDirectUsdSettings
	payment  ComputeProviderPayment
	provider *testDirectUsdProvider
	store    *testDirectUsdStore
	treasury *testDirectUsdTreasury
	charges  *testDirectUsdCharges
	account  *ComputeDirectUsdAccount
	job      *ComputeDirectUsdTopUpJob

	// the payment stop, as its reader answers; a nil reader where noStopReader
	stopped      bool
	stopErr      error
	noStopReader bool
	// the forecast's daily cost
	dailyNanoUsd int64
	// the next call's hold, its cost as the broker settles it, its tokens, and what the provider bills for it: its
	// tokens where billedUnits is set, none where unbilled, twice where billedTwice
	holdNanoUsd   int64
	servedNanoUsd int64
	units         model.ComputeUnits
	billedUnits   *model.ComputeUnits
	unbilled      bool
	billedTwice   bool
	// calls admitted and left running, settled by finish
	running           bool
	runningRequestIds []operator.Id
	invokedRequestIds []operator.Id
}

func newTestDirectUsdWorld(t *testing.T, editSettings func(settings *ComputeDirectUsdSettings)) *testDirectUsdWorld {
	self := &testDirectUsdWorld{
		t:             t,
		metrics:       sidecartest.NewFakeMetrics(nil),
		payment:       ComputeProviderPayment{Method: ComputeProviderPaymentApiKey},
		treasury:      &testDirectUsdTreasury{},
		charges:       newTestDirectUsdCharges(),
		dailyNanoUsd:  400 * testDirectUsdDollar,
		holdNanoUsd:   1 * testDirectUsdDollar,
		servedNanoUsd: 400_000_000,
		units:         model.ComputeUnits{InputTokens: 1000, OutputTokens: 200},
	}
	self.fixture = newComputeFixture(t, &computeFixtureOptions{
		handlers: map[string]ComputeHandler{ComputeRouteInfer: self.serveInfer},
	})
	self.settings = DefaultComputeDirectUsdSettings()
	self.settings.Provider = ComputeProviderIdReference
	self.settings.AccountId = "test-direct-account"
	self.settings.RailLead = 48 * time.Hour
	if editSettings != nil {
		editSettings(self.settings)
	}
	self.provider = newTestDirectUsdProvider(self.fixture.clock.Now)
	self.store = newTestDirectUsdStore(self.settings.account())
	self.rebuild()
	return self
}

// The account and the job over the world's settings and payment.
func (self *testDirectUsdWorld) rebuild() {
	self.t.Helper()
	paymentStopped := func(ctx context.Context) (bool, error) {
		return self.stopped, self.stopErr
	}
	if self.noStopReader {
		paymentStopped = nil
	}
	account, err := newComputeDirectUsdAccount(&computeDirectUsdAccountArgs{
		settings:       self.settings,
		payment:        self.payment,
		now:            self.fixture.clock.Now,
		paymentStopped: paymentStopped,
		store:          self.store,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.account = account
	job, err := NewComputeDirectUsdTopUpJob(&ComputeDirectUsdTopUpJobArgs{
		Provider: self.provider,
		Payment:  self.payment,
		Forecast: func(ctx context.Context, now time.Time) (*ComputeTreasuryForecast, error) {
			return NewComputeTreasuryForecast(ComputeProviderIdReference, now, nil, 0, self.dailyNanoUsd, nil), nil
		},
		Settings:     self.settings,
		Clock:        self.fixture.clock,
		Metrics:      self.metrics,
		store:        self.store,
		testTreasury: self.treasury,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.job = job
}

// The stand-in for POST /v1/infer's part that the TEE path's relay holds for the provider: admit, serve, settle.
func (self *testDirectUsdWorld) serveInfer(request *ComputeRequest) {
	body, ok := request.ReadBody()
	if !ok {
		return
	}
	call := &testDirectUsdCall{}
	if err := json.Unmarshal(body, call); err != nil {
		request.RefuseCode(ComputeRefusalInvalid)
		return
	}
	requestId, err := sidecar.IdFromBytes(call.RequestId)
	if err != nil {
		request.RefuseCode(ComputeRefusalInvalid)
		return
	}
	if refusal := self.account.Admit(request.Ctx, requestId, self.holdNanoUsd); refusal != nil {
		request.Refuse(refusal)
		return
	}
	self.invokedRequestIds = append(self.invokedRequestIds, requestId)
	if self.running {
		self.runningRequestIds = append(self.runningRequestIds, requestId)
		request.Reply(nil)
		return
	}
	if err := self.finish(request.Ctx, requestId); err != nil {
		request.Unavailable()
		return
	}
	request.Reply(nil)
}

// The provider serves requestId, and the broker settles it at its cost and books its charge.
func (self *testDirectUsdWorld) finish(ctx context.Context, requestId operator.Id) error {
	now := self.fixture.clock.Now()
	if !self.unbilled {
		billedUnits := self.units
		if self.billedUnits != nil {
			billedUnits = *self.billedUnits
		}
		count := 1
		if self.billedTwice {
			count = 2
		}
		self.provider.serve(&ComputeDirectUsdUsage{
			RequestId:         requestId,
			ProviderRequestId: "test-provider-" + requestId.String(),
			State:             ComputeUsageFinished,
			Units:             billedUnits,
			ChargeNanoUsd:     self.servedNanoUsd,
		}, now, count)
	}
	if err := self.account.Settle(ctx, requestId, self.servedNanoUsd); err != nil {
		return err
	}
	self.charges.add(&ComputeDirectUsdCharge{RequestId: requestId, Units: self.units, CostNanoUsd: self.servedNanoUsd, StartTime: now})
	return nil
}

// One synthetic call under requestId, through the engine's route and guard.
func (self *testDirectUsdWorld) call(requestId sidecar.Id) *httptest.ResponseRecorder {
	self.t.Helper()
	body, err := json.Marshal(&testDirectUsdCall{RequestId: requestId.Bytes()})
	if err != nil {
		self.t.Fatal(err)
	}
	return self.fixture.serve("POST", "/v1/infer", self.fixture.token(), string(body), nil)
}

// Fails unless the call under requestId was admitted.
func (self *testDirectUsdWorld) requireAdmitted(requestId sidecar.Id) {
	self.t.Helper()
	recorder := self.call(requestId)
	if recorder.Code != http.StatusOK {
		self.t.Fatalf("the call %s answered %d %s, want it admitted", requestId, recorder.Code, recorder.Body.String())
	}
}

// Fails unless recorder refused capacity for reason with the retry time retryAfter, and the provider got nothing new.
func (self *testDirectUsdWorld) requireCapacity(recorder *httptest.ResponseRecorder, reason string, retryAfter string) {
	self.t.Helper()
	invokedCount := len(self.invokedRequestIds)
	requireComputeRefusal(self.t, recorder, http.StatusServiceUnavailable, ComputeRefusalCapacity)
	if got := testComputeRefusalReason(recorder); got != reason {
		self.t.Fatalf("capacity for %q, want %q", got, reason)
	}
	if got := recorder.Header().Get("Retry-After"); got != retryAfter {
		self.t.Fatalf("Retry-After %q, want %q", got, retryAfter)
	}
	if len(self.invokedRequestIds) != invokedCount {
		self.t.Fatalf("the provider got %d calls, want %d", len(self.invokedRequestIds), invokedCount)
	}
}

// compute_direct_topup's run, failing on an error.
func (self *testDirectUsdWorld) runJob() *ComputeDirectUsdTopUpRun {
	self.t.Helper()
	run, err := self.job.run(self.fixture.ctx)
	if err != nil {
		self.t.Fatalf("compute_direct_topup: %v", err)
	}
	return run
}

// The pages of kind so far.
func (self *testDirectUsdWorld) pages(kind string) int {
	return int(self.metrics.Value("urnetwork_compute_alarms_total", kind))
}

// An operator sends amountNanoUsd by the rail and records it.
func (self *testDirectUsdWorld) operatorSends(reference string, amountNanoUsd int64) *model.ComputePayment {
	now := self.fixture.clock.Now()
	code, _ := ComputeProviderCodeOf(ComputeProviderIdReference)
	payment := &model.ComputePayment{
		PaymentId:     sidecar.NewId(),
		Provider:      int16(code),
		Method:        model.ComputePaymentMethodCard,
		AmountNanoUsd: amountNanoUsd,
		Reference:     reference,
		RecordedBy:    "test-operator",
		Reason:        "the account's top-up page",
		PaidTime:      now,
		RecordTime:    now,
	}
	self.provider.receive(payment.PaymentId, amountNanoUsd, now)
	self.treasury.record(payment)
	return payment
}

// An operator marks credited each transfer the provider's account shows credited.
func (self *testDirectUsdWorld) operatorRecordsCredits() {
	self.provider.stateLock.Lock()
	transfers := slices.Clone(self.provider.transfers)
	short := self.provider.creditShortNanoUsd
	self.provider.stateLock.Unlock()
	for _, transfer := range transfers {
		if transfer.credited {
			self.treasury.credit(transfer.paymentId, transfer.amountNanoUsd-short, transfer.creditedAt)
		}
	}
}

// The provider's account holds balanceNanoUsd, and the job reads it.
func (self *testDirectUsdWorld) readBalance(balanceNanoUsd int64) *ComputeDirectUsdTopUpRun {
	self.t.Helper()
	self.provider.stateLock.Lock()
	self.provider.balanceNanoUsd = balanceNanoUsd
	self.provider.stateLock.Unlock()
	return self.runJob()
}

// TEEP-6 step 1: $400 a day and two days of lead time give a $1,400 floor and a $2,000 target; under the floor the job
// asks for the transfer raising the account to the target, writes no payment itself, and asks nothing more while a
// recorded transfer lifts the account to the floor.
func TestComputeDirectUsdTopUpAsksForTheBandsTransfer(t *testing.T) {
	world := newTestDirectUsdWorld(t, nil)

	run := world.readBalance(1500 * testDirectUsdDollar)
	if !run.Configured || run.Plan.Status != ComputeDirectUsdFundingSufficient || run.AskNanoUsd != 0 ||
		run.Plan.AlertBelowNanoUsd != 1400*testDirectUsdDollar || run.Plan.TargetNanoUsd != 2000*testDirectUsdDollar {
		t.Fatalf("in the band: %+v", run)
	}
	if world.pages(ComputeAlarmDirectUsdTopUp) != 0 {
		t.Fatal("a balance in the band paged")
	}
	balance := world.treasury.newestBalance()
	if balance == nil || balance.AmountNanoUsd != 1500*testDirectUsdDollar || balance.Kind != model.ComputeProviderLedgerBalance ||
		balance.EntryTime != world.fixture.clock.Now() || run.Plan.BalanceEntryId != balance.EntryId {
		t.Fatalf("the balance row %+v for %+v", balance, run.Plan)
	}

	world.fixture.clock.Advance(time.Hour)
	run = world.readBalance(1390 * testDirectUsdDollar)
	if run.Plan.Status != ComputeDirectUsdFundingTopUp || run.AskNanoUsd != 610*testDirectUsdDollar || world.pages(ComputeAlarmDirectUsdTopUp) != 1 {
		t.Fatalf("under the floor: %+v, %d pages", run, world.pages(ComputeAlarmDirectUsdTopUp))
	}
	if payments, _ := world.treasury.payments(world.fixture.ctx, 10); len(payments) != 0 {
		t.Fatalf("the job recorded %d payments, want none: an operator sends and records the transfer", len(payments))
	}

	world.operatorSends("test-transfer-1", run.AskNanoUsd)
	world.fixture.clock.Advance(time.Hour)
	run = world.readBalance(1380 * testDirectUsdDollar)
	if run.InFlightNanoUsd != 610*testDirectUsdDollar || run.AskNanoUsd != 0 || world.pages(ComputeAlarmDirectUsdTopUp) != 1 {
		t.Fatalf("a transfer in flight: %+v, %d pages", run, world.pages(ComputeAlarmDirectUsdTopUp))
	}
	world.fixture.clock.Advance(time.Hour)
	run = world.readBalance(700 * testDirectUsdDollar)
	if run.AskNanoUsd != 690*testDirectUsdDollar || world.pages(ComputeAlarmDirectUsdTopUp) != 2 {
		t.Fatalf("a transfer in flight short of the floor: %+v", run)
	}
}

// The fake account credits a transfer two days after it is sent, within the rail's lead time plus two days: calls run
// throughout, and the credit, once recorded, leaves nothing in flight.
func TestComputeDirectUsdDelayedFundingStopsNothing(t *testing.T) {
	world := newTestDirectUsdWorld(t, nil)
	world.readBalance(1390 * testDirectUsdDollar)
	sent := world.operatorSends("test-transfer-1", 610*testDirectUsdDollar)
	for hour := range 49 {
		world.requireAdmitted(testComputeId("delayed-call-" + strconv.Itoa(hour)))
		world.fixture.clock.Advance(time.Hour)
		run := world.runJob()
		if run.Paused != nil {
			t.Fatalf("paused at hour %d by %s, within the transfer's time", hour, run.Paused.PaymentId)
		}
	}
	world.operatorRecordsCredits()
	run := world.runJob()
	if run.InFlightNanoUsd != 0 {
		t.Fatalf("in flight after the credit: %+v", run)
	}
	payments, _ := world.treasury.payments(world.fixture.ctx, 10)
	if len(payments) != 1 || payments[0].PaymentId != sent.PaymentId || !payments[0].Credited() {
		t.Fatalf("the payments %+v", payments)
	}
	if world.pages(ComputeAlarmDirectUsdUncredited) != 0 || world.pages(ComputeAlarmDirectUsdCreditShort) != 0 {
		t.Fatal("a transfer credited in time paged")
	}
}

// A transfer the provider never credits pauses the provider's calls, and pages, once it stands uncredited two days past
// the rail's lead time; calls answer paused, naming no balance, running calls settle, and the credit lifts the pause.
func TestComputeDirectUsdUncreditedTransferPausesCalls(t *testing.T) {
	world := newTestDirectUsdWorld(t, nil)
	world.provider.creditDelay = -1
	world.readBalance(1390 * testDirectUsdDollar)
	world.operatorSends("test-transfer-1", 610*testDirectUsdDollar)

	world.running = true
	world.requireAdmitted(testComputeId("running-call"))
	world.running = false
	world.fixture.clock.Advance(96*time.Hour - time.Second)
	if run := world.runJob(); run.Paused != nil {
		t.Fatalf("paused before the transfer's time: %+v", run)
	}
	world.requireAdmitted(testComputeId("call-before-pause"))

	world.fixture.clock.Advance(time.Second)
	run := world.runJob()
	if run.Paused == nil || world.pages(ComputeAlarmDirectUsdUncredited) != 1 {
		t.Fatalf("not paused at the transfer's time: %+v", run)
	}
	recorder := world.call(testComputeId("call-paused"))
	world.requireCapacity(recorder, ComputeDirectUsdCapacityPaused, "900")
	if body := recorder.Body.String(); strings.Contains(body, "balance") || strings.Contains(body, "transfer") || strings.Contains(body, "account") {
		t.Fatalf("the paused refusal names the account: %s", body)
	}
	// the running call settles, the pause notwithstanding
	if err := world.finish(world.fixture.ctx, world.runningRequestIds[0]); err != nil {
		t.Fatalf("the running call did not settle: %v", err)
	}

	// the provider credits it at last; the operator records the credit, and the next run lifts the pause
	world.provider.creditDelay = 0
	world.fixture.clock.Advance(time.Hour)
	world.runJob()
	world.operatorRecordsCredits()
	if run := world.runJob(); run.Paused != nil {
		t.Fatalf("still paused once credited: %+v", run)
	}
	world.requireAdmitted(testComputeId("call-after-credit"))
}

// A credit below what was sent pages once, and a gamma payment recorded for the provider pages once.
func TestComputeDirectUsdFailedCreditPages(t *testing.T) {
	world := newTestDirectUsdWorld(t, nil)
	world.provider.creditDelay = 0
	world.provider.creditShortNanoUsd = 10 * testDirectUsdDollar
	world.readBalance(1390 * testDirectUsdDollar)
	world.operatorSends("test-transfer-1", 610*testDirectUsdDollar)
	world.fixture.clock.Advance(time.Minute)
	world.runJob()
	world.operatorRecordsCredits()
	world.fixture.clock.Advance(time.Minute)
	world.runJob()
	if world.pages(ComputeAlarmDirectUsdCreditShort) != 1 {
		t.Fatalf("a short credit paged %d times, want once", world.pages(ComputeAlarmDirectUsdCreditShort))
	}
	world.fixture.clock.Advance(2 * time.Hour)
	world.runJob()
	if world.pages(ComputeAlarmDirectUsdCreditShort) != 1 {
		t.Fatal("a short credit paged again past its run")
	}

	gamma := world.operatorSends("test-gamma-1", 5*testDirectUsdDollar)
	gamma.Method = model.ComputePaymentMethodGamma
	world.fixture.clock.Advance(time.Minute)
	if run := world.runJob(); run.InFlightNanoUsd != 0 || world.pages(ComputeAlarmDirectUsdGamma) != 1 {
		t.Fatalf("a gamma payment: %+v, %d pages", run, world.pages(ComputeAlarmDirectUsdGamma))
	}
}

// TEEP-6 step 4 and §10.4: a call whose hold the account, as last read less what it has served since and what it
// holds, cannot cover is refused capacity with the account's retry time; running calls finish; a later read, once the
// served cost has reached it, gives the room back.
func TestComputeDirectUsdInsufficientBalanceRefusesCapacity(t *testing.T) {
	world := newTestDirectUsdWorld(t, nil)
	world.readBalance(2 * testDirectUsdDollar)

	// $2 less each settled call's $0.40 covers three $1 holds, not a fourth
	for index := range 3 {
		world.requireAdmitted(testComputeId("short-call-" + strconv.Itoa(index)))
	}
	exposure, _ := world.store.state()
	if exposure.heldNanoUsd != 0 || exposure.unreflectedNanoUsd != 1_200_000_000 {
		t.Fatalf("the exposure after three calls: %+v", exposure)
	}
	world.requireCapacity(world.call(testComputeId("short-call-refused")), ComputeDirectUsdCapacityAccount, "30")
	// a read sooner than ServedReflectedAfter past the calls leaves their cost in the exposure: the room reads low
	world.fixture.clock.Advance(30 * time.Minute)
	world.readBalance(2 * testDirectUsdDollar)
	if exposure, _ := world.store.state(); exposure.unreflectedNanoUsd != 1_200_000_000 {
		t.Fatalf("a read within the reflection's wait took the calls' cost out: %+v", exposure)
	}
	world.requireCapacity(world.call(testComputeId("short-call-refused-1")), ComputeDirectUsdCapacityAccount, "30")

	// a running call's hold counts too, and it settles whatever the balance says
	world.fixture.clock.Advance(60 * time.Minute)
	world.readBalance(1_500_000_000)
	if exposure, _ := world.store.state(); exposure.unreflectedNanoUsd != 0 {
		t.Fatalf("a read past the reflection's wait left the calls' cost: %+v", exposure)
	}
	world.running = true
	world.requireAdmitted(testComputeId("long-call"))
	world.running = false
	world.requireCapacity(world.call(testComputeId("short-call-refused-2")), ComputeDirectUsdCapacityAccount, "30")
	if err := world.finish(world.fixture.ctx, world.runningRequestIds[0]); err != nil {
		t.Fatalf("the running call did not settle: %v", err)
	}
	if err := world.finish(world.fixture.ctx, world.runningRequestIds[0]); err != nil {
		t.Fatalf("settling the call again at its cost: %v", err)
	}
	world.servedNanoUsd += 1
	if err := world.finish(world.fixture.ctx, world.runningRequestIds[0]); !errors.Is(err, errComputeDirectUsdRequestSettled) {
		t.Fatalf("settling the call at another cost: %v", err)
	}
	world.servedNanoUsd -= 1

	// the read an hour past the calls takes their cost out of the exposure: the balance shows it instead
	world.fixture.clock.Advance(90 * time.Minute)
	world.readBalance(10 * testDirectUsdDollar)
	exposure, _ = world.store.state()
	if exposure.unreflectedNanoUsd != 0 || exposure.heldNanoUsd != 0 {
		t.Fatalf("the exposure after a read past the calls: %+v", exposure)
	}
	world.requireAdmitted(testComputeId("call-after-read"))
}

// A balance as old as BalanceMaxAge, or none, refuses capacity, reason account_stale; a failed read pages and refuses
// once the last read ages out.
func TestComputeDirectUsdStaleBalanceRefusesCapacity(t *testing.T) {
	world := newTestDirectUsdWorld(t, nil)
	world.requireCapacity(world.call(testComputeId("no-balance")), ComputeDirectUsdCapacityAccountStale, "30")

	world.readBalance(1500 * testDirectUsdDollar)
	world.requireAdmitted(testComputeId("fresh-balance"))
	world.fixture.clock.Advance(time.Hour)
	world.provider.balanceErr = errTestDirectUsd
	if _, err := world.job.run(world.fixture.ctx); err == nil || world.pages(ComputeAlarmDirectUsdBalance) != 1 {
		t.Fatalf("a failed read: %v, %d pages", err, world.pages(ComputeAlarmDirectUsdBalance))
	}
	world.requireAdmitted(testComputeId("one-missed-read"))
	world.fixture.clock.Advance(time.Hour)
	world.requireCapacity(world.call(testComputeId("two-missed-reads")), ComputeDirectUsdCapacityAccountStale, "30")
}

// Only a global stop carries paused as its code. An account transfer still refuses capacity.
func (self *testDirectUsdWorld) requirePaused(recorder *httptest.ResponseRecorder) {
	self.t.Helper()
	requireComputeRefusal(self.t, recorder, http.StatusServiceUnavailable, ComputeRefusalPaused)
	if testComputeRefusalReason(recorder) != "" || recorder.Header().Get("Retry-After") != "900" {
		self.t.Fatalf("unexpected pause %s", recorder.Body.String())
	}
}

// TEEP-6 step 5: while the payment stop stands, or cannot be read, the provider's calls answer paused and nothing is
// held; clearing it resumes them.
func TestComputeDirectUsdPaymentStopPausesCalls(t *testing.T) {
	world := newTestDirectUsdWorld(t, nil)
	world.readBalance(1500 * testDirectUsdDollar)

	world.stopped = true
	world.requirePaused(world.call(testComputeId("stopped")))
	world.stopped, world.stopErr = false, errTestDirectUsd
	world.requirePaused(world.call(testComputeId("stop-unread")))
	world.stopErr = nil
	world.noStopReader = true
	world.rebuild()
	world.requirePaused(world.call(testComputeId("no-stop-reader")))
	exposure, _ := world.store.state()
	if exposure.heldNanoUsd != 0 || exposure.unreflectedNanoUsd != 0 {
		t.Fatalf("a stopped call held %+v", exposure)
	}

	world.noStopReader = false
	world.rebuild()
	world.requireAdmitted(testComputeId("cleared"))
}

// No account, a provider this build does not know, or a payment that is not the direct form refuses capacity, reason
// provider, holding nothing.
func TestComputeDirectUsdRefusesWithoutTheDirectProvider(t *testing.T) {
	world := newTestDirectUsdWorld(t, nil)
	world.readBalance(1500 * testDirectUsdDollar)
	for _, payment := range []ComputeProviderPayment{
		{},
		{Method: ComputeProviderPaymentApiKey, Netuid: 64},
		{Method: ComputeProviderPaymentGamma, Netuid: 64},
	} {
		world.payment = payment
		world.rebuild()
		world.requireCapacity(world.call(testComputeId("not-direct")), ComputeDirectUsdCapacityProvider, "30")
		if _, err := world.job.run(world.fixture.ctx); err == nil {
			t.Fatalf("the job ran for the payment %+v", payment)
		}
	}
	world.payment = ComputeProviderPayment{Method: ComputeProviderPaymentApiKey}
	for _, edit := range []func(settings *ComputeDirectUsdSettings){
		func(settings *ComputeDirectUsdSettings) { settings.AccountId = " " },
		func(settings *ComputeDirectUsdSettings) { settings.Provider = "fixture-unknown" },
	} {
		settings := *world.settings
		edit(&settings)
		account, err := newComputeDirectUsdAccount(&computeDirectUsdAccountArgs{settings: &settings, payment: world.payment,
			now: world.fixture.clock.Now, paymentStopped: func(ctx context.Context) (bool, error) { return false, nil }, store: world.store})
		if err != nil {
			t.Fatal(err)
		}
		refusal := account.Admit(world.fixture.ctx, testComputeId("unconfigured"), testDirectUsdDollar)
		if refusal == nil || refusal.Code != ComputeRefusalCapacity || refusal.Reason != ComputeDirectUsdCapacityProvider {
			t.Fatalf("an unconfigured account admitted: %+v", refusal)
		}
	}
	exposure, _ := world.store.state()
	if exposure.heldNanoUsd != 0 {
		t.Fatalf("a refused call held %+v", exposure)
	}
}

// A request held once is refused when reused, an empty one is refused, and a store that does not answer admits
// nothing.
func TestComputeDirectUsdRefusesWhatTheAccountCannotCheck(t *testing.T) {
	world := newTestDirectUsdWorld(t, nil)
	world.readBalance(1500 * testDirectUsdDollar)
	world.requireAdmitted(testComputeId("once"))
	recorder := world.call(testComputeId("once"))
	requireComputeRefusal(t, recorder, http.StatusBadRequest, ComputeRefusalInvalid)
	if got := testComputeRefusalReason(recorder); got != ComputeDirectUsdInvalidRequestReused {
		t.Fatalf("a reused request refused for %q", got)
	}
	if refusal := world.account.Admit(world.fixture.ctx, operator.Id{}, testDirectUsdDollar); refusal == nil ||
		refusal.Reason != ComputeDirectUsdInvalidRequest {
		t.Fatalf("an empty request id: %+v", refusal)
	}
	if refusal := world.account.Admit(world.fixture.ctx, testComputeId("no-hold"), 0); refusal == nil ||
		refusal.Code != ComputeRefusalUnavailable {
		t.Fatalf("a call with no hold: %+v", refusal)
	}
	world.store.failing = true
	recorder = world.call(testComputeId("store-down"))
	requireComputeRefusal(t, recorder, http.StatusServiceUnavailable, ComputeRefusalUnavailable)
	if _, err := world.job.run(world.fixture.ctx); err == nil {
		t.Fatal("the job ran on a store that did not answer")
	}
	world.store.failing = false
	if err := world.account.Release(world.fixture.ctx, testComputeId("never-held")); !errors.Is(err, errComputeDirectUsdRequestNotHeld) {
		t.Fatalf("releasing a call never held: %v", err)
	}
}

// A run whose read of recorded payments is full and holds no credited one may have missed a late transfer: it pauses
// the provider's calls and fails.
func TestComputeDirectUsdTopUpPausesOnAPartialRead(t *testing.T) {
	world := newTestDirectUsdWorld(t, func(settings *ComputeDirectUsdSettings) {
		settings.PaymentReadMaxCount = 2
	})
	world.readBalance(1500 * testDirectUsdDollar)
	world.operatorSends("test-transfer-1", testDirectUsdDollar)
	world.operatorSends("test-transfer-2", testDirectUsdDollar)
	if _, err := world.job.run(world.fixture.ctx); err == nil {
		t.Fatal("a partial read ran")
	}
	if _, pause := world.store.state(); pause == nil {
		t.Fatal("a partial read left the calls running")
	}
	world.requireCapacity(world.call(testComputeId("partial-read")), ComputeDirectUsdCapacityPaused, "900")
}

// A failed payment read pauses new calls even with a fresh balance. A complete read can lift the pause.
func TestComputeDirectUsdTopUpPausesOnPaymentReadError(t *testing.T) {
	world := newTestDirectUsdWorld(t, nil)
	world.readBalance(1500 * testDirectUsdDollar)
	world.requireAdmitted(testComputeId("before-payment-read-error"))

	world.treasury.failing = true
	if err := world.job.Run(world.fixture.ctx); !errors.Is(err, errTestDirectUsd) {
		t.Fatalf("the failed payment read returned %v", err)
	}
	if _, pause := world.store.state(); pause == nil || pause.paymentId != (operator.Id{}) {
		t.Fatalf("the pause for an unreadable transfer history: %+v", pause)
	}
	if world.pages(ComputeAlarmDirectUsdBalance) != 1 {
		t.Fatal("the failed payment read did not page")
	}
	world.requireCapacity(world.call(testComputeId("payment-read-error")), ComputeDirectUsdCapacityPaused, "900")

	world.treasury.failing = false
	world.runJob()
	world.requireAdmitted(testComputeId("after-payment-read-recovered"))
}

// The engine's own account names no provider, payment, stop reader or store: every call through the route is refused
// capacity, reason provider, and the job over the defaults reads nothing.
func TestComputeDirectUsdEngineAccountRefusesEveryCall(t *testing.T) {
	var fixture *computeFixture
	fixture = newComputeFixture(t, &computeFixtureOptions{
		handlers: map[string]ComputeHandler{
			ComputeRouteInfer: func(request *ComputeRequest) {
				account, err := fixture.engine.DirectUsdAccount()
				if err != nil {
					request.Unavailable()
					return
				}
				if refusal := account.Admit(request.Ctx, testComputeId("engine-call"), testDirectUsdDollar); refusal != nil {
					request.Refuse(refusal)
					return
				}
				request.Reply(nil)
			},
		},
	})
	recorder := fixture.serve("POST", "/v1/infer", fixture.token(), "", nil)
	requireComputeRefusal(t, recorder, http.StatusServiceUnavailable, ComputeRefusalCapacity)
	if got := testComputeRefusalReason(recorder); got != ComputeDirectUsdCapacityProvider {
		t.Fatalf("the engine's account refused for %q", got)
	}
	job, err := NewComputeDirectUsdTopUpJob(&ComputeDirectUsdTopUpJobArgs{Clock: fixture.clock})
	if err != nil {
		t.Fatal(err)
	}
	if run, err := job.run(fixture.ctx); err != nil || run.Configured || run.Balance != nil {
		t.Fatalf("the default job ran: %+v, %v", run, err)
	}
}

// The defaults validate and set the design's numbers; each bound refuses where it cannot hold.
func TestComputeDirectUsdSettingsValidate(t *testing.T) {
	settings := DefaultComputeDirectUsdSettings()
	if err := settings.Validate(); err != nil {
		t.Fatal(err)
	}
	if settings.AlertUnderPastLead != 36*time.Hour || settings.TargetPastLead != 72*time.Hour || settings.UncreditedPastLead != 48*time.Hour ||
		settings.BalanceReadInterval != time.Hour || settings.DayGapMaxBasisPoints != 100 || settings.account().valid() {
		t.Fatalf("the defaults %+v", settings)
	}
	for name, edit := range map[string]func(settings *ComputeDirectUsdSettings){
		"no retention":           func(settings *ComputeDirectUsdSettings) { settings.ReceiptRetention = 0 },
		"no prune bound":         func(settings *ComputeDirectUsdSettings) { settings.PruneBatchRowCount = 0 },
		"negative lead":          func(settings *ComputeDirectUsdSettings) { settings.RailLead = -time.Second },
		"target at the alert":    func(settings *ComputeDirectUsdSettings) { settings.TargetPastLead = settings.AlertUnderPastLead },
		"no uncredited wait":     func(settings *ComputeDirectUsdSettings) { settings.UncreditedPastLead = 0 },
		"balance within a read":  func(settings *ComputeDirectUsdSettings) { settings.BalanceMaxAge = settings.BalanceReadInterval },
		"no capacity retry":      func(settings *ComputeDirectUsdSettings) { settings.CapacityRetryAfter = 0 },
		"no paused retry":        func(settings *ComputeDirectUsdSettings) { settings.PausedRetryAfter = 0 },
		"no payment read":        func(settings *ComputeDirectUsdSettings) { settings.PaymentReadMaxCount = 0 },
		"lag short of the wait":  func(settings *ComputeDirectUsdSettings) { settings.UsageMissingPageAfter = 25 * time.Hour },
		"an edge of a day":       func(settings *ComputeDirectUsdSettings) { settings.ReconcileDayEdge = 24 * time.Hour },
		"a gap past every share": func(settings *ComputeDirectUsdSettings) { settings.DayGapMaxBasisPoints = 10_001 },
		"no record text":         func(settings *ComputeDirectUsdSettings) { settings.RecordTextMaxByteCount = 0 },
	} {
		settings := DefaultComputeDirectUsdSettings()
		edit(settings)
		if settings.Validate() == nil {
			t.Errorf("%s validated", name)
		}
		if _, err := newComputeDirectUsdAccount(&computeDirectUsdAccountArgs{settings: settings}); err == nil {
			t.Errorf("%s built an account", name)
		}
	}
}
