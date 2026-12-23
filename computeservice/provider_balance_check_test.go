package computeservice_test

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/work"
)

// A catalog adapter with a scripted account read. All other provider calls remain unoffered.
type balanceCheckProvider struct {
	computeservice.ComputeProviderBase
	payment computeservice.ComputeProviderPayment
	balance int64
	err     error
	reads   int
	cancel  context.CancelFunc
	readCtx context.Context
}

func (self *balanceCheckProvider) Payment() computeservice.ComputeProviderPayment {
	return self.payment
}

func (self *balanceCheckProvider) Balance(ctx context.Context) (operator.NanoCents, error) {
	self.reads++
	self.readCtx = ctx
	if self.cancel != nil {
		self.cancel()
	}
	return self.balance, self.err
}

// The same synthetic deployment supplies the adapter's payment and the forecast's method and floor.
func balanceCheckInputs(t *testing.T, id computeservice.ComputeProviderId) (*balanceCheckProvider, *computeservice.ComputeTreasuryForecast) {
	t.Helper()
	config := testGammaConfig(t)
	provider := &balanceCheckProvider{
		ComputeProviderBase: computeservice.ComputeProviderBase{ProviderId: id},
		payment:             *config.Payments()[id],
	}
	forecast := testForecast(id, config.Provider(id).Method, config.Floor(id)/testDollar)
	return provider, forecast
}

// One nano-USD below each page, exactly there and above. A zero balance and an overdraft are both known low.
func TestBalanceCheckPagesUnderFiveDays(t *testing.T) {
	for _, c := range []struct {
		id         computeservice.ComputeProviderId
		pageDays   int64
		targetDays int64
	}{
		{computeservice.ComputeProviderIdChutes, 5, 14},
		{computeservice.ComputeProviderIdEngy, 3, 7},
	} {
		provider, forecast := balanceCheckInputs(t, c.id)
		threshold := c.pageDays * forecast.DailyNanoUsd
		for i, balance := range []int64{-1, 0, threshold - 1, threshold, threshold + 1, math.MaxInt64} {
			provider.balance = balance
			check, err := computeservice.CheckComputeProviderBalance(t.Context(), provider, forecast, nil)
			if err != nil || check == nil || check.Reading == nil || provider.reads != i+1 {
				t.Fatalf("%s at %d: %+v, %v, %d reads", c.id, balance, check, err, provider.reads)
			}
			if check.Provider != c.id || check.Method != forecast.Method || check.PageUnder != time.Duration(c.pageDays)*24*time.Hour ||
				check.TopUpTo != time.Duration(c.targetDays)*24*time.Hour {
				t.Errorf("%s: %+v", c.id, check)
			}
			wantPage := ""
			if balance < threshold {
				wantPage = "compute-provider-balance-low"
			}
			if check.Reading.BalanceNanoUsd != balance || check.Reading.Low != (balance < threshold) ||
				check.PageClass(false) != wantPage || check.PageClass(true) != wantPage {
				t.Errorf("%s at %d: %+v, page %q", c.id, balance, check.Reading, check.PageClass(false))
			}
		}
	}
}

// The same account with different payment methods uses each method's own configured page and target.
func TestBalanceCheckNamesTheTarget(t *testing.T) {
	provider, forecast := balanceCheckInputs(t, computeservice.ComputeProviderIdEngy)
	provider.balance = forecast.DailyNanoUsd * 3 / 2
	settings := computeservice.DefaultGammaTreasurySettings()
	settings.GammaPageUnder, settings.GammaTopUpTo = 36*time.Hour, 90*time.Hour
	settings.ManualPageUnder, settings.ManualTopUpTo = 37*time.Hour, 180*time.Hour
	for _, c := range []struct {
		method computeservice.ComputeProviderPaymentMethod
		page   time.Duration
		target time.Duration
		low    bool
	}{
		{computeservice.ComputeProviderPaymentGamma, 36 * time.Hour, 90 * time.Hour, false},
		{computeservice.ComputeProviderPaymentApiKey, 37 * time.Hour, 180 * time.Hour, true},
	} {
		if c.method == computeservice.ComputeProviderPaymentApiKey {
			provider.payment = computeservice.ComputeProviderPayment{Method: c.method}
		}
		forecast.Method = c.method
		check, err := computeservice.CheckComputeProviderBalance(t.Context(), provider, forecast, settings)
		if err != nil || check == nil || check.Reading == nil || check.Reading.Lasts != 36*time.Hour ||
			check.Reading.Low != c.low || check.Method != c.method || check.PageUnder != c.page || check.TopUpTo != c.target {
			t.Fatalf("%s: %+v, %v", c.method, check, err)
		}
	}
}

// The caller marks its last try. The adapter's partial amount cannot become a balance or mask a failure.
func TestBalanceCheckUnreadablePagesAfterTries(t *testing.T) {
	provider, forecast := balanceCheckInputs(t, computeservice.ComputeProviderIdChutes)
	for i, c := range []struct {
		amount int64
		err    error
	}{
		{math.MaxInt64, errors.New("synthetic read failure")},
		{0, computeservice.ErrComputeNotOffered},
	} {
		provider.balance, provider.err = c.amount, c.err
		check, err := computeservice.CheckComputeProviderBalance(t.Context(), provider, forecast, nil)
		if err != nil || check == nil || check.Reading != nil || check.Provider != forecast.Provider ||
			check.Method != forecast.Method || check.TopUpTo != 14*24*time.Hour || check.PageClass(false) != "" ||
			check.PageClass(true) != "compute-provider-balance-low" || provider.reads != i+1 {
			t.Fatalf("unavailable: %+v, %v, %d reads", check, err, provider.reads)
		}
	}
	provider.balance, provider.err = math.MaxInt64, nil
	check, err := computeservice.CheckComputeProviderBalance(t.Context(), provider, forecast, nil)
	if err != nil || check == nil || check.Reading == nil || check.Reading.Low || check.PageClass(true) != "" || provider.reads != 3 {
		t.Fatalf("recovered: %+v, %v, %d reads", check, err, provider.reads)
	}
}

// Neither a canceled caller nor a read overtaken by cancellation produces a page.
func TestBalanceCheckHonorsCancellation(t *testing.T) {
	provider, forecast := balanceCheckInputs(t, computeservice.ComputeProviderIdEngy)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if check, err := computeservice.CheckComputeProviderBalance(ctx, provider, forecast, nil); check != nil ||
		!errors.Is(err, context.Canceled) || provider.reads != 0 {
		t.Fatalf("canceled: %+v, %v, %d reads", check, err, provider.reads)
	}
	for i, readErr := range []error{nil, computeservice.ErrComputeNotOffered} {
		ctx, cancel := context.WithCancel(t.Context())
		provider.cancel, provider.err = cancel, readErr
		check, err := computeservice.CheckComputeProviderBalance(ctx, provider, forecast, nil)
		cancel()
		if check != nil || !errors.Is(err, context.Canceled) || provider.readCtx != ctx || provider.reads != i+1 {
			t.Fatalf("canceled during read: %+v, %v, %d reads", check, err, provider.reads)
		}
	}
}

// A mismatched identity, ineligible provider, missing method or malformed forecast fails before the account read.
func TestBalanceCheckRefusesInvalidInputs(t *testing.T) {
	provider, forecast := balanceCheckInputs(t, computeservice.ComputeProviderIdEngy)
	refuse := func(adapter computeservice.ComputeProvider, f *computeservice.ComputeTreasuryForecast, settings *computeservice.GammaTreasurySettings) {
		t.Helper()
		check, err := computeservice.CheckComputeProviderBalance(t.Context(), adapter, f, settings)
		if err == nil || check != nil || provider.reads != 0 {
			t.Fatalf("invalid input: %+v, %v, %d reads", check, err, provider.reads)
		}
	}
	refuse(nil, forecast, nil)
	refuse(provider, nil, nil)
	settings := computeservice.DefaultGammaTreasurySettings()
	settings.GammaTopUpTo = settings.GammaPageUnder
	refuse(provider, forecast, settings)
	for _, daily := range []int64{0, -1} {
		f := *forecast
		f.DailyNanoUsd = daily
		refuse(provider, &f, nil)
	}
	for _, method := range []computeservice.ComputeProviderPaymentMethod{
		computeservice.ComputeProviderPaymentNone, 99, computeservice.ComputeProviderPaymentApiKey,
	} {
		f := *forecast
		f.Method = method
		refuse(provider, &f, nil)
	}
	provider.ProviderId = computeservice.ComputeProviderIdSaygm
	refuse(provider, forecast, nil)
	for _, id := range []computeservice.ComputeProviderId{"unknown", computeservice.ComputeProviderIdParallel, computeservice.ComputeProviderIdReference} {
		f := *forecast
		provider.ProviderId, f.Provider = id, id
		refuse(provider, &f, nil)
	}
	provider.ProviderId = forecast.Provider
	provider.payment.ApiKeyHotkey = ""
	refuse(provider, forecast, nil)
}

// Use the forecast's read fixture and accept only a measured balance as a write. An entry id already written writes
// nothing, as the ledger's ON CONFLICT DO NOTHING keeps the first.
type balanceJobDb struct {
	*testCostDayDb
	entries   []model.ComputeProviderLedgerEntry
	failWrite bool
	// each write's time left before its deadline, or a negative duration where it had none
	writeBounds []time.Duration
	// a write that waits for its deadline instead of returning
	blockWrite bool
}

func (self *balanceJobDb) Tx(ctx context.Context, callback func(operator.DbTx) error, options ...operator.DbOption) error {
	self.writeBounds = append(self.writeBounds, testDeadlineLeft(ctx))
	if self.blockWrite {
		<-ctx.Done()
		return ctx.Err()
	}
	return callback(&balanceJobTx{db: self})
}

// The time ctx has left before its deadline, or -1 where it has none.
func testDeadlineLeft(ctx context.Context) time.Duration {
	deadline, ok := ctx.Deadline()
	if !ok {
		return -1
	}
	return time.Until(deadline)
}

type balanceJobTx struct {
	operator.DbTx
	db *balanceJobDb
}

func (self *balanceJobTx) Exec(ctx context.Context, sql string, args ...any) (operator.DbResult, error) {
	if !strings.Contains(sql, "INSERT INTO compute_provider_ledger ") || len(args) != 7 ||
		args[2] != int16(model.ComputeProviderLedgerBalance) || args[5] != (*string)(nil) || args[6] != (*string)(nil) {
		return operator.DbResult{}, errors.New("unexpected statement")
	}
	if self.db.failWrite {
		return operator.DbResult{}, errors.New("synthetic private database detail")
	}
	if !strings.Contains(sql, "ON CONFLICT DO NOTHING") {
		return operator.DbResult{}, errors.New("a balance row must keep an entry id already written")
	}
	for _, entry := range self.db.entries {
		if entry.EntryId == args[0].(operator.Id) {
			return operator.DbResult{RowsAffected: 0}, nil
		}
	}
	self.db.entries = append(self.db.entries, model.ComputeProviderLedgerEntry{
		EntryId: args[0].(operator.Id), Provider: args[1].(int16), Kind: model.ComputeProviderLedgerBalance,
		EntryTime: args[3].(time.Time), AmountNanoUsd: args[4].(int64),
	})
	return operator.DbResult{RowsAffected: 1}, nil
}

type balanceJobEnv struct {
	operator.Env
	db *balanceJobDb
}

func (self *balanceJobEnv) Db() (operator.Db, error) {
	return self.db, nil
}

// A retry advances only the synthetic clock.
type balanceJobClock struct {
	*sidecartest.FakeClock
	waits  []time.Duration
	onWait func()
}

func (self *balanceJobClock) After(delay time.Duration) <-chan time.Time {
	self.waits = append(self.waits, delay)
	timer := self.FakeClock.After(delay)
	if self.onWait != nil {
		self.onWait()
	}
	self.Advance(delay)
	return timer
}

type balanceJobFixture struct {
	job           computeservice.ComputeProviderBalanceJob
	clock         *balanceJobClock
	db            *balanceJobDb
	manual, gamma *balanceCheckProvider
	enabled       []computeservice.ComputeProvider
	registryErr   error
	observations  []computeservice.ComputeProviderBalanceObservation
	// each delivery's time left before its deadline, or -1 where it had none
	deliverBounds []time.Duration
	// the recorded payments, and what the job suspended: the provider, then who and why
	payments  []*model.ComputePayment
	suspended []string
}

func (self *balanceJobFixture) EnabledProviders(ctx context.Context) ([]computeservice.ComputeProvider, error) {
	return self.enabled, self.registryErr
}

func (self *balanceJobFixture) Reachable(ctx context.Context, id computeservice.ComputeProviderId) (computeservice.ComputeProvider, error) {
	if _, ok := ctx.Deadline(); !ok {
		return nil, errors.New("unbounded lookup")
	}
	switch id {
	case computeservice.ComputeProviderIdEngy:
		return self.gamma, nil
	case computeservice.ComputeProviderIdChutes:
		if self.manual != nil {
			return self.manual, nil
		}
	}
	return nil, computeservice.ErrComputeProviderDisabled
}

func newBalanceJobFixture(t *testing.T) *balanceJobFixture {
	t.Helper()
	self := &balanceJobFixture{
		clock: &balanceJobClock{FakeClock: sidecartest.NewFakeClock(sidecartest.DefaultClockStart())},
		db:    &balanceJobDb{testCostDayDb: &testCostDayDb{}},
	}
	self.manual, _ = balanceCheckInputs(t, computeservice.ComputeProviderIdChutes)
	self.gamma, _ = balanceCheckInputs(t, computeservice.ComputeProviderIdEngy)
	// Only gamma serves new calls. The manual account still needs checking.
	self.enabled = []computeservice.ComputeProvider{self.gamma}
	self.job = computeservice.ComputeProviderBalanceJob{
		Clock: self.clock, Env: &balanceJobEnv{db: self.db}, Config: testGammaConfig(t), Providers: self,
		Deliver: func(ctx context.Context, observation computeservice.ComputeProviderBalanceObservation) error {
			self.deliverBounds = append(self.deliverBounds, testDeadlineLeft(ctx))
			self.observations = append(self.observations, observation)
			return nil
		},
		Payments: func(ctx context.Context, limit int) ([]*model.ComputePayment, error) {
			return self.payments, nil
		},
		Suspend: func(ctx context.Context, id computeservice.ComputeProviderId, change *computeservice.ComputeProviderStatusChange) error {
			self.suspended = append(self.suspended, string(id), change.By, change.Reason)
			return nil
		},
	}
	return self
}

// Exercise the registered task and both real model operations. The gamma account's history
// raises its daily cost from the floor of $200 to $300. The manual balance reads exactly zero.
func TestProviderBalanceRunRecordsAndDelivers(t *testing.T) {
	f := newBalanceJobFixture(t)
	now := f.clock.Now().UTC()
	f.db.costDays = []*model.ComputeProviderCostDay{{
		Provider: int16(computeservice.ComputeProviderCodeEngy), Day: now.AddDate(0, 0, -1), CostNanoUsd: 2100 * testDollar,
	}}
	f.gamma.balance = 900 * testDollar
	remove := work.InstallComputeJobDeps(&work.ComputeJobDeps{ProviderBalanceRun: f.job.Run})
	defer remove()
	registered := work.RegisteredJob(work.ComputeJobProviderBalance)
	if registered == nil {
		t.Fatal("missing balance dispatch")
	}
	next, err := registered.Run(t.Context(), nil)
	if err != nil || next != nil || len(f.db.readWindows()) != 1 || len(f.db.entries) != 2 || len(f.observations) != 2 {
		t.Fatalf("run returned %q, %v, writes %+v, observations %+v", next, err, f.db.entries, f.observations)
	}
	for i, want := range []struct {
		id            computeservice.ComputeProviderId
		code          computeservice.ComputeProviderCode
		amount        int64
		lasts, target time.Duration
		page          string
	}{
		{computeservice.ComputeProviderIdChutes, computeservice.ComputeProviderCodeChutes, 0, 0, 14 * 24 * time.Hour, "compute-provider-balance-low"},
		{computeservice.ComputeProviderIdEngy, computeservice.ComputeProviderCodeEngy, 900 * testDollar, 3 * 24 * time.Hour, 7 * 24 * time.Hour, ""},
	} {
		row, observation := f.db.entries[i], f.observations[i]
		if row.Provider != int16(want.code) || row.EntryId == (operator.Id{}) || row.AmountNanoUsd != want.amount ||
			row.EntryTime != now || observation.CheckedAt != now || observation.Provider != want.id || observation.Lasts == nil ||
			*observation.Lasts != want.lasts || observation.TopUpTo != want.target || observation.PageClass != want.page ||
			observation.Occurrence != now.Truncate(time.Hour) {
			t.Errorf("row %+v, observation %+v", row, observation)
		}
	}
	if f.db.entries[0].EntryId == f.db.entries[1].EntryId {
		t.Errorf("two providers' rows share an id: %+v", f.db.entries)
	}
	// every write and delivery ran under its own bound, never the run's alone
	settings := computeservice.DefaultComputeProviderBalanceSettings()
	for _, left := range f.db.writeBounds {
		if left < 0 || settings.RecordTimeout < left {
			t.Errorf("write bounds %v", f.db.writeBounds)
		}
	}
	for _, left := range f.deliverBounds {
		if left < 0 || settings.DeliverTimeout < left {
			t.Errorf("delivery bounds %v", f.deliverBounds)
		}
	}
}

// A run replayed in the same hour (a retry after a failure, or a coalesced request) writes no second row for the
// occurrence and delivers under the same key; the next hour is a new occurrence with its own rows.
func TestProviderBalanceRunReplaysAnOccurrenceOnce(t *testing.T) {
	f := newBalanceJobFixture(t)
	start := f.clock.Now().UTC()
	f.clock.Advance(start.Truncate(time.Hour).Add(time.Hour).Sub(start) + 10*time.Minute)
	f.gamma.balance = 900 * testDollar
	if err := f.job.Run(t.Context()); err != nil || len(f.db.entries) != 2 || len(f.observations) != 2 {
		t.Fatalf("first run %v, writes %+v, observations %+v", err, f.db.entries, f.observations)
	}
	first := append([]model.ComputeProviderLedgerEntry{}, f.db.entries...)
	occurrence := f.observations[0].Occurrence
	// the replay reads again 40 minutes on, still in the same hour, and finds a different balance
	f.clock.Advance(40 * time.Minute)
	f.gamma.balance = 800 * testDollar
	if err := f.job.Run(t.Context()); err != nil || len(f.db.entries) != 2 || len(f.observations) != 4 {
		t.Fatalf("replay %v, writes %+v, observations %+v", err, f.db.entries, f.observations)
	}
	for i, entry := range f.db.entries {
		if entry != first[i] {
			t.Errorf("the replay changed the occurrence's row: %+v, was %+v", entry, first[i])
		}
	}
	for _, observation := range f.observations[2:] {
		if observation.Occurrence != occurrence || !observation.CheckedAt.After(occurrence.Add(40*time.Minute)) {
			t.Errorf("replayed observation %+v, occurrence %v", observation, occurrence)
		}
	}
	// the next hour writes its own rows
	f.clock.Advance(20 * time.Minute)
	if err := f.job.Run(t.Context()); err != nil || len(f.db.entries) != 4 || len(f.observations) != 6 ||
		f.observations[4].Occurrence != occurrence.Add(time.Hour) || f.db.entries[3].AmountNanoUsd != 800*testDollar {
		t.Fatalf("next hour %v, writes %+v, observations %+v", err, f.db.entries, f.observations)
	}
}

// A write or a delivery that does not return within its own bound fails only its account: the next account is still
// read, written and delivered, and the task fails without the sink's or the store's words.
func TestProviderBalanceRunBoundsEachAccount(t *testing.T) {
	f := newBalanceJobFixture(t)
	settings := computeservice.DefaultComputeProviderBalanceSettings()
	settings.RecordTimeout, settings.DeliverTimeout = time.Millisecond, time.Millisecond
	f.job.Settings = settings
	f.db.blockWrite = true
	deliver := f.job.Deliver
	f.job.Deliver = func(ctx context.Context, observation computeservice.ComputeProviderBalanceObservation) error {
		f.db.blockWrite = false
		if observation.Provider == computeservice.ComputeProviderIdChutes {
			// the first account's sink hangs until its own bound ends it
			<-ctx.Done()
			return errors.New("synthetic private sink detail")
		}
		return deliver(ctx, observation)
	}
	err := f.job.Run(t.Context())
	if err == nil || strings.Contains(err.Error(), "private") || !strings.Contains(err.Error(), "record chutes") ||
		!strings.Contains(err.Error(), "deliver chutes") || strings.Contains(err.Error(), "engy") ||
		f.gamma.reads != 1 || len(f.db.entries) != 1 || len(f.observations) != 1 ||
		f.observations[0].Provider != computeservice.ComputeProviderIdEngy {
		t.Fatalf("run %v, writes %+v, observations %+v", err, f.db.entries, f.observations)
	}
}

// Settings whose worst case passes the host task's time are refused before the forecast is read, as are settings
// with a limit that is not positive.
func TestProviderBalanceSettingsFitTheRunBudget(t *testing.T) {
	settings := computeservice.DefaultComputeProviderBalanceSettings()
	// six accounts fit the defaults; a seventh passes the two minutes
	if err := settings.Validate(6); err != nil {
		t.Errorf("six accounts: %v", err)
	}
	if err := settings.Validate(7); err == nil {
		t.Error("seven accounts fit two minutes")
	}
	f := newBalanceJobFixture(t)
	settings.ReadTryCount = 3
	settings.RetryAfter = time.Minute
	f.job.Settings = settings
	if err := f.job.Run(t.Context()); err == nil || len(f.db.readWindows()) != 0 || f.gamma.reads != 0 {
		t.Fatalf("a run past its budget: %v", err)
	}
	for _, change := range []func(*computeservice.ComputeProviderBalanceSettings){
		func(s *computeservice.ComputeProviderBalanceSettings) { s.ReadTryCount = 0 },
		func(s *computeservice.ComputeProviderBalanceSettings) { s.RecordTimeout = 0 },
		func(s *computeservice.ComputeProviderBalanceSettings) { s.DeliverTimeout = 0 },
		func(s *computeservice.ComputeProviderBalanceSettings) { s.ForecastTimeout = 0 },
		func(s *computeservice.ComputeProviderBalanceSettings) { s.OccurrenceInterval = 0 },
		func(s *computeservice.ComputeProviderBalanceSettings) { s.RunBudget = 0 },
	} {
		settings := computeservice.DefaultComputeProviderBalanceSettings()
		change(settings)
		if err := settings.Validate(1); err == nil {
			t.Errorf("accepted %+v", settings)
		}
	}
}

// A failed amount is never recorded. A recovery before the last try suppresses the unreadable page.
func TestProviderBalanceRunRetriesPerAccount(t *testing.T) {
	f := newBalanceJobFixture(t)
	f.job.Settings = computeservice.DefaultComputeProviderBalanceSettings()
	f.job.Settings.ReadTryCount, f.job.Settings.RetryAfter = 3, 5*time.Second
	f.manual.balance, f.manual.err = math.MaxInt64, errors.New("synthetic private provider detail")
	f.gamma.balance, f.gamma.err = 600*testDollar, errors.New("transient")
	f.clock.onWait = func() {
		if f.gamma.reads == 1 {
			f.gamma.err = nil
		}
	}
	if err := f.job.Run(t.Context()); err != nil || f.manual.reads != 3 || f.gamma.reads != 2 ||
		len(f.clock.waits) != 3 || len(f.db.entries) != 1 || len(f.observations) != 2 {
		t.Fatalf("run %v, attempts %d/%d, waits %v, writes %+v, observations %+v", err,
			f.manual.reads, f.gamma.reads, f.clock.waits, f.db.entries, f.observations)
	}
	if f.db.entries[0].Provider != int16(computeservice.ComputeProviderCodeEngy) || f.observations[0].Lasts != nil ||
		f.observations[0].PageClass != "compute-provider-balance-low" || f.observations[1].Lasts == nil ||
		f.observations[1].PageClass != "" || f.observations[1].CheckedAt.Sub(f.observations[0].CheckedAt) != 5*time.Second {
		t.Errorf("writes %+v, observations %+v", f.db.entries, f.observations)
	}
}

// Lookup failure is unreadable. An adapter for a different account must never be asked.
func TestProviderBalanceRunRefusesAnotherAccount(t *testing.T) {
	f := newBalanceJobFixture(t)
	f.manual = nil
	f.gamma.payment.ApiKeyHotkey = testGammaAccount(4).Ss58()
	err := f.job.Run(t.Context())
	if !errors.Is(err, computeservice.ErrGammaTreasuryConfig) || f.gamma.reads != 0 || len(f.db.entries) != 0 ||
		len(f.observations) != 1 || f.observations[0].Provider != computeservice.ComputeProviderIdChutes ||
		f.observations[0].Lasts != nil || f.observations[0].PageClass != "compute-provider-balance-low" {
		t.Fatalf("run %v, attempts %d, writes %+v, observations %+v", err, f.gamma.reads, f.db.entries, f.observations)
	}
}

// The page still reaches the host on a write failure. A rejected delivery fails the task without
// preventing the next account's read or revealing either destination's error text.
func TestProviderBalanceRunIsolatesFailures(t *testing.T) {
	f := newBalanceJobFixture(t)
	f.db.failWrite = true
	deliver := f.job.Deliver
	f.job.Deliver = func(ctx context.Context, observation computeservice.ComputeProviderBalanceObservation) error {
		if err := deliver(ctx, observation); err != nil {
			return err
		}
		f.db.failWrite = false
		return errors.New("synthetic private sink detail")
	}
	err := f.job.Run(t.Context())
	if err == nil || strings.Contains(err.Error(), "private") || !strings.Contains(err.Error(), "record chutes") ||
		!strings.Contains(err.Error(), "deliver engy") || len(f.db.entries) != 1 || len(f.observations) != 2 ||
		f.observations[0].PageClass != "compute-provider-balance-low" {
		t.Fatalf("run %v, writes %+v, observations %+v", err, f.db.entries, f.observations)
	}
}

// No inputs means no reads. Cancellation during backoff stops both retries and later accounts.
func TestProviderBalanceRunStopsOnCancellation(t *testing.T) {
	f := newBalanceJobFixture(t)
	missing := f.job
	missing.Deliver = nil
	if err := missing.Run(t.Context()); err == nil {
		t.Fatal("accepted no monitor")
	}
	f.job.Settings = computeservice.DefaultComputeProviderBalanceSettings()
	f.job.Settings.ReadTryCount = 0
	if err := f.job.Run(t.Context()); err == nil || len(f.db.readWindows()) != 0 {
		t.Fatal("unbounded settings reached the forecast")
	}
	f.job.Settings.ReadTryCount = 2
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f.manual.err = errors.New("transient")
	f.clock.onWait = cancel
	if err := f.job.Run(ctx); !errors.Is(err, context.Canceled) || f.manual.reads != 1 || f.gamma.reads != 0 ||
		len(f.db.entries) != 0 || len(f.observations) != 0 {
		t.Fatalf("run %v, attempts %d/%d, writes %+v, observations %+v", err, f.manual.reads, f.gamma.reads, f.db.entries, f.observations)
	}
}

// An enabled provider without a method fails the task but cannot suppress the other accounts.
// An unreadable registry grants no authority, even when a forecast is available.
func TestProviderBalanceRunRequiresCatalogCoverage(t *testing.T) {
	f := newBalanceJobFixture(t)
	other := &balanceCheckProvider{ComputeProviderBase: computeservice.ComputeProviderBase{ProviderId: computeservice.ComputeProviderIdLium}}
	f.enabled = append(f.enabled, other)
	if err := f.job.Run(t.Context()); !errors.Is(err, computeservice.ErrGammaTreasuryConfig) || other.reads != 0 ||
		len(f.db.entries) != 2 || len(f.observations) != 2 {
		t.Fatalf("missing account: %v, attempts %d, writes %+v, observations %+v", err, other.reads, f.db.entries, f.observations)
	}
	f = newBalanceJobFixture(t)
	f.registryErr = errors.New("private registry detail")
	if err := f.job.Run(t.Context()); err == nil || strings.Contains(err.Error(), "private") ||
		f.manual.reads != 0 || f.gamma.reads != 0 || len(f.db.entries)+len(f.observations) != 0 {
		t.Fatalf("registry failure: %v, writes %+v, observations %+v", err, f.db.entries, f.observations)
	}
}

// An account another process reads is neither read, recorded nor paged here, and does not count as a provider without
// an account, while the rest are read as before (§10.4, §10.5).
func TestProviderBalanceRunLeavesAnotherProcessesAccount(t *testing.T) {
	f := newBalanceJobFixture(t)
	f.enabled = append(f.enabled, &balanceCheckProvider{ComputeProviderBase: computeservice.ComputeProviderBase{ProviderId: computeservice.ComputeProviderIdLium}})
	f.job.Elsewhere = map[computeservice.ComputeProviderId]bool{computeservice.ComputeProviderIdChutes: true, computeservice.ComputeProviderIdLium: true}
	if err := f.job.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.manual.reads != 0 || f.gamma.reads != 1 || len(f.db.entries) != 1 || len(f.observations) != 1 ||
		f.observations[0].Provider != computeservice.ComputeProviderIdEngy {
		t.Fatalf("reads %d and %d, writes %+v, observations %+v", f.manual.reads, f.gamma.reads, f.db.entries, f.observations)
	}
}

// The monitor's gauges take the check's decision as it was made: a low reading pages with its days, an unreadable
// account pages without changing the days its last reading set, a recovery clears the page, a replay of the same
// occurrence replaces it, and an older occurrence delivered late changes nothing.
func TestProviderBalanceGaugesCarryTheDecision(t *testing.T) {
	metrics := sidecartest.NewFakeMetrics(sidecartest.DefaultFakeMetricsSettings())
	deliver := computeservice.NewComputeProviderBalanceGauges(metrics)
	hour := sidecartest.DefaultClockStart().UTC().Truncate(time.Hour)
	chutes := string(computeservice.ComputeProviderIdChutes)
	observe := func(occurrence time.Time, lasts *time.Duration, page string) {
		t.Helper()
		if err := deliver(t.Context(), computeservice.ComputeProviderBalanceObservation{
			Provider: computeservice.ComputeProviderIdChutes, Method: computeservice.ComputeProviderPaymentApiKey,
			Occurrence: occurrence, CheckedAt: occurrence.Add(time.Minute), Lasts: lasts, TopUpTo: 14 * 24 * time.Hour, PageClass: page,
		}); err != nil {
			t.Fatal(err)
		}
	}
	gauges := func() (float64, float64) {
		return metrics.Value(computeservice.ComputeProviderBalanceDaysMetric, chutes), metrics.Value(computeservice.ComputeProviderBalancePageMetric, chutes)
	}
	twoDays, tenDays := 48*time.Hour, 240*time.Hour
	observe(hour, &twoDays, "compute-provider-balance-low")
	if days, page := gauges(); days != 2 || page != 1 {
		t.Fatalf("low: days %v, page %v", days, page)
	}
	observe(hour.Add(time.Hour), nil, "compute-provider-balance-low")
	if days, page := gauges(); days != 2 || page != 1 {
		t.Fatalf("unreadable: days %v, page %v", days, page)
	}
	observe(hour.Add(2*time.Hour), &tenDays, "")
	if days, page := gauges(); days != 10 || page != 0 {
		t.Fatalf("recovered: days %v, page %v", days, page)
	}
	observe(hour.Add(time.Hour), &twoDays, "compute-provider-balance-low")
	if days, page := gauges(); days != 10 || page != 0 {
		t.Fatalf("an older occurrence changed the gauges: days %v, page %v", days, page)
	}
	observe(hour.Add(2*time.Hour), &twoDays, "compute-provider-balance-low")
	if days, page := gauges(); days != 2 || page != 1 {
		t.Fatalf("a replay of the newest occurrence: days %v, page %v", days, page)
	}
	if err := deliver(t.Context(), computeservice.ComputeProviderBalanceObservation{Provider: "unknown", Occurrence: hour}); err == nil {
		t.Error("accepted an unknown provider")
	}
	if err := deliver(t.Context(), computeservice.ComputeProviderBalanceObservation{Provider: computeservice.ComputeProviderIdChutes}); err == nil {
		t.Error("accepted an observation without its occurrence")
	}
	if violations := metrics.Violations(); len(violations) != 0 {
		t.Errorf("metric rules broken: %v", violations)
	}
}
