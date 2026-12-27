package searchsigner_test

// The payer's float and the signer's half of the day's reconciliation (SRCH-M13-06; DESIGN-COMPUTE §21.5's The payer
// key, §21.8's Paying Parallel and Reconciliation, §14.5, D-SRCH-12, D-SRCH-13) on computetest.FakeBase with a fake
// funder and a fake clock: each window refills what the settlements of its hour explain, under the two days' reach,
// once whatever answers are lost, and nothing while the watcher's stop stands; the float's days are published for the
// page under one; and each day's settlements on Base, attributed by their nonces' minutes or their blocks', are held to
// the day's settled totals, a planted transfer paging.

import (
	"context"
	"errors"
	"math"
	"math/big"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/searchsigner"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A funder the test reads: every withdrawal it made, idempotent by key, one answer it can lose.
type testFloatFunder struct {
	stateLock   sync.Mutex
	withdrawals []*searchsigner.SearchFloatWithdrawalState
	requests    []*searchsigner.SearchFloatWithdrawal
	calls       int
	// the next withdrawal is made and its answer lost
	loseNext bool
	// the state a new withdrawal takes
	status searchsigner.SearchFloatWithdrawalStatus
	// called once a withdrawal is made, outside the funder's lock
	afterWithdraw func()
}

func (self *testFloatFunder) Withdraw(ctx context.Context, request *searchsigner.SearchFloatWithdrawal) (*searchsigner.SearchFloatWithdrawalState, error) {
	state, err := self.record(request)
	after := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.afterWithdraw
	}()
	if after != nil {
		after()
	}
	return state, err
}

// Makes request's withdrawal, once a key.
func (self *testFloatFunder) record(request *searchsigner.SearchFloatWithdrawal) (*searchsigner.SearchFloatWithdrawalState, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.calls += 1
	for _, withdrawal := range self.withdrawals {
		if withdrawal.Key == request.Key {
			copied := *withdrawal
			return &copied, nil
		}
	}
	withdrawal := &searchsigner.SearchFloatWithdrawalState{Key: request.Key, Amount: request.Amount, Status: self.status}
	self.withdrawals = append(self.withdrawals, withdrawal)
	requestCopy := *request
	self.requests = append(self.requests, &requestCopy)
	if self.loseNext {
		self.loseNext = false
		return nil, errors.New("the withdrawal's answer was lost")
	}
	copied := *withdrawal
	return &copied, nil
}

func (self *testFloatFunder) Withdrawals(ctx context.Context, since time.Time) ([]*searchsigner.SearchFloatWithdrawalState, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	withdrawals := []*searchsigner.SearchFloatWithdrawalState{}
	for _, withdrawal := range self.withdrawals {
		copied := *withdrawal
		withdrawals = append(withdrawals, &copied)
	}
	return withdrawals, nil
}

// The withdrawals the funder made, and how often it was asked.
func (self *testFloatFunder) made() ([]*searchsigner.SearchFloatWithdrawal, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.requests), self.calls
}

// A signer on a fake chain from 10:05, its funder funder, with four searches in the minute 10:05: two settled through
// the facilitator, one around it, and one never submitted, which lapses; the payer then funded to hold held; the clock
// at 12:10, so the window of 12:00 explains the hour of 10:00.
func newTestFloatWorld(t testing.TB, funder *testFloatFunder, held int64) *testSettleWorld {
	t.Helper()
	world := newTestSettleWorldWith(t, time.Date(2026, 11, 29, 10, 5, 0, 0, time.UTC), func(options *searchsigner.TestWorldOptions) {
		if funder != nil {
			options.FloatFunder = funder
		}
	})
	payee := searchsigner.DrawAddress("payee")
	for _, label := range []string{"one", "two"} {
		authorization, _ := world.authorize(label, payee)
		world.submit(world.facilitator.Address(), authorization)
	}
	around, _ := world.authorize("three", payee)
	world.submit(world.stranger.Address(), around)
	world.authorize("four", payee)
	world.clock.Advance(5 * time.Minute)
	world.base.Mine(1)
	world.finalizeAndSettle()
	world.base.Fund(computetest.FakeEvmAddress(world.world.Payer()), big.NewInt(held+30_000))
	world.clock.AdvanceTo(time.Date(2026, 11, 29, 12, 10, 0, 0, time.UTC))
	return world
}

// A refill: what it did, failing the test on an error.
func testRefill(t testing.TB, world *testSettleWorld) *searchsigner.SearchRefillResult {
	t.Helper()
	result, err := world.world.Signer().Refill(world.ctx)
	if err != nil {
		t.Fatalf("refill: %v", err)
	}
	return result
}

// The window of 12:00 refills exactly what the hour of 10:00's settlements explain, through the facilitator and
// around it, a lapse explaining nothing, under the window's key, to the payer in the policy's asset; a second pass in
// the window asks nothing, and the next window, whose hour settled nothing, asks nothing either.
func TestSearchFloatRefillsWhatSettlementsExplain(t *testing.T) {
	funder := &testFloatFunder{}
	world := newTestFloatWorld(t, funder, 10_000)
	result := testRefill(t, world)
	if result.DailyRate != 30_000 || result.Balance != 10_000 || result.Withdrawn != 30_000 || result.Withdrawals != 1 || result.Waiting != 0 {
		t.Fatalf("the refill came to %+v", result)
	}
	made, _ := funder.made()
	line := world.world.Line()
	want := &searchsigner.SearchFloatWithdrawal{
		Key:     searchsigner.FloatKeyForTest(world.world.Payer(), time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)),
		Amount:  30_000,
		To:      world.world.Payer(),
		Asset:   line.Asset,
		Network: line.Network,
	}
	if len(made) != 1 || *made[0] != *want {
		t.Fatalf("the funder was asked for %+v, want %+v", made, want)
	}
	if result = testRefill(t, world); result.Withdrawals != 0 {
		t.Fatalf("a second pass in the window came to %+v", result)
	}
	world.clock.Advance(time.Hour)
	if result = testRefill(t, world); result.Withdrawals != 0 {
		t.Fatalf("the next window came to %+v", result)
	}
	if made, calls := funder.made(); len(made) != 1 || calls != 1 {
		t.Fatalf("the funder made %d withdrawals over %d asks, want 1 and 1", len(made), calls)
	}
}

// The payer holds at most two days of searches: with 50,000 held and 4,000 in flight against a reach of 60,000 at
// 30,000 a day, the window refills 6,000 of the 30,000 its hour explains, and a later pass in it adds nothing.
func TestSearchFloatCapsAtTwoDays(t *testing.T) {
	funder := &testFloatFunder{}
	funder.withdrawals = []*searchsigner.SearchFloatWithdrawalState{{Key: "an-earlier-window", Amount: 4_000, Status: searchsigner.SearchFloatWithdrawalPending}}
	world := newTestFloatWorld(t, funder, 50_000)
	result := testRefill(t, world)
	if result.InFlight != 4_000 || result.Withdrawn != 6_000 || result.Withdrawals != 1 {
		t.Fatalf("the capped refill came to %+v", result)
	}
	if result = testRefill(t, world); result.Withdrawals != 0 {
		t.Fatalf("a pass after the cap came to %+v", result)
	}
	// with the reach held already, nothing is asked at all
	full := &testFloatFunder{}
	world = newTestFloatWorld(t, full, 60_000)
	if result = testRefill(t, world); result.Withdrawals != 0 {
		t.Fatalf("a payer at its reach was refilled: %+v", result)
	}
}

// compute_search_watch's stop holds every refill back: a USDC transfer from the payer that settles no authorization
// stops refills, and the pass asks the funder for nothing, though it still publishes the float's days.
func TestSearchFloatStoppedByWatcher(t *testing.T) {
	funder := &testFloatFunder{}
	world := newTestFloatWorld(t, funder, 10_000)
	if _, err := world.base.Transfer(computetest.FakeEvmAddress(world.world.Payer()), world.stranger.Address(), big.NewInt(1)); err != nil {
		t.Fatal(err)
	}
	if watched, err := world.world.Signer().Watch(world.ctx); err != nil || !watched.Stopped {
		t.Fatalf("the watcher came to %+v, %v", watched, err)
	}
	result := testRefill(t, world)
	if !result.Stopped || result.Withdrawals != 0 {
		t.Fatalf("a stopped signer's refill came to %+v", result)
	}
	if _, calls := funder.made(); calls != 0 {
		t.Fatalf("a stopped signer asked the funder %d times", calls)
	}
	if days := world.world.Metrics().Value("urnetwork_compute_search_float_days"); days <= 0 {
		t.Fatalf("a stopped signer published %v days", days)
	}
}

// A stop the watcher raises while a pass refills holds back the rest of that pass: of two windows with settlements to
// explain, the first's withdrawal raises the stop as it is made, and the second's is never asked.
func TestSearchFloatStopMidPass(t *testing.T) {
	funder := &testFloatFunder{}
	world := newTestSettleWorldWith(t, time.Date(2026, 11, 29, 10, 5, 0, 0, time.UTC), func(options *searchsigner.TestWorldOptions) {
		options.FloatFunder = funder
	})
	payee := searchsigner.DrawAddress("payee")
	for _, label := range []string{"ten", "eleven"} {
		authorization, _ := world.authorize(label, payee)
		world.submit(world.facilitator.Address(), authorization)
		world.clock.Advance(5 * time.Minute)
		world.base.Mine(1)
		world.finalizeAndSettle()
		world.clock.Advance(55 * time.Minute)
	}
	// the payer holds 1 after the two settlements, which the transfer below moves
	world.base.Fund(computetest.FakeEvmAddress(world.world.Payer()), big.NewInt(20_001))
	world.clock.AdvanceTo(time.Date(2026, 11, 29, 13, 10, 0, 0, time.UTC))
	funder.afterWithdraw = func() {
		// a transfer from the payer that settles no authorization, which the watcher stops on
		if _, err := world.base.Transfer(computetest.FakeEvmAddress(world.world.Payer()), world.stranger.Address(), big.NewInt(1)); err != nil {
			t.Error(err)
		}
		if watched, err := world.world.Signer().Watch(world.ctx); err != nil || !watched.Stopped {
			t.Errorf("the watcher came to %+v, %v", watched, err)
		}
	}
	result := testRefill(t, world)
	if !result.Stopped || result.Withdrawals != 1 || result.Withdrawn != 10_000 {
		t.Fatalf("a pass the watcher stopped midway came to %+v", result)
	}
	if made, calls := funder.made(); len(made) != 1 || calls != 1 {
		t.Fatalf("the funder made %d withdrawals over %d asks, want 1 and 1", len(made), calls)
	}
}

// The float's days at the current daily rate, which the monitor pages from below one: 10,000 held at 30,000 a day is
// a third of a day; 70,000 is more than two; with no search the float lasts for ever.
func TestSearchFloatPagesUnderOneDay(t *testing.T) {
	world := newTestFloatWorld(t, &testFloatFunder{}, 10_000)
	testRefill(t, world)
	if days := world.world.Metrics().Value("urnetwork_compute_search_float_days"); days != 1.0/3.0 {
		t.Fatalf("10,000 held at 30,000 a day published %v days", days)
	}
	world.base.Fund(computetest.FakeEvmAddress(world.world.Payer()), big.NewInt(100_000))
	testRefill(t, world)
	if days := world.world.Metrics().Value("urnetwork_compute_search_float_days"); days < 1 {
		t.Fatalf("70,000 held at 30,000 a day published %v days", days)
	}

	idle := newTestSettleWorldWith(t, time.Date(2026, 11, 29, 10, 5, 0, 0, time.UTC), func(options *searchsigner.TestWorldOptions) {
		options.FloatFunder = &testFloatFunder{}
	})
	result, err := idle.world.Signer().Refill(idle.ctx)
	if err != nil || !math.IsInf(result.Days, 1) || !math.IsInf(idle.world.Metrics().Value("urnetwork_compute_search_float_days"), 1) {
		t.Fatalf("a payer with no searches came to %+v, %v", result, err)
	}
}

// A withdrawal whose answer is lost is found by its key before anything is asked again: the pass that lost it fails,
// the next in the window lists the funder's withdrawals, finds the key and asks nothing, and the funder made one.
func TestSearchFloatRetryWithdrawsOnce(t *testing.T) {
	funder := &testFloatFunder{loseNext: true}
	world := newTestFloatWorld(t, funder, 10_000)
	if _, err := world.world.Signer().Refill(world.ctx); err == nil {
		t.Fatal("a pass whose withdrawal's answer was lost answered no error")
	}
	if result := testRefill(t, world); result.Withdrawals != 0 {
		t.Fatalf("the retry came to %+v", result)
	}
	if made, calls := funder.made(); len(made) != 1 || calls != 1 || made[0].Amount != 30_000 {
		t.Fatalf("the funder made %+v over %d asks, want one of 30,000", made, calls)
	}
	// a pass with no funder publishes the days and fails closed
	none := newTestFloatWorld(t, nil, 10_000)
	if _, err := none.world.Signer().Refill(none.ctx); !errors.Is(err, searchsigner.ErrSearchFloatNoFunder) {
		t.Fatalf("a pass with no funder answered %v", err)
	}
}

// The broker's answers to every report the signer has: a settlement charged, a lapse released.
func (self *testSettleWorld) answerAll() {
	self.t.Helper()
	self.pull(func(report *protocol.SearchSignerReport) protocol.SearchReportAnswer {
		if report.GetKind() == protocol.SearchSignerReportKind_SEARCH_SIGNER_REPORT_KIND_LAPSED {
			return protocol.SearchReportAnswer_SEARCH_REPORT_ANSWER_RELEASED
		}
		return protocol.SearchReportAnswer_SEARCH_REPORT_ANSWER_CHARGED
	})
}

// An authorization the payer key signs that the signer never issued, as a leaked key would, submitted by the
// facilitator at the minute now.
func (self *testSettleWorld) plant(label string) {
	self.t.Helper()
	minuteS := self.clock.Now().UTC().Truncate(time.Minute).Unix()
	validAfterS, validBeforeS, err := sidecar.WebSearchWindow(sidecar.DefaultWebSearchSettings(), minuteS)
	if err != nil {
		self.t.Fatal(err)
	}
	payer := self.world.Payer()
	payee := searchsigner.DrawAddress(label)
	authorization := &protocol.ComputeSearchAuthorization{
		From: payer[:], To: payee[:], Value: 10_000, ValidAfterS: validAfterS, ValidBeforeS: validBeforeS, Nonce: searchsigner.DrawNonce(label),
	}
	digest, err := sidecar.WebSearchTransferDigest(self.world.Line().Domain(), authorization)
	if err != nil {
		self.t.Fatal(err)
	}
	signature, err := sidecar.WebSearchEvmSignature(ecdsa.SignCompact(self.world.PayerKey(), digest[:], false))
	if err != nil {
		self.t.Fatal(err)
	}
	authorization.Signature = signature
	self.submit(self.facilitator.Address(), authorization)
}

// Base's settlements against the day's settled totals: a day of two searches, settled and answered, balances, its
// check finishing once; the next day, a transfer the payer key signed that the signer never issued settles beside one
// search, and the float's pass at 04:00 pages the day as unbalanced.
func TestSearchSignerCheckDay(t *testing.T) {
	day := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	world := newTestSettleWorldWith(t, day.Add(12*time.Hour), func(options *searchsigner.TestWorldOptions) {
		options.FloatFunder = &testFloatFunder{}
	})
	signer := world.world.Signer()
	payee := searchsigner.DrawAddress("payee")
	for _, label := range []string{"one", "two"} {
		authorization, _ := world.authorize(label, payee)
		world.submit(world.facilitator.Address(), authorization)
	}
	world.clock.Advance(5 * time.Minute)
	world.base.Mine(1)
	world.finalizeAndSettle()
	world.answerAll()
	if _, err := signer.CheckDay(world.ctx, day); !errors.Is(err, searchsigner.ErrSearchCheckDayNotFinal) {
		t.Fatalf("a day the cursor has not passed was checked: %v", err)
	}

	world.clock.AdvanceTo(day.Add(28 * time.Hour))
	world.base.Mine(1)
	world.finalizeAndSettle()
	result, err := signer.CheckDay(world.ctx, day)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Done || result.Unbalanced || result.ChainCount != 2 || result.ChainValue != 20_000 || result.SettledCount != 2 ||
		result.SettledValue != 20_000 || result.AmbiguousCount != 0 || result.ForeignCount != 0 {
		t.Fatalf("a balanced day came to %+v", result)
	}

	// the next day: one search settled and answered, then a planted transfer, which the settle pass stops on
	world.clock.AdvanceTo(day.Add(29 * time.Hour))
	authorization, _ := world.authorize("three", payee)
	world.submit(world.facilitator.Address(), authorization)
	world.clock.Advance(5 * time.Minute)
	world.base.Mine(1)
	world.finalizeAndSettle()
	world.answerAll()
	world.clock.AdvanceTo(day.Add(30 * time.Hour))
	world.plant("planted")
	world.clock.Advance(5 * time.Minute)
	world.base.Mine(1)
	if settled := world.finalizeAndSettle(); !settled.Stopped {
		t.Fatalf("the planted transfer did not stop the signer: %+v", settled)
	}

	world.clock.AdvanceTo(day.Add(52 * time.Hour))
	world.base.Mine(1)
	world.finalizeAndSettle()
	world.clock.Advance(time.Minute)
	if err := signer.TestFloatPass(world.ctx); err != nil {
		t.Fatalf("the float's pass: %v", err)
	}
	if pages := world.world.Metrics().Value("urnetwork_compute_alarms_total", searchsigner.SearchSignerAlarmDayCheck); pages != 1 {
		t.Fatalf("the unbalanced day paged %v times, want once", pages)
	}
	if unbalanced := world.world.Metrics().Value("urnetwork_compute_search_day_unbalanced"); unbalanced != 1 {
		t.Fatalf("the unbalanced day's gauge reads %v", unbalanced)
	}
	result, err = signer.CheckDay(world.ctx, day.Add(24*time.Hour))
	if err != nil || !result.Unbalanced || result.ChainCount != 2 || result.SettledCount != 1 {
		t.Fatalf("the planted day came to %+v, %v", result, err)
	}
	// the pass checks a day once
	if err := signer.TestFloatPass(world.ctx); err != nil {
		t.Fatal(err)
	}
	if pages := world.world.Metrics().Value("urnetwork_compute_alarms_total", searchsigner.SearchSignerAlarmDayCheck); pages != 1 {
		t.Fatalf("a second pass paged the day again: %v", pages)
	}
}

// Settlements within the windows' reach of midnight: one of the minute 23:59 settled at 23:59:30 is its day's by its
// nonce's row; one of the minute 00:00 settled at 00:00:30 is not the day before's, its row says. Checked at 04:00 the
// day after, once the retention deleted both rows, each is within the reach of the next day's start, so both are
// ambiguous there, and that day balances with its one settlement between none certain and the two.
func TestSearchSignerCheckDayAroundMidnight(t *testing.T) {
	day := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	world := newTestSettleWorldWith(t, day.Add(23*time.Hour+59*time.Minute), func(options *searchsigner.TestWorldOptions) {
		options.FloatFunder = &testFloatFunder{}
	})
	signer := world.world.Signer()
	payee := searchsigner.DrawAddress("payee")
	late, _ := world.authorize("late", payee)
	world.clock.Advance(30 * time.Second)
	world.submit(world.facilitator.Address(), late)
	world.clock.Advance(30 * time.Second)
	early, _ := world.authorize("early", payee)
	world.clock.Advance(30 * time.Second)
	world.submit(world.facilitator.Address(), early)
	world.clock.Advance(5 * time.Minute)
	world.base.Mine(1)
	world.finalizeAndSettle()
	world.answerAll()

	world.clock.AdvanceTo(day.Add(28 * time.Hour))
	world.base.Mine(1)
	world.finalizeAndSettle()
	result, err := signer.CheckDay(world.ctx, day)
	if err != nil || result.Unbalanced || result.ChainCount != 1 || result.AmbiguousCount != 0 || result.SettledCount != 1 {
		t.Fatalf("the day before midnight came to %+v, %v", result, err)
	}

	world.clock.AdvanceTo(day.Add(52 * time.Hour))
	world.base.Mine(1)
	if settled := world.finalizeAndSettle(); settled.PrunedCount == 0 {
		t.Fatalf("the retention deleted no row: %+v", settled)
	}
	result, err = signer.CheckDay(world.ctx, day.Add(24*time.Hour))
	if err != nil || result.Unbalanced || result.ChainCount != 0 || result.AmbiguousCount != 2 || result.AmbiguousValue != 20_000 ||
		result.SettledCount != 1 {
		t.Fatalf("the day after midnight came to %+v, %v", result, err)
	}
}

// The existing search payer cannot ask its independent funder for a refill during an operator stop.
func TestSearchSignerRefillRefused(t *testing.T) {
	funder := &testFloatFunder{}
	world := newTestFloatWorld(t, funder, 10_000)
	if _, err := world.world.Signer().OperatorStop(world.ctx, 1); err != nil {
		t.Fatal(err)
	}
	result := testRefill(t, world)
	if _, calls := funder.made(); !result.Stopped || result.Withdrawals != 0 || calls != 0 {
		t.Fatalf("refill during stop %+v with %d calls", result, calls)
	}
}

// A payer under its low mark alarms before any search ran and with no funder; at the mark it doesn't.
func TestSearchFloatLowWithNoFunder(t *testing.T) {
	for _, c := range []struct {
		held int64
		want float64
	}{{held: 24_999_999, want: 1}, {held: 25_000_000}} {
		world := newTestSettleWorld(t, time.Date(2026, 11, 29, 10, 5, 0, 0, time.UTC))
		payer := computetest.FakeEvmAddress(world.world.Payer())
		world.base.Fund(payer, new(big.Int).Sub(big.NewInt(c.held), world.base.UsdcBalance(payer)))
		if _, err := world.world.Signer().Refill(world.ctx); !errors.Is(err, searchsigner.ErrSearchFloatNoFunder) {
			t.Fatalf("a refill with no funder: %v", err)
		}
		if alarms := world.world.Metrics().Value("urnetwork_compute_alarms_total", searchsigner.SearchSignerAlarmFloatLow); alarms != c.want {
			t.Errorf("%d units held alarmed %v times, want %v", c.held, alarms, c.want)
		}
		if held := world.world.Metrics().Value("urnetwork_compute_search_float_nano_usd"); held != float64(c.held)*1000 {
			t.Errorf("the gauge reads %v", held)
		}
	}
}

// The row that tells an operator the balance holds back neither the low mark's alarm nor the refill.
func TestSearchFloatGoesOnWhereItsRowIsNotWritten(t *testing.T) {
	funder := &testFloatFunder{}
	world := newTestFloatWorld(t, funder, 10_000)
	world.world.Store().FailCall("recordFloat")
	result := testRefill(t, world)
	if _, calls := funder.made(); result.Withdrawals != 1 || calls != 1 {
		t.Fatalf("the refill came to %+v with %d calls", result, calls)
	}
	for _, kind := range []string{searchsigner.SearchSignerAlarmStore, searchsigner.SearchSignerAlarmFloatLow} {
		if alarms := world.world.Metrics().Value("urnetwork_compute_alarms_total", kind); alarms != 1 {
			t.Errorf("%s alarmed %v times", kind, alarms)
		}
	}
}
