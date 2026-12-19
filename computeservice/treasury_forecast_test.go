package computeservice_test

// Every provider's forecast (GAMMA-M12-01; DESIGN-COMPUTE §10.4, D-GAMMA-5): the largest of P's trailing mean, its
// running enclaves with its trailing inference, and its floor, over whole UTC days before today; and the days a balance
// lasts at it, the balance check's page and a top-up's amount (QD-1636, QD-1637), each from the pair the provider's
// method names (QD-1776): under 3 days and up to 7 for gamma, under 5 and up to 14 for a provider paid by hand, neither
// for a provider compute_gamma.yml gives no method. ComputeTreasuryForecasts runs here over a database that answers the
// window's cost days; its SQL runs on the private stack (server/computet3's TestComputeTreasuryForecastsReadTheCharges).

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/model"
)

const testDollar = int64(computeservice.GammaUnitsPerGamma)

// The window's days, each costing costDollars with enclaveDollars of it the enclave kinds', ending the day before until.
func testCostDays(until time.Time, dayCount int, costDollars int64, enclaveDollars int64) []*computeservice.ComputeTreasuryCostDay {
	today := time.Date(until.Year(), until.Month(), until.Day(), 0, 0, 0, 0, time.UTC)
	costDays := []*computeservice.ComputeTreasuryCostDay{}
	for i := 1; i <= dayCount; i += 1 {
		costDays = append(costDays, &computeservice.ComputeTreasuryCostDay{
			Day:                today.AddDate(0, 0, -i),
			CostNanoUsd:        costDollars * testDollar,
			EnclaveCostNanoUsd: enclaveDollars * testDollar,
		})
	}
	return costDays
}

// A new provider forecasts its floor; a GPU enclave bigger than P's history forecasts the enclave's day with P's
// inference; a busy history forecasts its mean; a missing day counts as nothing; days outside the window, today's
// among them, are not read; refunds never take a mean under nothing, so the floor holds.
func TestComputeTreasuryForecastTakesTheLargest(t *testing.T) {
	until := time.Date(2026, 12, 3, 15, 30, 0, 0, time.UTC)
	cases := []struct {
		label         string
		costDays      []*computeservice.ComputeTreasuryCostDay
		enclaveHourly int64
		floor         int64
		daily         int64
		basis         computeservice.ComputeTreasuryForecastBasis
	}{
		{label: "a new provider at its floor", floor: 200 * testDollar, daily: 200 * testDollar, basis: computeservice.ComputeTreasuryForecastFloor},
		{
			label:         "a GPU enclave bigger than P's history",
			costDays:      testCostDays(until, 7, 70, 10),
			enclaveHourly: 50 * testDollar,
			floor:         100 * testDollar,
			// $50 an hour for a day, and $60 a day of inference
			daily: (24*50 + 60) * testDollar,
			basis: computeservice.ComputeTreasuryForecastEnclaves,
		},
		{
			label:    "a busy history",
			costDays: testCostDays(until, 7, 700, 0),
			floor:    100 * testDollar,
			daily:    700 * testDollar,
			basis:    computeservice.ComputeTreasuryForecastTrailing,
		},
		{
			label:    "three days of seven",
			costDays: testCostDays(until, 3, 700, 0),
			floor:    100 * testDollar,
			daily:    300 * testDollar,
			basis:    computeservice.ComputeTreasuryForecastTrailing,
		},
		{
			label: "days outside the window",
			costDays: append(testCostDays(until.AddDate(0, 0, -7), 3, 7000, 0), &computeservice.ComputeTreasuryCostDay{
				Day: time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC), CostNanoUsd: 7000 * testDollar,
			}),
			floor: 100 * testDollar,
			daily: 100 * testDollar,
			basis: computeservice.ComputeTreasuryForecastFloor,
		},
		{
			label:    "refunds past the costs",
			costDays: testCostDays(until, 7, -1000, 0),
			floor:    100 * testDollar,
			daily:    100 * testDollar,
			basis:    computeservice.ComputeTreasuryForecastFloor,
		},
	}
	for _, c := range cases {
		forecast := computeservice.NewComputeTreasuryForecast(computeservice.ComputeProviderIdEngy, until, c.costDays, c.enclaveHourly, c.floor, nil)
		if forecast.DailyNanoUsd != c.daily || forecast.Basis != c.basis || forecast.Provider != computeservice.ComputeProviderIdEngy {
			t.Errorf("%s: %+v, want %d by %s", c.label, forecast, c.daily, c.basis)
		}
		if forecast.DailyNanoUsd < forecast.TrailingDailyNanoUsd || forecast.DailyNanoUsd < forecast.EnclavesDailyNanoUsd ||
			forecast.DailyNanoUsd < forecast.FloorNanoUsd {
			t.Errorf("%s: the forecast is not the largest: %+v", c.label, forecast)
		}
	}
	// the window follows the settings
	settings := computeservice.DefaultGammaTreasurySettings()
	settings.ForecastTrailingDayCount = 3
	if forecast := computeservice.NewComputeTreasuryForecast(computeservice.ComputeProviderIdEngy, until, testCostDays(until, 7, 30, 0), 0, 0,
		settings); forecast.DailyNanoUsd != 30*testDollar {
		t.Errorf("a 3-day window: %+v", forecast)
	}
	// an hourly rate past what a day of nano-USD counts is held at the largest
	if forecast := computeservice.NewComputeTreasuryForecast(computeservice.ComputeProviderIdLium, until, nil, math.MaxInt64/2, 0,
		nil); forecast.DailyNanoUsd != math.MaxInt64 || forecast.Basis != computeservice.ComputeTreasuryForecastEnclaves {
		t.Errorf("a vast rate: %+v", forecast)
	}
}

// A forecast of dailyDollars a day, its floor's, for provider paid by method.
func testForecast(provider computeservice.ComputeProviderId, method computeservice.ComputeProviderPaymentMethod, dailyDollars int64) *computeservice.ComputeTreasuryForecast {
	forecast := computeservice.NewComputeTreasuryForecast(provider, time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC), nil, 0, dailyDollars*testDollar, nil)
	forecast.Method = method
	return forecast
}

// Low's answer for balanceNanoUsd; a refusal fails the test.
func testLow(t *testing.T, forecast *computeservice.ComputeTreasuryForecast, balanceNanoUsd int64, settings *computeservice.GammaTreasurySettings) bool {
	t.Helper()
	low, err := forecast.Low(balanceNanoUsd, settings)
	if err != nil {
		t.Fatalf("%s's page: %v", forecast.Provider, err)
	}
	return low
}

// TopUpNanoUsd's answer for balanceNanoUsd; a refusal fails the test.
func testTopUp(t *testing.T, forecast *computeservice.ComputeTreasuryForecast, balanceNanoUsd int64, settings *computeservice.GammaTreasurySettings) int64 {
	t.Helper()
	topUp, err := forecast.TopUpNanoUsd(balanceNanoUsd, settings)
	if err != nil {
		t.Fatalf("%s's target: %v", forecast.Provider, err)
	}
	return topUp
}

// At $100 a day, for a provider paid by hand (QD-1637, QD-1776): $250 lasts 60 hours; $450 is under the page's 5 days
// and $500 is not; a top-up raises $300 to the 14 days' $1,400 and asks nothing of $1,500; nothing lasts nothing; gamma's
// pair is not its; a forecast of nothing lasts for ever.
func TestComputeTreasuryForecastDaysLeft(t *testing.T) {
	forecast := testForecast(computeservice.ComputeProviderIdChutes, computeservice.ComputeProviderPaymentApiKey, 100)
	if lasts := forecast.Lasts(250 * testDollar); lasts != 60*time.Hour {
		t.Errorf("$250 lasts %s", lasts)
	}
	if !testLow(t, forecast, 450*testDollar, nil) || testLow(t, forecast, 500*testDollar, nil) {
		t.Error("the page's 5 days")
	}
	if topUp := testTopUp(t, forecast, 300*testDollar, nil); topUp != 1100*testDollar {
		t.Errorf("a top-up of $300 asks %d", topUp)
	}
	if topUp := testTopUp(t, forecast, 1500*testDollar, nil); topUp != 0 {
		t.Errorf("a top-up of $1,500 asks %d", topUp)
	}
	if topUp := testTopUp(t, forecast, -10*testDollar, nil); topUp != 1400*testDollar {
		t.Errorf("an overdrawn account asks %d", topUp)
	}
	if forecast.Lasts(0) != 0 || forecast.Lasts(-1) != 0 || !testLow(t, forecast, 0, nil) {
		t.Error("nothing lasts")
	}
	settings := computeservice.DefaultGammaTreasurySettings()
	settings.ManualPageUnder = 2 * 24 * time.Hour
	if testLow(t, forecast, 450*testDollar, settings) {
		t.Error("the page follows the settings")
	}
	settings = computeservice.DefaultGammaTreasurySettings()
	settings.GammaPageUnder, settings.GammaTopUpTo = time.Hour, 2*time.Hour
	if !testLow(t, forecast, 450*testDollar, settings) || testTopUp(t, forecast, 0, settings) != 1400*testDollar {
		t.Error("a provider paid by hand read gamma's pair")
	}
	idle := testForecast(computeservice.ComputeProviderIdChutes, computeservice.ComputeProviderPaymentApiKey, 0)
	if idle.DailyNanoUsd != 0 || idle.Lasts(1) != time.Duration(math.MaxInt64) || testLow(t, idle, 1, nil) || testTopUp(t, idle, 0, nil) != 0 {
		t.Errorf("a forecast of nothing: %+v", idle)
	}
}

// At $100 a day, for a provider paid in gamma (QD-1776): a balance under 3 days pages and one at 3 days or over does
// not, $450 included, which would page a provider paid by hand; a top-up raises the account to 7 days, $700, where it
// lasts a week, and asks nothing of $1,000, under a manual provider's 14 days; the pair follows gamma's settings, never
// the manual ones.
func TestComputeTreasuryForecastGammaWeek(t *testing.T) {
	forecast := testForecast(computeservice.ComputeProviderIdEngy, computeservice.ComputeProviderPaymentGamma, 100)
	if !testLow(t, forecast, 300*testDollar-1, nil) || !testLow(t, forecast, 0, nil) {
		t.Error("under 3 days does not page")
	}
	for _, balance := range []int64{300 * testDollar, 450 * testDollar, 700 * testDollar} {
		if testLow(t, forecast, balance, nil) {
			t.Errorf("$%d pages", balance/testDollar)
		}
	}
	if topUp := testTopUp(t, forecast, 250*testDollar, nil); topUp != 450*testDollar {
		t.Errorf("a top-up of $250 asks %d", topUp)
	}
	if topUp := testTopUp(t, forecast, -10*testDollar, nil); topUp != 700*testDollar {
		t.Errorf("an overdrawn account asks %d", topUp)
	}
	for _, balance := range []int64{700 * testDollar, 1000 * testDollar} {
		if topUp := testTopUp(t, forecast, balance, nil); topUp != 0 {
			t.Errorf("a top-up of $%d asks %d", balance/testDollar, topUp)
		}
	}
	if lasts := forecast.Lasts(250*testDollar + testTopUp(t, forecast, 250*testDollar, nil)); lasts != 7*24*time.Hour {
		t.Errorf("a topped-up account lasts %s", lasts)
	}

	settings := computeservice.DefaultGammaTreasurySettings()
	settings.GammaPageUnder, settings.GammaTopUpTo = 24*time.Hour, 2*24*time.Hour
	if testLow(t, forecast, 100*testDollar, settings) || !testLow(t, forecast, 100*testDollar-1, settings) {
		t.Error("the page follows gamma's settings")
	}
	if topUp := testTopUp(t, forecast, 0, settings); topUp != 200*testDollar {
		t.Errorf("gamma's settings' target asks %d", topUp)
	}
	settings = computeservice.DefaultGammaTreasurySettings()
	settings.ManualPageUnder, settings.ManualTopUpTo = 30*24*time.Hour, 60*24*time.Hour
	if testLow(t, forecast, 300*testDollar, settings) || testTopUp(t, forecast, 0, settings) != 700*testDollar {
		t.Error("a provider paid in gamma read the manual pair")
	}
}

// A forecast whose provider compute_gamma.yml gives no method, or one this build does not know, has neither pair
// (QD-1776): Low refuses it answering true, so a caller paging on the answer pages, and TopUpNanoUsd refuses it
// answering nothing; neither takes the manual providers' longer pair, nor gamma's. A new forecast carries no method.
func TestComputeTreasuryForecastRefusesAProviderWithoutAMethod(t *testing.T) {
	if forecast := computeservice.NewComputeTreasuryForecast(computeservice.ComputeProviderIdLium, time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC),
		nil, 0, 100*testDollar, nil); forecast.Method != computeservice.ComputeProviderPaymentNone {
		t.Errorf("a new forecast is paid by %s", forecast.Method)
	}
	for _, method := range []computeservice.ComputeProviderPaymentMethod{computeservice.ComputeProviderPaymentNone, 9} {
		forecast := testForecast(computeservice.ComputeProviderIdLium, method, 100)
		// 30 days, past every pair's page
		low, err := forecast.Low(3000*testDollar, nil)
		if !low || !errors.Is(err, computeservice.ErrGammaTreasuryConfig) || !strings.Contains(err.Error(), "lium") {
			t.Errorf("%s: Low answers %t, %v", method, low, err)
		}
		topUp, err := forecast.TopUpNanoUsd(0, nil)
		if topUp != 0 || !errors.Is(err, computeservice.ErrGammaTreasuryConfig) || !strings.Contains(err.Error(), "lium") {
			t.Errorf("%s: TopUpNanoUsd answers %d, %v", method, topUp, err)
		}
	}
}

// A database answering the forecast's one read, the window's cost days, with those of costDays inside the window it is
// asked for, as compute_charge's days would be; it refuses every other statement and records each window read.
type testCostDayDb struct {
	costDays  []*model.ComputeProviderCostDay
	stateLock sync.Mutex
	windows   [][2]time.Time
}

func (self *testCostDayDb) Db(ctx context.Context, callback func(conn operator.DbConn) error, options ...operator.DbOption) error {
	return callback(&testCostDayConn{db: self})
}

func (self *testCostDayDb) Tx(ctx context.Context, callback func(tx operator.DbTx) error, options ...operator.DbOption) error {
	return errors.New("the forecast writes nothing")
}

// Each window read, in order.
func (self *testCostDayDb) readWindows() [][2]time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([][2]time.Time{}, self.windows...)
}

// A connection of a testCostDayDb.
type testCostDayConn struct {
	db *testCostDayDb
}

func (self *testCostDayConn) Query(ctx context.Context, sql string, args ...any) (operator.DbRows, error) {
	if !strings.Contains(sql, "FROM compute_charge") || len(args) != 3 {
		return nil, fmt.Errorf("not the forecast's read: %s", sql)
	}
	start, startOk := args[0].(time.Time)
	end, endOk := args[1].(time.Time)
	if !startOk || !endOk {
		return nil, fmt.Errorf("a window of %T and %T", args[0], args[1])
	}
	func() {
		self.db.stateLock.Lock()
		defer self.db.stateLock.Unlock()
		self.db.windows = append(self.db.windows, [2]time.Time{start, end})
	}()
	rows := &testCostDayRows{index: -1}
	for _, costDay := range self.db.costDays {
		if !costDay.Day.Before(start) && costDay.Day.Before(end) {
			rows.costDays = append(rows.costDays, costDay)
		}
	}
	return rows, nil
}

func (self *testCostDayConn) Exec(ctx context.Context, sql string, args ...any) (operator.DbResult, error) {
	return operator.DbResult{}, errors.New("the forecast writes nothing")
}

func (self *testCostDayConn) Batch(ctx context.Context, batch *operator.DbBatch, read func(results operator.DbBatchResults) error) error {
	return errors.New("the forecast writes nothing")
}

// The cost days a testCostDayConn answers, in order.
type testCostDayRows struct {
	costDays []*model.ComputeProviderCostDay
	index    int
}

func (self *testCostDayRows) Next() bool {
	self.index += 1
	return self.index < len(self.costDays)
}

// Reconciliation and the forecast share the same cost and overrun aggregates.
func (self *testCostDayRows) Scan(dest ...any) error {
	if len(dest) != 6 {
		return fmt.Errorf("a cost day scanned into %d columns", len(dest))
	}
	provider, providerOk := dest[0].(*int16)
	day, dayOk := dest[1].(*time.Time)
	costNanoUsd, costOk := dest[2].(*int64)
	enclaveCostNanoUsd, enclaveCostOk := dest[3].(*int64)
	overrunCount, countOk := dest[4].(*int64)
	overrunNanoUsd, overrunOk := dest[5].(*int64)
	if !providerOk || !dayOk || !costOk || !enclaveCostOk || !countOk || !overrunOk {
		return fmt.Errorf("a cost day scanned into %T, %T, %T, %T, %T and %T", dest...)
	}
	costDay := self.costDays[self.index]
	*provider, *day, *costNanoUsd, *enclaveCostNanoUsd = costDay.Provider, costDay.Day, costDay.CostNanoUsd, costDay.EnclaveCostNanoUsd
	*overrunCount, *overrunNanoUsd = costDay.OverrunCount, costDay.OverrunNanoUsd
	return nil
}

func (self *testCostDayRows) Err() error {
	return nil
}

func (self *testCostDayRows) Close() {
}

// An Env granting only a testCostDayDb: the forecast reads nothing else.
type testCostDayEnv struct {
	operator.Env
	db *testCostDayDb
}

func (self *testCostDayEnv) Db() (operator.Db, error) {
	return self.db, nil
}

// The running enclaves' hourly rates a test gives, by provider.
type testEnclaveRates map[computeservice.ComputeProviderId]int64

func (self testEnclaveRates) ProviderHourlyNanoUsd(env operator.Env, ctx context.Context) (map[computeservice.ComputeProviderId]int64, error) {
	return map[computeservice.ComputeProviderId]int64(self), nil
}

// Through ComputeTreasuryForecasts, the way the balance check reads every provider (QD-1776): compute_gamma.yml pays
// engy in gamma and Chutes by hand, and Lium, which runs an enclave, is not listed. Each forecast carries its method from
// the file. Engy, at its week's $300 a day, pages under 3 days, $900, and is topped up to 7, $2,100; Chutes, at its $500
// floor, pages under 5 days, $2,500, and is topped up to 14, $7,000; Lium keeps its forecast, $48 a day, and its page
// and target are refused. Without a file every provider's are refused.
func TestComputeTreasuryForecastsBoundEachProviderByItsMethod(t *testing.T) {
	now := time.Date(2026, 12, 8, 15, 30, 0, 0, time.UTC)
	today := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	db := &testCostDayDb{}
	for i := 1; i <= 7; i += 1 {
		db.costDays = append(db.costDays, &model.ComputeProviderCostDay{
			Provider:       int16(computeservice.ComputeProviderCodeEngy),
			Day:            today.AddDate(0, 0, -i),
			CostNanoUsd:    300 * testDollar,
			OverrunCount:   1,
			OverrunNanoUsd: 2 * testDollar,
		})
	}
	// today's charges are outside the window
	db.costDays = append(db.costDays, &model.ComputeProviderCostDay{
		Provider:    int16(computeservice.ComputeProviderCodeEngy),
		Day:         today,
		CostNanoUsd: 7000 * testDollar,
	})
	env := &testCostDayEnv{db: db}
	rates := testEnclaveRates{computeservice.ComputeProviderIdLium: 2 * testDollar}

	forecasts, err := computeservice.ComputeTreasuryForecasts(env, context.Background(), testGammaConfig(t), rates, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(forecasts) != 3 {
		t.Fatalf("forecasts for %v", forecasts)
	}
	if windows := db.readWindows(); len(windows) != 1 || !windows[0][0].Equal(today.AddDate(0, 0, -7)) || !windows[0][1].Equal(today) {
		t.Errorf("the charges were read over %v", windows)
	}

	engy := forecasts[computeservice.ComputeProviderIdEngy]
	if engy == nil || engy.Method != computeservice.ComputeProviderPaymentGamma || engy.DailyNanoUsd != 300*testDollar ||
		engy.Basis != computeservice.ComputeTreasuryForecastTrailing {
		t.Fatalf("engy's forecast %+v", engy)
	}
	if !testLow(t, engy, 900*testDollar-1, nil) || testLow(t, engy, 900*testDollar, nil) || testLow(t, engy, 1400*testDollar, nil) {
		t.Error("engy's page is not under 3 days")
	}
	if topUp := testTopUp(t, engy, 600*testDollar, nil); topUp != 1500*testDollar {
		t.Errorf("engy's top-up from $600 asks %d", topUp)
	}

	chutes := forecasts[computeservice.ComputeProviderIdChutes]
	if chutes == nil || chutes.Method != computeservice.ComputeProviderPaymentApiKey || chutes.DailyNanoUsd != 500*testDollar ||
		chutes.Basis != computeservice.ComputeTreasuryForecastFloor {
		t.Fatalf("Chutes' forecast %+v", chutes)
	}
	if !testLow(t, chutes, 2500*testDollar-1, nil) || !testLow(t, chutes, 1500*testDollar, nil) || testLow(t, chutes, 2500*testDollar, nil) {
		t.Error("Chutes' page is not under 5 days")
	}
	if topUp := testTopUp(t, chutes, 1000*testDollar, nil); topUp != 6000*testDollar {
		t.Errorf("Chutes' top-up from $1,000 asks %d", topUp)
	}

	lium := forecasts[computeservice.ComputeProviderIdLium]
	if lium == nil || lium.Method != computeservice.ComputeProviderPaymentNone || lium.DailyNanoUsd != 48*testDollar {
		t.Fatalf("Lium's forecast %+v", lium)
	}
	if low, err := lium.Low(10000*testDollar, nil); !low || !errors.Is(err, computeservice.ErrGammaTreasuryConfig) {
		t.Errorf("Lium's page: %t, %v", low, err)
	}
	if topUp, err := lium.TopUpNanoUsd(0, nil); topUp != 0 || !errors.Is(err, computeservice.ErrGammaTreasuryConfig) {
		t.Errorf("Lium's target: %d, %v", topUp, err)
	}

	forecasts, err = computeservice.ComputeTreasuryForecasts(env, context.Background(), nil, rates, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(forecasts) != 2 {
		t.Fatalf("forecasts without a file for %v", forecasts)
	}
	for id, forecast := range forecasts {
		if _, err := forecast.TopUpNanoUsd(0, nil); forecast.Method != computeservice.ComputeProviderPaymentNone ||
			!errors.Is(err, computeservice.ErrGammaTreasuryConfig) {
			t.Errorf("%s without a file: %+v, %v", id, forecast, err)
		}
	}
}
