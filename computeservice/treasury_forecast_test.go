package computeservice_test

// Every provider's forecast (GAMMA-M12-01; DESIGN-COMPUTE §10.4, D-GAMMA-5): the largest of P's trailing mean, its
// running enclaves with its trailing inference, and its floor, over whole UTC days before today; and the days a balance
// lasts at it, the balance check's page and a top-up's amount (QD-1636, QD-1637). The forecast's read of the charges
// runs on the private stack (server/computet3's TestComputeTreasuryForecastsReadTheCharges).

import (
	"math"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/computeservice"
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

// At $100 a day: $250 lasts 60 hours; $450 is under the page's 5 days and $500 is not; a top-up raises $300 to the
// 14 days' $1,400 and asks nothing of $1,500; nothing lasts nothing; a forecast of nothing lasts for ever.
func TestComputeTreasuryForecastDaysLeft(t *testing.T) {
	forecast := computeservice.NewComputeTreasuryForecast(computeservice.ComputeProviderIdChutes, time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC),
		nil, 0, 100*testDollar, nil)
	if lasts := forecast.Lasts(250 * testDollar); lasts != 60*time.Hour {
		t.Errorf("$250 lasts %s", lasts)
	}
	if !forecast.Low(450*testDollar, nil) || forecast.Low(500*testDollar, nil) {
		t.Error("the page's 5 days")
	}
	if topUp := forecast.TopUpNanoUsd(300*testDollar, nil); topUp != 1100*testDollar {
		t.Errorf("a top-up of $300 asks %d", topUp)
	}
	if topUp := forecast.TopUpNanoUsd(1500*testDollar, nil); topUp != 0 {
		t.Errorf("a top-up of $1,500 asks %d", topUp)
	}
	if topUp := forecast.TopUpNanoUsd(-10*testDollar, nil); topUp != 1400*testDollar {
		t.Errorf("an overdrawn account asks %d", topUp)
	}
	if forecast.Lasts(0) != 0 || forecast.Lasts(-1) != 0 || !forecast.Low(0, nil) {
		t.Error("nothing lasts")
	}
	settings := computeservice.DefaultGammaTreasurySettings()
	settings.PageUnder = 2 * 24 * time.Hour
	if forecast.Low(450*testDollar, settings) {
		t.Error("the page follows the settings")
	}
	idle := computeservice.NewComputeTreasuryForecast(computeservice.ComputeProviderIdChutes, time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC), nil, 0, 0, nil)
	if idle.DailyNanoUsd != 0 || idle.Lasts(1) != time.Duration(math.MaxInt64) || idle.Low(1, nil) || idle.TopUpNanoUsd(0, nil) != 0 {
		t.Errorf("a forecast of nothing: %+v", idle)
	}
}
