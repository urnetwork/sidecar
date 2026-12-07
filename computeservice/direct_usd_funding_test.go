package computeservice_test

import (
	"errors"
	"math"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/model"
)

// TEEP-6's $400 daily forecast and two-day rail lead give an alert below $1,400 and a $2,000 target. The advice names
// the read it used and treats an unavailable balance as needing refresh.
func TestPlanComputeDirectUSDFunding(t *testing.T) {
	const dollar = int64(1_000_000_000)
	const lead = 48 * time.Hour
	const maxBalanceAge = time.Hour
	now := time.Date(2026, 12, 7, 13, 0, 0, 0, time.UTC)
	forecast := computeservice.NewComputeTreasuryForecast(
		computeservice.ComputeProviderIdReference, now, testCostDays(now, 7, 400, 0), 0, 0, nil,
	)
	observationId := operator.Id{15: 1}
	low := model.ComputeProviderLedgerEntry{
		EntryId:       observationId,
		Provider:      int16(computeservice.ComputeProviderCodeReference),
		Kind:          model.ComputeProviderLedgerBalance,
		EntryTime:     now.Add(-15 * time.Minute),
		AmountNanoUsd: 1390 * dollar,
	}
	atFloor := low
	atFloor.AmountNanoUsd = 1400 * dollar
	inBand := low
	inBand.AmountNanoUsd = 1500 * dollar
	empty := low
	empty.AmountNanoUsd = 0
	stale := low
	stale.EntryTime = now.Add(-maxBalanceAge)
	future := low
	future.EntryTime = now.Add(time.Second)
	otherProvider := low
	otherProvider.Provider = int16(computeservice.ComputeProviderCodeParallel)
	review := low
	review.Kind = model.ComputeProviderLedgerReview
	noId := low
	noId.EntryId = operator.Id{}
	negative := low
	negative.AmountNanoUsd = -dollar
	reviewText := "synthetic review"
	withDay := low
	withDay.Day = &now
	withNote := low
	withNote.Note = &reviewText
	withReviewedTime := low
	withReviewedTime.ReviewedTime = &now
	withReviewReference := low
	withReviewReference.ReviewReference = &reviewText

	cases := []struct {
		name      string
		balance   *model.ComputeProviderLedgerEntry
		status    computeservice.ComputeDirectUSDFundingStatus
		id        operator.Id
		topUp     int64
		wantError bool
	}{
		{name: "below the floor", balance: &low, status: computeservice.ComputeDirectUSDFundingTopUp, id: observationId, topUp: 610 * dollar},
		{name: "at the floor", balance: &atFloor, status: computeservice.ComputeDirectUSDFundingSufficient, id: observationId},
		{name: "between the floor and the target", balance: &inBand, status: computeservice.ComputeDirectUSDFundingSufficient, id: observationId},
		{name: "empty prepaid balance", balance: &empty, status: computeservice.ComputeDirectUSDFundingTopUp, id: observationId, topUp: 2000 * dollar},
		{name: "no balance", status: computeservice.ComputeDirectUSDFundingNeedsBalance},
		{name: "expired observation", balance: &stale, status: computeservice.ComputeDirectUSDFundingNeedsBalance},
		{name: "future observation", balance: &future, wantError: true},
		{name: "another provider's observation", balance: &otherProvider, wantError: true},
		{name: "treasury review", balance: &review, wantError: true},
		{name: "observation without identity", balance: &noId, wantError: true},
		{name: "negative prepaid balance", balance: &negative, wantError: true},
		{name: "balance with a review day", balance: &withDay, wantError: true},
		{name: "balance with a review note", balance: &withNote, wantError: true},
		{name: "balance with a review time", balance: &withReviewedTime, wantError: true},
		{name: "balance with a review reference", balance: &withReviewReference, wantError: true},
	}
	for _, c := range cases {
		plan, err := computeservice.PlanComputeDirectUSDFunding(now, forecast, c.balance, lead, maxBalanceAge)
		if c.wantError {
			if !errors.Is(err, computeservice.ErrComputeDirectUSDFundingInput) || plan != (computeservice.ComputeDirectUSDFundingPlan{}) {
				t.Errorf("%s: got %+v, %v, want an input refusal without a funding plan", c.name, plan, err)
			}
			continue
		}
		want := computeservice.ComputeDirectUSDFundingPlan{
			Status:            c.status,
			BalanceEntryId:    c.id,
			AlertBelowNanoUsd: 1400 * dollar,
			TargetNanoUsd:     2000 * dollar,
			TopUpNanoUsd:      c.topUp,
		}
		if err != nil || plan != want {
			t.Errorf("%s: got %+v, %v, want %+v", c.name, plan, err, want)
		}
	}
	first, firstErr := computeservice.PlanComputeDirectUSDFunding(now, forecast, &low, lead, maxBalanceAge)
	repeat, repeatErr := computeservice.PlanComputeDirectUSDFunding(now, forecast, &low, lead, maxBalanceAge)
	if firstErr != nil || repeatErr != nil || repeat != first {
		t.Errorf("repeated observation: first %+v, %v, then %+v, %v", first, firstErr, repeat, repeatErr)
	}

	fractionalForecast := *forecast
	fractionalForecast.DailyNanoUsd = 1
	fractionalBalance := low
	fractionalBalance.AmountNanoUsd = 1
	fractional, err := computeservice.PlanComputeDirectUSDFunding(now, &fractionalForecast, &fractionalBalance, 0, maxBalanceAge)
	if err != nil || fractional.Status != computeservice.ComputeDirectUSDFundingTopUp ||
		fractional.AlertBelowNanoUsd != 2 || fractional.TargetNanoUsd != 3 || fractional.TopUpNanoUsd != 2 {
		t.Errorf("a fractional alert floor: got %+v, %v", fractional, err)
	}

	exactLimit := *forecast
	exactLimit.DailyNanoUsd = math.MaxInt64 / 7
	largest, err := computeservice.PlanComputeDirectUSDFunding(now, &exactLimit, &empty, 4*24*time.Hour, maxBalanceAge)
	if err != nil || largest.Status != computeservice.ComputeDirectUSDFundingTopUp ||
		largest.BalanceEntryId != observationId || largest.TargetNanoUsd != math.MaxInt64 || largest.TopUpNanoUsd != math.MaxInt64 {
		t.Errorf("the largest representable target: got %+v, %v", largest, err)
	}

	hugeForecast := *forecast
	hugeForecast.DailyNanoUsd = math.MaxInt64
	unknown := *forecast
	unknown.Provider = "fixture-unknown"
	invalid := []struct {
		name          string
		forecast      *computeservice.ComputeTreasuryForecast
		lead          time.Duration
		maxBalanceAge time.Duration
	}{
		{name: "no forecast", lead: lead, maxBalanceAge: maxBalanceAge},
		{name: "unknown forecast provider", forecast: &unknown, lead: lead, maxBalanceAge: maxBalanceAge},
		{name: "unrepresentable target", forecast: &hugeForecast, lead: lead, maxBalanceAge: maxBalanceAge},
		{name: "unrepresentable rail duration", forecast: forecast, lead: time.Duration(math.MaxInt64), maxBalanceAge: maxBalanceAge},
		{name: "no observation window", forecast: forecast, lead: lead},
	}
	for _, c := range invalid {
		plan, err := computeservice.PlanComputeDirectUSDFunding(now, c.forecast, &low, c.lead, c.maxBalanceAge)
		if !errors.Is(err, computeservice.ErrComputeDirectUSDFundingInput) || plan != (computeservice.ComputeDirectUSDFundingPlan{}) {
			t.Errorf("%s: got %+v, %v, want an input refusal without a funding plan", c.name, plan, err)
		}
	}
}
