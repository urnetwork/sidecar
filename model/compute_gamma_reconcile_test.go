package model

import (
	"testing"
	"time"
)

const testReconcileUsd int64 = 1_000_000_000

// A day's bill is the fall of the balance between its two midnights, each taken between the reads around it, the
// credits added back; and there is none where a read or a credit is missing.
func TestAProvidersBalanceDayIsItsBill(t *testing.T) {
	start := time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 0, 1)
	read := func(at time.Time, usd int64) computeProviderBalanceRead {
		return computeProviderBalanceRead{at: at, balanceNanoUsd: usd * testReconcileUsd}
	}
	credit := func(at time.Time, usd int64) computeProviderBalanceCredit {
		return computeProviderBalanceCredit{creditedTime: &at, creditedNanoUsd: usd * testReconcileUsd}
	}
	half := 30 * time.Minute
	steady := [4]computeProviderBalanceRead{read(start.Add(-half), 100), read(start.Add(half), 98), read(end.Add(-half), 60), read(end.Add(half), 58)}
	overdrawn := [4]computeProviderBalanceRead{read(start, 1), read(start.Add(half), 1), read(end, -3), read(end.Add(half), -3)}
	toppedUp := [4]computeProviderBalanceRead{read(start.Add(-half), 10), read(start.Add(half), 58), read(end.Add(-half), 40), read(end.Add(half), 38)}
	late := steady
	late[3].at = end.Add(4 * time.Hour)
	for _, c := range []struct {
		name    string
		reads   [4]computeProviderBalanceRead
		credits []computeProviderBalanceCredit
		// the bill in dollars, negative for none
		billUsd int64
	}{
		{name: "a steady day", reads: steady, billUsd: 40},
		{name: "a debt", reads: overdrawn, billUsd: 4},
		{name: "a credit during the day", reads: steady, credits: []computeProviderBalanceCredit{credit(start.Add(6*time.Hour), 25)}, billUsd: 65},
		{name: "a credit between the reads around midnight", reads: toppedUp,
			credits: []computeProviderBalanceCredit{credit(start.Add(10*time.Minute), 50)}, billUsd: 20},
		{name: "the same credit nobody recorded", reads: toppedUp, billUsd: -1},
		{name: "a payment not credited yet", reads: steady, credits: []computeProviderBalanceCredit{{}}, billUsd: -1},
		{name: "no read near the day's end", reads: late, billUsd: -1},
	} {
		day := computeProviderBalanceDayOf(c.reads, c.credits, start, end, 3*time.Hour)
		if c.billUsd < 0 {
			if day != nil {
				t.Errorf("%s: a bill of %+v", c.name, day)
			}
			continue
		}
		if day == nil || day.OpeningNanoUsd+day.CreditedNanoUsd-day.ClosingNanoUsd != c.billUsd*testReconcileUsd {
			t.Errorf("%s: %+v, want a bill of $%d", c.name, day, c.billUsd)
		}
	}
}

// The day before is due from the job's time on, and stays the one due until the next day's time.
func TestTheDayAReconciliationIsDue(t *testing.T) {
	monday := time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)
	for at, want := range map[time.Time]time.Time{
		monday.Add(28 * time.Hour):             monday,
		monday.Add(52*time.Hour - time.Second): monday,
		monday.Add(28*time.Hour - time.Second): monday.AddDate(0, 0, -1),
	} {
		if day := ComputeReconcileDayDue(at, 4*time.Hour); !day.Equal(want) || !ComputeReconcileDayClosed(day, at) {
			t.Errorf("at %v the day due is %v, want %v", at, day, want)
		}
	}
}
