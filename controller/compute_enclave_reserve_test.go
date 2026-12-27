// An enclave's month reserve as far as the sidecar repo sees it (DESIGN-SECOND-PASS.md §48.13, §48.14, §48.17's kind 1;
// D-TIER-6, D-TIER-15, D-TIER-16; tier-month-reserve-shapes): its price, its period, and its defaults. Its
// transactions on PostgreSQL and Redis run in server/computet3/compute_enclave_reserve_t3_test.go.
package controller

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// cpu-1 at Cathedral's sealed-1x2, $0.005 an hour and $0.006 with the markup, sets aside $4.32 for 30 days and $4.46
// for a 31-day tier period; cpu-2s twice that; every second is priced, rounded up.
func TestComputeEnclaveReserveAmountIsTheHourPriceForEverySecond(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		price  int64
		period time.Duration
		want   int64
	}{
		{price: 6_000_000, period: 30 * 24 * time.Hour, want: 4_320_000_000},
		{price: 6_000_000, period: 31 * 24 * time.Hour, want: 4_464_000_000},
		{price: 12_000_000, period: 30 * 24 * time.Hour, want: 8_640_000_000},
		{price: 36_000, period: 30 * 24 * time.Hour, want: 25_920_000},
		{price: 7, period: time.Second, want: 1},
	}
	for _, c := range cases {
		got, err := ComputeEnclaveReserveAmount(c.price, start, start.Add(c.period))
		if err != nil || got != c.want {
			t.Errorf("%d an hour for %v: %d, %v, want %d", c.price, c.period, got, err, c.want)
		}
	}
	for label, refused := range map[string]func() (int64, error){
		"no price":      func() (int64, error) { return ComputeEnclaveReserveAmount(0, start, start.Add(time.Hour)) },
		"a past period": func() (int64, error) { return ComputeEnclaveReserveAmount(6_000_000, start, start.Add(-time.Hour)) },
		"no period":     func() (int64, error) { return ComputeEnclaveReserveAmount(6_000_000, start, start) },
	} {
		if _, err := refused(); !errors.Is(err, ErrComputeEnclaveReserveArgs) {
			t.Errorf("%s: %v", label, err)
		}
	}
}

// A month starts at the enclave interval the ask falls in, so the interval running then draws it, and runs
// MonthReserveTime from there, or to a tier period's end.
func TestComputeEnclaveReservePeriodStartsAtTheInterval(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	now := time.Date(2026, 12, 17, 12, 34, 56, 0, time.FixedZone("fixture", -7*3600))
	start, end := computeEnclaveReservePeriod(settings, now, nil)
	wantStart := time.Date(2026, 12, 17, 19, 30, 0, 0, time.UTC)
	if !start.Equal(wantStart) || start.Location() != time.UTC || !end.Equal(wantStart.Add(30*24*time.Hour)) {
		t.Errorf("the period: %v to %v", start, end)
	}
	tierEnd := time.Date(2027, 1, 17, 0, 0, 0, 0, time.UTC)
	if _, end := computeEnclaveReservePeriod(settings, now, &tierEnd); !end.Equal(tierEnd) {
		t.Errorf("a tier's period ends %v", end)
	}
	if settings.MonthReserveTime != 30*24*time.Hour || settings.MonthReserveWarning != 3*24*time.Hour || settings.IndexerGraceTime != 72*time.Hour {
		t.Errorf("the month's settings: %v, %v, %v", settings.MonthReserveTime, settings.MonthReserveWarning, settings.IndexerGraceTime)
	}
}

// A month ended in the interval it began in opens again: the same month, what its charges drew kept and what its
// unbooked intervals still owe left in it, so the balance gives only what the end returned, and what a dearer price adds.
func TestComputeEnclaveReserveAgainTakesWhatTheEndReturned(t *testing.T) {
	start := time.Date(2026, 12, 17, 19, 30, 0, 0, time.UTC)
	end, stopped := start.Add(30*24*time.Hour), start.Add(10*time.Minute)
	month := func(amount int64, renew bool) *model.ComputeReserve {
		enclaveId := sidecar.NewId()
		return &model.ComputeReserve{
			ReserveId: sidecar.NewId(), Kind: model.ComputeReserveKindEnclaveMonth, EnclaveId: &enclaveId, PeriodStart: start,
			PeriodEnd: &end, AmountNanoUsd: amount, Source: model.ComputeReserveSourcePerson, Renew: renew,
		}
	}
	for _, c := range []struct {
		label                        string
		drawn, returned, asked, want int64
	}{
		{label: "nothing booked yet", drawn: 0, returned: 4_319_000_000, asked: 4_320_000_000, want: 4_319_000_000},
		{label: "its last interval booked", drawn: 1_000_000, returned: 4_319_000_000, asked: 4_320_000_000, want: 4_319_000_000},
		{label: "a dearer price", drawn: 1_000_000, returned: 4_319_000_000, asked: 8_640_000_000, want: 8_639_000_000},
		{label: "a price under what it paid", drawn: 1_000_000, returned: 4_319_000_000, asked: 500_000, want: 0},
	} {
		ended, asked := month(4_320_000_000, false), month(c.asked, true)
		ended.DrawnNanoUsd, ended.ReturnedNanoUsd, ended.EndTime = c.drawn, &c.returned, &stopped
		again, need, err := computeEnclaveReserveAgain(ended, asked)
		if err != nil || need != c.want {
			t.Errorf("%s: the balance gives %d, %v, want %d", c.label, need, err, c.want)
			continue
		}
		if again.ReserveId != ended.ReserveId || again.EndTime != nil || again.ReturnedNanoUsd != nil || !again.Renew ||
			again.DrawnNanoUsd != c.drawn || again.LeftNanoUsd() != ended.LeftNanoUsd()+need || again.Check() != nil {
			t.Errorf("%s: the month opened again is %+v", c.label, again)
		}
		if ended.EndTime == nil || ended.ReturnedNanoUsd == nil {
			t.Errorf("%s: the ended month was changed: %+v", c.label, ended)
		}
	}
	open := month(4_320_000_000, true)
	if _, _, err := computeEnclaveReserveAgain(open, month(4_320_000_000, true)); !errors.Is(err, ErrComputeEnclaveReserveArgs) {
		t.Errorf("an open month was opened again: %v", err)
	}
}

// On by default for the network's indexer enclave and an enclave with a keeper; off for an agents' enclave started for
// a task (§48.13's "Defaults").
func TestComputeEnclaveReserveDefaultIsOnForTheIndexerAndKeptEnclaves(t *testing.T) {
	cases := []struct {
		args ComputeEnclaveReserveDefaultArgs
		want bool
	}{
		{args: ComputeEnclaveReserveDefaultArgs{Indexer: true}, want: true},
		{args: ComputeEnclaveReserveDefaultArgs{Kept: true}, want: true},
		{args: ComputeEnclaveReserveDefaultArgs{Indexer: true, Kept: true}, want: true},
		{args: ComputeEnclaveReserveDefaultArgs{}, want: false},
	}
	for _, c := range cases {
		if got := ComputeEnclaveReserveDefault(c.args); got != c.want {
			t.Errorf("%+v: %v", c.args, got)
		}
	}
}

// The month's notice is a kind the server's notices know, so the renewal warning is sent rather than refused.
func TestComputeNoticeMonthReserveDueIsAKind(t *testing.T) {
	found := false
	for _, kind := range computeNoticeKinds {
		if kind == ComputeNoticeMonthReserveDue {
			found = true
		}
	}
	if !found || ComputeNoticeMonthReserveDue != "month_reserve_due" {
		t.Error("month_reserve_due is no notice kind")
	}
}
