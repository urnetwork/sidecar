package controller

import (
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/model"
)

// A rebuilt projection counts a search once across its hold, settlement and
// book commit. Replaying a snapshot with its rows in the other order gives
// the same result, even when a booked operation's retained row is supplied.
func TestComputeRebuildRestoresSearchBookingTransitions(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	networkId, sidecarId := testOpKeyId(0x10), testOpKeyId(0x20)
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	const paid = 10_000_000_000
	const fee = 12_000_000
	const topUp = 1_000_000_000

	open := &model.ComputeOp{
		OpKey: testOpKeyId(0x30), NetworkId: networkId, SidecarId: sidecarId,
		Kind: model.ComputeChargeKindWebSearch, State: model.ComputeOpStateOpen,
		StartTime: now, HoldNanoUsd: fee, ReserveNanoUsd: fee,
	}
	settled := *open
	settled.State = model.ComputeOpStateSettled
	settled.Outcome = &model.ComputeOpOutcome{AmountNanoUsd: fee}
	applied := settled
	applied.State = model.ComputeOpStateApplied
	anotherHold := *open
	anotherHold.OpKey = testOpKeyId(0x40)
	bookedDay := &model.ComputeBookedDay{
		Day: now.Truncate(24 * time.Hour), Kind: model.ComputeChargeKindWebSearch,
		SidecarId: sidecarId, ChargedNanoUsd: fee,
	}

	for _, step := range []struct {
		name                 string
		rows                 []*model.ComputeOp
		days                 []*model.ComputeBookedDay
		settled              int64
		wantHeld             int64
		wantFirstHeld        int64
		wantUnsettled        int64
		wantAvailable        int64
		wantDeviceDayCharged int64
	}{
		{name: "two holds", rows: []*model.ComputeOp{open, &anotherHold}, settled: paid,
			wantHeld: 2 * fee, wantFirstHeld: fee, wantAvailable: paid - 2*fee},
		{name: "before booking", rows: []*model.ComputeOp{&settled, &anotherHold}, settled: paid, wantHeld: fee,
			wantUnsettled: fee, wantAvailable: paid - 2*fee, wantDeviceDayCharged: fee},
		{name: "after commit", rows: []*model.ComputeOp{&anotherHold}, days: []*model.ComputeBookedDay{bookedDay},
			settled: paid - fee, wantHeld: fee, wantAvailable: paid - 2*fee, wantDeviceDayCharged: fee},
		{name: "after later credit", rows: []*model.ComputeOp{&applied, &anotherHold}, days: []*model.ComputeBookedDay{bookedDay},
			settled: paid - fee + topUp, wantHeld: fee, wantAvailable: paid - 2*fee + topUp, wantDeviceDayCharged: fee},
	} {
		rows := slices.Clone(step.rows)
		for range 2 {
			account := &model.ComputeProjectionAccount{SettledNanoUsd: step.settled, State: model.ComputeAccountStateActive}
			snapshot, err := computeRebuildSnapshot(t.Context(), networkId, account, rows, step.days, testBookBudgets(settings), now)
			if err != nil {
				t.Fatalf("%s rebuild: %v", step.name, err)
			}
			projection := model.ComputeProjection{SettledNanoUsd: snapshot.Account.SettledNanoUsd}
			var firstHeld, secondHeld int64
			for _, hold := range snapshot.Holds {
				projection.HoldsNanoUsd += hold.HoldNanoUsd
				if hold.ReserveNanoUsd != fee {
					t.Errorf("%s unexpected hold: %+v", step.name, hold)
				}
				switch hold.OpKey {
				case open.OpKey:
					firstHeld += hold.HoldNanoUsd
				case anotherHold.OpKey:
					secondHeld += hold.HoldNanoUsd
				default:
					t.Errorf("%s unexpected hold key %s", step.name, hold.OpKey)
				}
			}
			if firstHeld != step.wantFirstHeld || secondHeld != fee {
				t.Errorf("%s held by operation: first=%d second=%d, want %d %d", step.name, firstHeld, secondHeld, step.wantFirstHeld, fee)
			}
			for _, charge := range snapshot.Charges {
				projection.UnsettledNanoUsd += charge.AmountNanoUsd
				if charge.OpKey != open.OpKey || charge.AmountNanoUsd != fee {
					t.Errorf("%s unexpected unsettled search: %+v", step.name, charge)
				}
			}
			if projection.HoldsNanoUsd != step.wantHeld || projection.UnsettledNanoUsd != step.wantUnsettled ||
				projection.AvailableNanoUsd() != step.wantAvailable {
				t.Errorf("%s held=%d unsettled=%d available=%d, want %d %d %d", step.name, projection.HoldsNanoUsd,
					projection.UnsettledNanoUsd, projection.AvailableNanoUsd(), step.wantHeld, step.wantUnsettled, step.wantAvailable)
			}
			var deviceDayCharged int64
			for _, counter := range snapshot.Counters {
				if counter.SubjectId == sidecarId && counter.Budget == model.ComputeBudgetDevice && counter.Period == model.ComputeBudgetPeriodDay {
					deviceDayCharged += counter.ChargedNanoUsd
				}
			}
			if deviceDayCharged != step.wantDeviceDayCharged {
				t.Errorf("%s day charged=%d, want %d", step.name, deviceDayCharged, step.wantDeviceDayCharged)
			}
			slices.Reverse(rows)
		}
		t.Logf("%s: checked both row orders", step.name)
	}
}
