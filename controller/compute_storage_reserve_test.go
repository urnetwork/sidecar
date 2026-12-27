package controller

// The hosted store's retention reserve as far as the sidecar repo sees it (DESIGN-SECOND-PASS.md §48.11's "The retention
// reserve", D-TIER-28 to D-TIER-33; TIER-23 to TIER-28; tier-storage-retention-reserve): each hour the storage charge
// draws the reserve, the target is reset to the held bytes × 0.05 a GB-month × 720 ÷ 730, and the difference moves from
// the balance, a growth whole or not at all, or back to it; an unfunded reserve keeps what it has; a chargeback takes it last; a
// run releases the networks its sample no longer names, once it has read the whole sample in order. The recompute's
// transactions on PostgreSQL and Redis, the balance route and the over-limit list run in
// server/computet3/compute_storage_reserve_t3_test.go.

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

const testStorageGb = int64(1_000_000_000)

// The design's figures: 100 GB reserves 4.93 credits, 1 TB 49.3, a Pro network's 20 GB 0.99, and no bytes nothing.
func TestComputeStorageReserveTargetIsTheHeldBytesFor30Days(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	cases := []struct {
		heldBytes int64
		credits   float64
	}{
		{100 * testStorageGb, 4.93},
		{1000 * testStorageGb, 49.32},
		{20 * testStorageGb, 0.99},
		{120 * testStorageGb, 5.92},
		{0, 0},
	}
	for _, c := range cases {
		move := ComputeStorageReservePlan(settings, &ComputeStorageReserveInput{HeldBytes: c.heldBytes, BalanceNanoUsd: 1_000 * 1_000_000_000})
		if got := float64((move.TargetNanoUsd+5_000_000)/10_000_000) / 100; got != c.credits {
			t.Errorf("%d bytes: a target of %d nano-USD, %.2f credits, want %.2f", c.heldBytes, move.TargetNanoUsd, got, c.credits)
		}
		if move.TargetNanoUsd != settings.StorageRetentionTargetNanoUsd(c.heldBytes) || move.HeldNanoUsd != move.TargetNanoUsd || move.FundedNanoUsd != move.TargetNanoUsd {
			t.Errorf("%d bytes: %+v", c.heldBytes, move)
		}
	}
}

// The hour's charge draws the reserve, and the recompute refills it from the balance, so the reserve stays at its
// target and the balance pays the hour (TIER-23).
func TestComputeStorageReserveDrawsTheHourThenRefills(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	bytes := 100 * testStorageGb
	target := settings.StorageRetentionTargetNanoUsd(bytes)
	hour := ComputeStorageHourNanoUsd(settings, bytes)
	move := ComputeStorageReservePlan(settings, &ComputeStorageReserveInput{
		HeldNanoUsd: target, ChargedNanoUsd: hour, HeldBytes: bytes, BalanceNanoUsd: 10_000_000_000 - hour,
	})
	if move.DrawnNanoUsd != hour || move.FundedNanoUsd != hour || move.HeldNanoUsd != target || move.Unfunded || move.ReturnedNanoUsd != 0 {
		t.Errorf("the hour: %+v (the hour %d, the target %d)", move, hour, target)
	}
}

// Bytes added raise the reserve by their share from the balance; a dropped history's segments, once deleted, lower it
// by theirs, returned to the balance (TIER-24, TIER-26).
func TestComputeStorageReserveFollowsTheHeldBytes(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	held := settings.StorageRetentionTargetNanoUsd(100 * testStorageGb)
	grown := ComputeStorageReservePlan(settings, &ComputeStorageReserveInput{HeldNanoUsd: held, HeldBytes: 140 * testStorageGb, BalanceNanoUsd: 5_000_000_000})
	if grown.FundedNanoUsd/10_000_000 != 197 || grown.HeldNanoUsd/10_000_000 != 690 || grown.Unfunded {
		t.Errorf("40 GB more: %+v, want 1.97 credits more, 6.90 in all", grown)
	}
	shrunk := ComputeStorageReservePlan(settings, &ComputeStorageReserveInput{HeldNanoUsd: grown.HeldNanoUsd, HeldBytes: 110 * testStorageGb})
	if (shrunk.ReturnedNanoUsd+5_000_000)/10_000_000 != 148 || shrunk.FundedNanoUsd != 0 || shrunk.HeldNanoUsd != settings.StorageRetentionTargetNanoUsd(110*testStorageGb) {
		t.Errorf("30 GB gone: %+v, want 1.48 credits back", shrunk)
	}
	// a balance below zero never stops a return
	returned := ComputeStorageReservePlan(settings, &ComputeStorageReserveInput{HeldNanoUsd: held, HeldBytes: 0, BalanceNanoUsd: -3_000_000_000})
	if returned.ReturnedNanoUsd != held || returned.HeldNanoUsd != 0 || returned.Unfunded {
		t.Errorf("every byte gone: %+v", returned)
	}
}

// A balance that can't fund the whole difference pays the hour alone: the reserve keeps what it has and is unfunded; a
// top-up that covers the difference funds it at the next hour (TIER-27).
func TestComputeStorageReserveUnfundedKeepsWhatItHas(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	held := settings.StorageRetentionTargetNanoUsd(100 * testStorageGb)
	hour := ComputeStorageHourNanoUsd(settings, 130*testStorageGb)
	move := ComputeStorageReservePlan(settings, &ComputeStorageReserveInput{
		HeldNanoUsd: held, ChargedNanoUsd: hour, HeldBytes: 130 * testStorageGb, BalanceNanoUsd: 400_000_000 - hour,
	})
	// it keeps what it has: the balance pays the hour's own charge, and nothing toward the growth
	if !move.Unfunded || move.FundedNanoUsd != hour || move.HeldNanoUsd != held || move.DrawnNanoUsd != hour {
		t.Errorf("0.40 available for 1.48 more: %+v", move)
	}
	toppedUp := ComputeStorageReservePlan(settings, &ComputeStorageReserveInput{
		HeldNanoUsd: move.HeldNanoUsd, ChargedNanoUsd: hour, HeldBytes: 130 * testStorageGb, BalanceNanoUsd: 5_400_000_000 - hour,
	})
	if toppedUp.Unfunded || toppedUp.HeldNanoUsd != toppedUp.TargetNanoUsd {
		t.Errorf("after a $5 block: %+v", toppedUp)
	}
}

// A network that stops paying keeps its storage paid from the reserve hour after hour: its balance never falls below
// zero for storage, the reserve covering every hour until only a few nano-USD of rounding are left, and what is left
// when the bytes go returns to the balance (TIER-25).
func TestComputeStorageReserveDeleteThenRunOut(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	bytes := 200 * testStorageGb
	// the balance spent to nothing: settled holds just the reserve
	held := settings.StorageRetentionTargetNanoUsd(bytes)
	settled := held
	hour := ComputeStorageHourNanoUsd(settings, bytes)
	hours := int(settings.StorageRetentionTime / settings.StorageChargeInterval)
	for i := 0; i < hours-1; i += 1 {
		// the booking took the hour from settled whole
		settled -= hour
		move := ComputeStorageReservePlan(settings, &ComputeStorageReserveInput{HeldNanoUsd: held, ChargedNanoUsd: hour, HeldBytes: bytes, BalanceNanoUsd: settled - held})
		if move.DrawnNanoUsd != hour || !move.Unfunded || move.FundedNanoUsd != 0 {
			t.Fatalf("hour %d: %+v", i, move)
		}
		held = move.HeldNanoUsd
		if balance := settled - held; balance != 0 {
			t.Fatalf("hour %d: the balance moved to %d", i, balance)
		}
	}
	if held < 0 || hour <= held {
		t.Errorf("after %d hours the reserve holds %d, the last hour costs %d", hours-1, held, hour)
	}
	// the store deleted: what is left returns to the balance
	gone := ComputeStorageReservePlan(settings, &ComputeStorageReserveInput{HeldNanoUsd: held, HeldBytes: 0, BalanceNanoUsd: settled - held})
	if gone.ReturnedNanoUsd != held || gone.HeldNanoUsd != 0 || settled < 0 {
		t.Errorf("at deletion: %+v, settled %d", gone, settled)
	}
}

// Storage alone spends a small balance to nothing before the reserve falls by more than the hour that ended it, so the
// suspension that follows finds its 30 days set aside (TIER-25). A remainder smaller than one hour, kept back, would
// hold the account above zero while the reserve paid every hour to the end.
func TestComputeStorageReserveSpendsTheBalanceBeforeItself(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	bytes := 150 * testStorageGb
	target := settings.StorageRetentionTargetNanoUsd(bytes)
	hour := ComputeStorageHourNanoUsd(settings, bytes)
	for _, remainder := range []int64{0, 1, hour / 2, hour - 1} {
		held, balance := target, 3*hour+remainder
		for i := 0; 0 < balance; i += 1 {
			if 4 < i {
				t.Fatalf("a remainder of %d: %d hours on the balance still holds %d, the reserve %d of %d", remainder, i, balance, held, target)
			}
			total := held + balance
			// the booking took the hour from settled whole
			move := ComputeStorageReservePlan(settings, &ComputeStorageReserveInput{HeldNanoUsd: held, ChargedNanoUsd: hour, HeldBytes: bytes, BalanceNanoUsd: balance - hour})
			held, balance = move.HeldNanoUsd, balance-move.FundedNanoUsd
			if move.DrawnNanoUsd != hour || balance < 0 || held+balance != total-hour {
				t.Fatalf("a remainder of %d, hour %d: %+v with a balance of %d", remainder, i, move, balance)
			}
		}
		if held <= target-hour || target < held {
			t.Errorf("a remainder of %d: the balance ended with %d of %d set aside", remainder, held, target)
		}
	}
}

// A chargeback's debt takes the reserve last: only what the balance, the reserve left out, lacks below zero, and never
// past what it holds; without a chargeback a balance below zero cuts nothing.
func TestComputeStorageReserveChargebackTakesItLast(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	bytes := 100 * testStorageGb
	held := settings.StorageRetentionTargetNanoUsd(bytes)
	cut := ComputeStorageReservePlan(settings, &ComputeStorageReserveInput{HeldNanoUsd: held, HeldBytes: bytes, BalanceNanoUsd: -2_000_000_000, Chargeback: true})
	if cut.CutNanoUsd != 2_000_000_000 || cut.HeldNanoUsd != held-2_000_000_000 || !cut.Unfunded {
		t.Errorf("a $2 debt: %+v", cut)
	}
	all := ComputeStorageReservePlan(settings, &ComputeStorageReserveInput{HeldNanoUsd: held, HeldBytes: bytes, BalanceNanoUsd: -20_000_000_000, Chargeback: true})
	if all.CutNanoUsd != held || all.HeldNanoUsd != 0 {
		t.Errorf("a $20 debt: %+v", all)
	}
	kept := ComputeStorageReservePlan(settings, &ComputeStorageReserveInput{HeldNanoUsd: held, HeldBytes: bytes, BalanceNanoUsd: -2_000_000_000})
	if kept.CutNanoUsd != 0 || kept.HeldNanoUsd != held || kept.Unfunded {
		t.Errorf("no chargeback: %+v", kept)
	}
}

// The booking's storage charges: positive kind 7 alone, summed, the latest's bytes targeted.
func TestComputeStorageChargesOfTakesTheLatestBytes(t *testing.T) {
	start := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	charge := func(kind model.ComputeChargeKind, amount int64, at time.Time, bytes int64) *model.ComputeCharge {
		return &model.ComputeCharge{Kind: kind, AmountNanoUsd: amount, StartTime: at, Units: model.ComputeUnits{StoredBytes: bytes}}
	}
	charged, heldBytes, found := computeStorageChargesOf([]*model.ComputeCharge{
		charge(model.ComputeChargeKindStorage, 7, start.Add(time.Hour), 200),
		charge(model.ComputeChargeKindInference, 1_000, start.Add(2*time.Hour), 0),
		charge(model.ComputeChargeKindStorage, 5, start, 100),
		charge(model.ComputeChargeKindStorage, -3, start.Add(3*time.Hour), 900),
	})
	if !found || charged != 12 || heldBytes != 200 {
		t.Errorf("%d %d %v", charged, heldBytes, found)
	}
	if _, _, found := computeStorageChargesOf([]*model.ComputeCharge{charge(model.ComputeChargeKindInference, 1, start, 0)}); found {
		t.Errorf("an inference charge drew the storage reserve")
	}
}

// A run releases, in order, the networks with a reserve that its sample did not name; a failed release is left for
// the next run, which the others do not wait on; reserves out of order stop the releases.
func TestComputeStorageReserveReleaseRunReleasesTheUnsampled(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	settings.StorageSamplePageSize = 2
	ids := []operator.Id{testOpKeyId(0x01), testOpKeyId(0x02), testOpKeyId(0x03), testOpKeyId(0x04), testOpKeyId(0x05)}
	page := func(after *operator.Id, limit int) ([]operator.Id, error) {
		out := []operator.Id{}
		for _, id := range ids {
			if (after == nil || after.Cmp(id) < 0) && len(out) < limit {
				out = append(out, id)
			}
		}
		return out, nil
	}
	sampled := map[operator.Id]bool{ids[1]: true, ids[3]: true}
	released := []operator.Id{}
	failure := errors.New("the fence timed out")
	result, err := computeStorageReserveReleaseRun(context.Background(), settings, sampled, page, func(networkId operator.Id) (*ComputeStorageReserveMove, error) {
		released = append(released, networkId)
		if networkId == ids[2] {
			return nil, failure
		}
		return &ComputeStorageReserveMove{ReturnedNanoUsd: 10}, nil
	})
	if !errors.Is(err, failure) {
		t.Errorf("the failed release's error: %v", err)
	}
	if !slices.Equal(released, []operator.Id{ids[0], ids[2], ids[4]}) || result.releasedCount != 2 || result.returnedNanoUsd != 20 {
		t.Errorf("released %v, %+v", released, result)
	}

	disordered := func(after *operator.Id, limit int) ([]operator.Id, error) {
		return []operator.Id{ids[2], ids[1]}, nil
	}
	released = released[:0]
	if _, err := computeStorageReserveReleaseRun(context.Background(), settings, map[operator.Id]bool{}, disordered, func(networkId operator.Id) (*ComputeStorageReserveMove, error) {
		released = append(released, networkId)
		return &ComputeStorageReserveMove{}, nil
	}); err == nil || !slices.Equal(released, []operator.Id{ids[2]}) {
		t.Errorf("out of order: %v, released %v", err, released)
	}
}

// One storage sampler's pages as a list, in order, or failing at a page.
type testStorageReserveSampler struct {
	samples []*ComputeStorageSample
	failAt  int
}

func (self *testStorageReserveSampler) StorageSample(ctx context.Context, after *operator.Id, limit int) ([]*ComputeStorageSample, error) {
	start := 0
	if after != nil {
		start = slices.IndexFunc(self.samples, func(sample *ComputeStorageSample) bool { return sample.NetworkId == *after }) + 1
	}
	if 0 < self.failAt && self.failAt <= start+1 {
		return nil, errors.New("the sample's read failed")
	}
	return self.samples[start:min(start+limit, len(self.samples))], nil
}

// The recorder says the sample was read whole only when a short page ended it, every network in order and no read
// failing: a run that stopped early releases nothing.
func TestComputeStorageSampleRecorderKnowsAWholeSample(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	settings.StorageSamplePageSize = 2
	now := time.Date(2026, 12, 16, 13, 5, 0, 0, time.UTC)
	write := func(*ComputeStorageHourRequest) (*ComputeWriteAnswer, error) { return &ComputeWriteAnswer{}, nil }
	samples := []*ComputeStorageSample{
		{NetworkId: testOpKeyId(0x01), StoredByteCount: 1}, {NetworkId: testOpKeyId(0x02), StoredByteCount: 1},
		{NetworkId: testOpKeyId(0x03), StoredByteCount: 1},
	}

	whole := &computeStorageSampleRecorder{sampler: &testStorageReserveSampler{samples: samples}, sampled: map[operator.Id]bool{}}
	if _, err := computeStorageChargeRun(context.Background(), settings, whole, now, testNoneSuspended, write); err != nil || !whole.readEverything() || len(whole.sampled) != 3 {
		t.Errorf("a whole sample: %v, %+v", err, whole)
	}
	failing := &computeStorageSampleRecorder{sampler: &testStorageReserveSampler{samples: samples, failAt: 3}, sampled: map[operator.Id]bool{}}
	if _, err := computeStorageChargeRun(context.Background(), settings, failing, now, testNoneSuspended, write); err == nil || failing.readEverything() {
		t.Errorf("a failed page: %v, %+v", err, failing)
	}
	disordered := &computeStorageSampleRecorder{sampler: &testStorageReserveSampler{samples: []*ComputeStorageSample{samples[1], samples[0]}}, sampled: map[operator.Id]bool{}}
	if _, err := computeStorageChargeRun(context.Background(), settings, disordered, now, testNoneSuspended, write); err == nil || disordered.readEverything() {
		t.Errorf("out of order: %v, %+v", err, disordered)
	}
}
