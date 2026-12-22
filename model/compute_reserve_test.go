package model

// compute_reserve's storage writes refuse a row before any statement (DESIGN-SECOND-PASS.md §48.17;
// tier-storage-retention-reserve): only kind 2, only as Check allows it; a new reserve is one Check takes. The
// statements run on PostgreSQL in server/computet3/compute_storage_reserve_t3_test.go.

import (
	"errors"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"
)

func TestComputeStorageReserveWriteRefusesBeforeAnyStatement(t *testing.T) {
	now := time.Date(2026, 12, 16, 13, 0, 0, 0, time.UTC)
	networkId := operator.Id{0x01}
	fresh := NewComputeStorageReserve(operator.Id{0x02}, networkId, now)
	if err := fresh.Check(); err != nil || fresh.Kind != ComputeReserveKindStorageRetention || fresh.Source != ComputeReserveSourceHourlyRecompute ||
		fresh.AmountNanoUsd != 0 || *fresh.TargetNanoUsd != 0 || *fresh.HeldBytes != 0 || !fresh.PeriodStart.Equal(now) {
		t.Fatalf("a new reserve: %+v, %v", fresh, err)
	}

	enclaveId := operator.Id{0x03}
	end := now.Add(30 * 24 * time.Hour)
	month := &ComputeReserve{ReserveId: operator.Id{0x04}, Kind: ComputeReserveKindEnclaveMonth, EnclaveId: &enclaveId, PeriodStart: now, NetworkId: networkId,
		PeriodEnd: &end, AmountNanoUsd: 4_320_000_000, Source: ComputeReserveSourcePerson}
	negative := NewComputeStorageReserve(operator.Id{0x05}, networkId, now)
	negative.AmountNanoUsd = -1
	noTarget := NewComputeStorageReserve(operator.Id{0x06}, networkId, now)
	noTarget.TargetNanoUsd = nil
	for _, reserve := range []*ComputeReserve{month, negative, noTarget} {
		// a nil transaction: a refusal reaches no statement
		err := ComputeStorageReserveWriteInTx(nil, nil, nil, reserve, true)
		if !errors.Is(err, ErrComputeReserveArgs) {
			t.Errorf("%+v: %v", reserve, err)
		}
	}
}

// The reserved sums read only the network's open storage reserve, through the partial index's predicate, and the
// network's enclave months with anything left, each with its unbooked intervals within its period.
func TestComputeReservedSqlReadsTheOpenReserves(t *testing.T) {
	for _, part := range []string{"r.network_id = $1", "r.kind = 2", "r.end_time IS NULL", "coalesce(sum(r.amount_nano_usd), 0)"} {
		if !strings.Contains(computeStorageReservedSql, part) {
			t.Errorf("the storage sum lacks %q", part)
		}
	}
	for _, part := range []string{
		"r.network_id = $1", "r.kind = 1", "r.amount_nano_usd > r.drawn_nano_usd + coalesce(r.returned_nano_usd, 0)",
		"o.state = $2", "o.state = $3", "o.kind IN ($4, $5)", "o.enclave_id = r.enclave_id", "o.start_time >= r.period_start",
		"o.start_time < least(r.period_end, r.end_time)",
	} {
		if !strings.Contains(computeEnclaveReservedSql, part) {
			t.Errorf("the months' sum lacks %q", part)
		}
	}
	if int16(ComputeReserveKindStorageRetention) != 2 || int16(ComputeReserveKindEnclaveMonth) != 1 {
		t.Error("the sums' kinds are not storage retention's and an enclave's month")
	}
}

// A month's part: what is left less its settled intervals' draws, the open holds standing on what remains; a month
// its pending intervals pass is wholly theirs, and nothing goes below zero.
func TestComputeEnclaveReserveSplitCountsNothingTwice(t *testing.T) {
	cases := []struct {
		left, settled, open int64
		balance, held       int64
	}{
		{left: 4_320_000_000, balance: 4_320_000_000},
		{left: 4_320_000_000, open: 1_000_000, balance: 4_320_000_000, held: 1_000_000},
		{left: 4_320_000_000, settled: 1_000_000, open: 1_000_000, balance: 4_319_000_000, held: 1_000_000},
		{left: 1_500_000, settled: 1_000_000, open: 1_000_000, balance: 500_000, held: 500_000},
		{left: 500_000, settled: 1_000_000, open: 1_000_000, balance: 0, held: 0},
		{left: 0, balance: 0},
	}
	for _, c := range cases {
		balance, held := computeEnclaveReserveSplit(c.left, c.settled, c.open)
		if balance != c.balance || held != c.held {
			t.Errorf("%+v: %d and %d", c, balance, held)
		}
	}
}
