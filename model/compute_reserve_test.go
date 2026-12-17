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

// The projection's and the balance's sum reads only the network's open storage reserve, through the partial index's
// predicate, so it never scans the enclaves' months.
func TestComputeStorageReservedSqlReadsTheOpenStorageReserve(t *testing.T) {
	for _, part := range []string{"r.network_id = $1", "r.kind = 2", "r.end_time IS NULL", "coalesce(sum(r.amount_nano_usd), 0)"} {
		if !strings.Contains(computeStorageReservedSql, part) {
			t.Errorf("the reserved sum lacks %q", part)
		}
	}
	if int16(ComputeReserveKindStorageRetention) != 2 {
		t.Error("the sum's kind is not storage retention's")
	}
}
