// compute_reserve's storage retention reserve, kind 2 (DESIGN-SECOND-PASS.md §48.11's "The retention reserve",
// §48.17; D-TIER-28 to D-TIER-33; tier-storage-retention-reserve), which the controller's compute_storage_reserve.go
// runs in its transactions under the network's fence:
//
//	ComputeStorageReserveForUpdateInTx  the network's one storage reserve, locked; nil before its first recompute
//	ComputeStorageReserveInTx           the same, unlocked, for the balance route's snapshot
//	ComputeStorageReserveWriteInTx      the row a recompute leaves, inserted the first time and updated after
//	ComputeStorageReserveNetworks       a page of the networks whose storage reserve holds or targets anything, in
//	                                    network order: the hourly job's release of networks its sample no longer names
//
// What a reserve holds is the network's money set aside, never spent: compute_account's settled balance still counts
// it, as the lots that pay for it do, and the projection and the balance the states read leave it out
// (computeStorageReservedSql; §9.7's "available = settled - unsettled charges - open holds - what open reserves have
// yet to pay for", entry 23's item 18). Kind 2's row is one a network (compute_reserve_storage, Q-TIER-32), never
// ended: a network whose bytes all go keeps it at zero. Its amount is what it holds now; drawn_nano_usd and
// returned_nano_usd sum what storage charges took from it and what shrinking targets gave back to the balance.
//
// Kind 1, an enclave's month (§48.13), joins computeStorageReservedSql's sum with tier-month-reserve-shapes, which
// brings its rows and an index by network; until then only kind 2 rows are written, and the sum reads them through
// compute_reserve_storage, the partial unique index on network_id.

package model

import (
	"context"
	"errors"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// A storage reserve the ledger cannot write: not kind 2, or not one Check allows.
var ErrComputeReserveArgs = errors.New("compute reserve: arguments refused")

// What networkId's open storage reserve holds, as a scalar subquery over the network id in the statement's argument
// $1: what the projection and the balance the states read leave out of settled (see the file header).
const computeStorageReservedSql = `(SELECT coalesce(sum(r.amount_nano_usd), 0)::bigint FROM compute_reserve r
	WHERE r.network_id = $1 AND r.kind = 2 AND r.end_time IS NULL)`

// compute_reserve's columns, in the order computeReserveScan reads them.
const computeReserveColumns = `reserve_id, kind, enclave_id, period_start, network_id, period_end, amount_nano_usd,
	target_nano_usd, held_bytes, drawn_nano_usd, returned_nano_usd, end_time, source, renew`

func computeReserveQuery(ctx context.Context, querier operator.DbQuerier, sql string, args ...any) ([]*ComputeReserve, error) {
	rows, err := querier.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	reserves := []*ComputeReserve{}
	for rows.Next() {
		reserve := &ComputeReserve{}
		var kind, source int16
		err := rows.Scan(&reserve.ReserveId, &kind, &reserve.EnclaveId, &reserve.PeriodStart, &reserve.NetworkId,
			&reserve.PeriodEnd, &reserve.AmountNanoUsd, &reserve.TargetNanoUsd, &reserve.HeldBytes, &reserve.DrawnNanoUsd,
			&reserve.ReturnedNanoUsd, &reserve.EndTime, &source, &reserve.Renew)
		if err != nil {
			return nil, err
		}
		reserve.Kind = ComputeReserveKind(kind)
		reserve.Source = ComputeReserveSource(source)
		reserve.PeriodStart = reserve.PeriodStart.UTC()
		reserves = append(reserves, reserve)
	}
	return reserves, rows.Err()
}

// The storage reserve of networkId among reserves, nil where there is none.
func computeStorageReserveOne(reserves []*ComputeReserve) (*ComputeReserve, error) {
	switch len(reserves) {
	case 0:
		return nil, nil
	case 1:
		return reserves[0], nil
	default:
		// compute_reserve_storage keeps one a network
		return nil, fmt.Errorf("compute reserve: %d storage reserves for one network", len(reserves))
	}
}

// networkId's storage reserve in tx, locked FOR UPDATE; nil where it has none yet.
func ComputeStorageReserveForUpdateInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id) (*ComputeReserve, error) {
	reserves, err := computeReserveQuery(ctx, tx, `
		SELECT `+computeReserveColumns+` FROM compute_reserve
		WHERE network_id = $1 AND kind = $2
		FOR UPDATE
	`, networkId, int16(ComputeReserveKindStorageRetention))
	if err != nil {
		return nil, err
	}
	return computeStorageReserveOne(reserves)
}

// networkId's storage reserve in tx as it stands, unlocked; nil where it has none.
func ComputeStorageReserveInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id) (*ComputeReserve, error) {
	reserves, err := computeReserveQuery(ctx, tx, `
		SELECT `+computeReserveColumns+` FROM compute_reserve
		WHERE network_id = $1 AND kind = $2
	`, networkId, int16(ComputeReserveKindStorageRetention))
	if err != nil {
		return nil, err
	}
	return computeStorageReserveOne(reserves)
}

// Writes reserve, a storage reserve, in tx: inserted where insert, the network's first, else updated by its id. A row
// Check refuses, or of another kind, is refused before any statement.
func ComputeStorageReserveWriteInTx(env operator.Env, ctx context.Context, tx operator.DbTx, reserve *ComputeReserve, insert bool) error {
	if reserve.Kind != ComputeReserveKindStorageRetention {
		return fmt.Errorf("%w: %s is not storage retention", ErrComputeReserveArgs, reserve.Kind)
	}
	if err := reserve.Check(); err != nil {
		return fmt.Errorf("%w: %w", ErrComputeReserveArgs, err)
	}
	if insert {
		_, err := tx.Exec(ctx, `
			INSERT INTO compute_reserve (reserve_id, kind, enclave_id, period_start, network_id, period_end,
				amount_nano_usd, target_nano_usd, held_bytes, drawn_nano_usd, returned_nano_usd, end_time, source, renew)
			VALUES ($1, $2, NULL, $3, $4, NULL, $5, $6, $7, $8, $9, NULL, $10, $11)
		`, reserve.ReserveId, int16(reserve.Kind), reserve.PeriodStart.UTC(), reserve.NetworkId, reserve.AmountNanoUsd,
			reserve.TargetNanoUsd, reserve.HeldBytes, reserve.DrawnNanoUsd, reserve.ReturnedNanoUsd, int16(reserve.Source),
			reserve.Renew)
		return err
	}
	tag, err := tx.Exec(ctx, `
		UPDATE compute_reserve SET
			amount_nano_usd = $2,
			target_nano_usd = $3,
			held_bytes = $4,
			drawn_nano_usd = $5,
			returned_nano_usd = $6,
			source = $7
		WHERE reserve_id = $1 AND kind = $8
	`, reserve.ReserveId, reserve.AmountNanoUsd, reserve.TargetNanoUsd, reserve.HeldBytes, reserve.DrawnNanoUsd,
		reserve.ReturnedNanoUsd, int16(reserve.Source), int16(reserve.Kind))
	if err != nil {
		return err
	}
	if tag.RowsAffected != 1 {
		return fmt.Errorf("%w: no storage reserve %s to update", ErrComputeReserveArgs, reserve.ReserveId)
	}
	return nil
}

// Up to limit networks, in network order after after (nil: from the first), whose storage reserve holds, targets or
// covers anything: the networks a release may still owe something back.
func ComputeStorageReserveNetworks(env operator.Env, ctx context.Context, after *operator.Id, limit int) ([]operator.Id, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("%w: a page of %d networks", ErrComputeReserveArgs, limit)
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	networkIds := []operator.Id{}
	err = db.Db(ctx, func(conn operator.DbConn) error {
		networkIds = networkIds[:0]
		sql := `
			SELECT network_id FROM compute_reserve
			WHERE kind = $1 AND end_time IS NULL AND
				(amount_nano_usd > 0 OR coalesce(target_nano_usd, 0) > 0 OR coalesce(held_bytes, 0) > 0)`
		args := []any{int16(ComputeReserveKindStorageRetention), limit}
		if after != nil {
			sql += ` AND network_id > $3`
			args = append(args, *after)
		}
		sql += `
			ORDER BY network_id
			LIMIT $2`
		rows, err := conn.Query(ctx, sql, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var networkId operator.Id
			if err := rows.Scan(&networkId); err != nil {
				return err
			}
			networkIds = append(networkIds, networkId)
		}
		return rows.Err()
	})
	return networkIds, err
}

// A new storage reserve for networkId, first made at now: nothing held, drawn or returned, the hourly recompute's.
func NewComputeStorageReserve(reserveId operator.Id, networkId operator.Id, now time.Time) *ComputeReserve {
	zero := int64(0)
	heldBytes := int64(0)
	return &ComputeReserve{
		ReserveId:     reserveId,
		Kind:          ComputeReserveKindStorageRetention,
		PeriodStart:   now.UTC(),
		NetworkId:     networkId,
		TargetNanoUsd: &zero,
		HeldBytes:     &heldBytes,
		Source:        ComputeReserveSourceHourlyRecompute,
	}
}
