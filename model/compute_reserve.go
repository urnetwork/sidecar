// compute_reserve's two kinds (DESIGN-SECOND-PASS.md §48.11, §48.13, §48.17), which the controller's
// compute_storage_reserve.go and compute_enclave_reserve.go run in their transactions under the network's fence.
//
// The storage retention reserve, kind 2 (§48.11's "The retention reserve"; D-TIER-28 to D-TIER-33;
// tier-storage-retention-reserve):
//
//	ComputeStorageReserveForUpdateInTx  the network's one storage reserve, locked; nil before its first recompute
//	ComputeStorageReserveInTx           the same, unlocked, for the balance route's snapshot
//	ComputeStorageReserveWriteInTx      the row a recompute leaves, inserted the first time and updated after
//	ComputeStorageReserveNetworks       a page of the networks whose storage reserve holds or targets anything, in
//	                                    network order: the hourly job's release of networks its sample no longer names
//
// An enclave's month, kind 1 (§48.13; D-TIER-6, D-TIER-15; tier-month-reserve-shapes):
//
//	ComputeEnclaveReserveOpenInTx       the enclave's open month, at most one, locked where asked; nil where none
//	ComputeEnclaveReserveCoveringInTx   the month an interval started at a time draws, locked: the booking's draw
//	ComputeEnclaveReserveInsertInTx     a new month, its period's price set aside
//	ComputeEnclaveReserveDrawInTx       a booked enclave_run or enclave_disk charge drawn from it
//	ComputeEnclaveReserveEndInTx        its end, what it hasn't paid for returned
//	ComputeEnclaveReserveRenewSetInTx   whether it renews at its period's end
//	ComputeEnclaveReservePendingInTx    what the enclave's unbooked intervals in its period will still draw
//	ComputeEnclaveReserveEndPendingInTx the same for a month about to end
//	ComputeEnclaveReservesOfNetworkInTx the network's months, open and those still owed a draw, for a chargeback's cut
//	ComputeEnclaveReservesDue           one renewal page, including unfunded months after credit arrives
//	ComputeEnclaveReserveLatestInTx     the enclave's newest month, open or ended, locked: what a tier's month follows
//	ComputeEnclaveReserveFactsInTx      the enclave's newest incarnation as ENC's compute_enclave holds it: its role,
//	                                    sponsor, shape, price and state, what a month is priced and checked by
//	ComputeIndexerEnclavesInTx          the same of each of a network's indexer enclaves, newest first
//	ComputeEnclaveMonthOffWait          the wait for a change of the enclave under way, before the person's choice is set
//	ComputeEnclaveMonthOffSetInTx       whether its person turned the enclave's month off, which a month's end never says
//
// And both (ComputeReservedInTx): what a network's open reserves have yet to pay for, which the projection and the
// balance the states read leave out of settled (§9.7's "available = settled - unsettled charges - open holds - what open
// reserves have yet to pay for", entry 23's item 18).
//
// What a reserve holds is the network's money set aside, never spent: compute_account's settled balance still counts
// it, as the lots that pay for it do. A storage reserve's amount is what it holds now; drawn_nano_usd and
// returned_nano_usd sum what storage charges took from it and what shrinking targets gave back to the balance. Kind 2's
// row is one a network (compute_reserve_storage, Q-TIER-32), never ended: a network whose bytes all go keeps it at
// zero.
//
// A month's amount is its period's price, fixed when it is made; what it has left is amount less drawn less returned.
// Its enclave's intervals that started within its period, from period_start to period_end or its end_time, whichever
// comes first, draw it as compute_settle books them, whatever their incarnation (§11.4), so a new incarnation keeps
// drawing the same month and nothing is reserved twice. Until an interval is booked, its hold, then its settled amount,
// stands in the projection's holds and unsettled, and in the SQL balance's unsettled; the month's sum leaves out what
// those intervals will draw from it, so nothing is counted twice:
//
//	the balance the states read  settled - unsettled - Σ storage - Σ max(0, left - settled intervals)
//	the projection's settled     settled - Σ storage - Σ max(0, left - settled intervals - open intervals)
//
// the difference, the part of the months' remainder their open holds stand on, being what the balance route's held
// counts and its available must not (ComputeReserved.HeldNanoUsd).

package model

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// A storage reserve the ledger cannot write: not kind 2, or not one Check allows.
var ErrComputeReserveArgs = errors.New("compute reserve: arguments refused")

// What a network's open storage reserve holds, $1 the network, through compute_reserve_storage's predicate.
const computeStorageReservedSql = `SELECT coalesce(sum(r.amount_nano_usd), 0)::bigint FROM compute_reserve r
	WHERE r.network_id = $1 AND r.kind = 2 AND r.end_time IS NULL`

// What the enclave's unbooked intervals within reserve r's period will still draw from it, as two sums over compute_op
// by its (state, start_time) index, which holds only the few rows in flight: the settled ones' amounts and the open
// ones' holds. $2 and $3 are the settled and open states, $4 and $5 enclave_run's and enclave_disk's kinds.
const computeEnclaveReservePendingSql = `
	coalesce((SELECT sum((o.outcome->>'amount_nano_usd')::bigint) FROM compute_op o
		WHERE o.state = $2 AND o.network_id = r.network_id AND o.enclave_id = r.enclave_id AND o.kind IN ($4, $5)
			AND o.start_time >= r.period_start AND o.start_time < least(r.period_end, r.end_time)), 0)::bigint,
	coalesce((SELECT sum(o.reserve_nano_usd) FROM compute_op o
		WHERE o.state = $3 AND o.network_id = r.network_id AND o.enclave_id = r.enclave_id AND o.kind IN ($4, $5)
			AND o.start_time >= r.period_start AND o.start_time < least(r.period_end, r.end_time)), 0)::bigint`

// A network's enclave months with anything left, $1 the network, each with what it has left and its pending sums.
const computeEnclaveReservedSql = `SELECT r.amount_nano_usd - r.drawn_nano_usd - coalesce(r.returned_nano_usd, 0),` +
	computeEnclaveReservePendingSql + `
	FROM compute_reserve r
	WHERE r.network_id = $1 AND r.kind = 1 AND r.amount_nano_usd > r.drawn_nano_usd + coalesce(r.returned_nano_usd, 0)`

// What the projection's settled leaves out of network $1's account, as one scalar expression the account's read
// subtracts in the same statement: the storage reserve's holding, and over the months, ComputeReserved.ProjectionNanoUsd's
// sum, the pending sums' states and kinds written in.
var computeReservedProjectionSql = `((` + computeStorageReservedSql + `) +
	(SELECT coalesce(sum(m.balance_nano_usd - least(m.balance_nano_usd, m.open_nano_usd)), 0)::bigint FROM (
		SELECT greatest(0, r.amount_nano_usd - r.drawn_nano_usd - coalesce(r.returned_nano_usd, 0) - greatest(0, p.settled)) AS balance_nano_usd,
			greatest(0, p.open) AS open_nano_usd
		FROM compute_reserve r, LATERAL (SELECT ` + strings.NewReplacer(
	"$2", strconv.Itoa(int(ComputeOpStateSettled)), "$3", strconv.Itoa(int(ComputeOpStateOpen)),
	"$4", strconv.Itoa(int(ComputeChargeKindEnclaveRun)), "$5", strconv.Itoa(int(ComputeChargeKindEnclaveDisk)),
).Replace(strings.Replace(computeEnclaveReservePendingSql, "::bigint,", "::bigint AS settled,", 1)) + ` AS open) p
		WHERE r.network_id = $1 AND r.kind = 1 AND r.amount_nano_usd > r.drawn_nano_usd + coalesce(r.returned_nano_usd, 0)
	) m))`

// What a network's open reserves have yet to pay for (see the file header).
type ComputeReserved struct {
	// What the balance the states read leaves out: the storage reserve's holding, and each month's remainder less what
	// its settled, unbooked intervals will draw.
	BalanceNanoUsd int64
	// Of BalanceNanoUsd, the part the months' open interval holds stand on, which the projection's holds and the
	// balance route's held already count: the projection leaves out BalanceNanoUsd less this.
	HeldNanoUsd int64
	// Of BalanceNanoUsd, the storage reserve's holding.
	StorageNanoUsd int64
}

// What settled the projection carries leaves out.
func (self *ComputeReserved) ProjectionNanoUsd() int64 {
	return self.BalanceNanoUsd - self.HeldNanoUsd
}

// networkId's reserved sums in tx (see the file header).
func ComputeReservedInTx(ctx context.Context, tx operator.DbTx, networkId operator.Id) (*ComputeReserved, error) {
	reserved := &ComputeReserved{}
	rows, err := tx.Query(ctx, computeStorageReservedSql, networkId)
	if err != nil {
		return nil, err
	}
	if rows.Next() {
		if err := rows.Scan(&reserved.StorageNanoUsd); err != nil {
			rows.Close()
			return nil, err
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	reserved.BalanceNanoUsd = reserved.StorageNanoUsd
	rows, err = tx.Query(ctx, computeEnclaveReservedSql, networkId, int16(ComputeOpStateSettled), int16(ComputeOpStateOpen),
		int16(ComputeChargeKindEnclaveRun), int16(ComputeChargeKindEnclaveDisk))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var left, settled, open int64
		if err := rows.Scan(&left, &settled, &open); err != nil {
			return nil, err
		}
		balance, held := computeEnclaveReserveSplit(left, settled, open)
		reserved.BalanceNanoUsd += balance
		reserved.HeldNanoUsd += held
	}
	return reserved, rows.Err()
}

// One month's part of the sums: what of left the balance leaves out once its settled intervals' draws are taken, and of
// that, what its open holds stand on.
func computeEnclaveReserveSplit(left int64, settled int64, open int64) (balance int64, held int64) {
	balance = max(0, left-max(0, settled))
	held = min(balance, max(0, open))
	return balance, held
}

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
		reserve.PeriodEnd = computeReserveTimeArg(reserve.PeriodEnd)
		reserve.EndTime = computeReserveTimeArg(reserve.EndTime)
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

// The enclave's open month in tx, locked FOR UPDATE where forUpdate: the one with no end; nil where it has none. Two
// open months of one enclave are refused, since its controller makes a month only where none is open.
func ComputeEnclaveReserveOpenInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id, enclaveId operator.Id, forUpdate bool) (*ComputeReserve, error) {
	sql := `
		SELECT ` + computeReserveColumns + ` FROM compute_reserve
		WHERE network_id = $1 AND enclave_id = $2 AND kind = $3 AND end_time IS NULL`
	if forUpdate {
		sql += `
		FOR UPDATE`
	}
	reserves, err := computeReserveQuery(ctx, tx, sql, networkId, enclaveId, int16(ComputeReserveKindEnclaveMonth))
	if err != nil {
		return nil, err
	}
	switch len(reserves) {
	case 0:
		return nil, nil
	case 1:
		return reserves[0], nil
	default:
		return nil, fmt.Errorf("compute reserve: %d open months for one enclave", len(reserves))
	}
}

// The month of the enclave whose period covers an interval that started at start, ended or not, with anything left,
// locked FOR UPDATE: what the booking of that interval's charge draws; nil where none covers it.
func ComputeEnclaveReserveCoveringInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id, enclaveId operator.Id, start time.Time) (*ComputeReserve, error) {
	reserves, err := computeReserveQuery(ctx, tx, `
		SELECT `+computeReserveColumns+` FROM compute_reserve
		WHERE network_id = $1 AND enclave_id = $2 AND kind = $3 AND period_start <= $4 AND $4 < least(period_end, end_time)
			AND amount_nano_usd > drawn_nano_usd + coalesce(returned_nano_usd, 0)
		ORDER BY period_start
		LIMIT 1
		FOR UPDATE
	`, networkId, enclaveId, int16(ComputeReserveKindEnclaveMonth), start.UTC())
	if err != nil || len(reserves) == 0 {
		return nil, err
	}
	return reserves[0], nil
}

// Inserts reserve, a new enclave month, in tx. A row Check refuses, or of another kind, is refused before any statement.
func ComputeEnclaveReserveInsertInTx(env operator.Env, ctx context.Context, tx operator.DbTx, reserve *ComputeReserve) error {
	if reserve.Kind != ComputeReserveKindEnclaveMonth {
		return fmt.Errorf("%w: %s is not an enclave's month", ErrComputeReserveArgs, reserve.Kind)
	}
	if err := reserve.Check(); err != nil {
		return fmt.Errorf("%w: %w", ErrComputeReserveArgs, err)
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO compute_reserve (reserve_id, kind, enclave_id, period_start, network_id, period_end,
			amount_nano_usd, target_nano_usd, held_bytes, drawn_nano_usd, returned_nano_usd, end_time, source, renew)
		VALUES ($1, $2, $3, $4, $5, $6, $7, NULL, NULL, $8, $9, $10, $11, $12)
	`, reserve.ReserveId, int16(reserve.Kind), *reserve.EnclaveId, reserve.PeriodStart.UTC(), reserve.NetworkId,
		reserve.PeriodEnd.UTC(), reserve.AmountNanoUsd, reserve.DrawnNanoUsd, reserve.ReturnedNanoUsd,
		computeReserveTimeArg(reserve.EndTime), int16(reserve.Source), reserve.Renew)
	return err
}

// Keep an absent end time unset and normalize a supplied timestamp to UTC.
func computeReserveTimeArg(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	utc := value.UTC()
	return &utc
}

// Draws amountNanoUsd from month reserveId in tx, no more than it has left; refused where that is more than it has.
func ComputeEnclaveReserveDrawInTx(env operator.Env, ctx context.Context, tx operator.DbTx, reserveId operator.Id, amountNanoUsd int64) error {
	if amountNanoUsd <= 0 {
		return fmt.Errorf("%w: a draw of %d", ErrComputeReserveArgs, amountNanoUsd)
	}
	tag, err := tx.Exec(ctx, `
		UPDATE compute_reserve SET drawn_nano_usd = drawn_nano_usd + $2
		WHERE reserve_id = $1 AND kind = $3 AND drawn_nano_usd + coalesce(returned_nano_usd, 0) + $2 <= amount_nano_usd
	`, reserveId, amountNanoUsd, int16(ComputeReserveKindEnclaveMonth))
	if err != nil {
		return err
	}
	if tag.RowsAffected != 1 {
		return fmt.Errorf("%w: month %s cannot pay %d", ErrComputeReserveArgs, reserveId, amountNanoUsd)
	}
	return nil
}

// Ends month reserveId in tx at endTime, where it is open, returning returnedNanoUsd more to the balance, no more than
// it has left. Whether it was open.
func ComputeEnclaveReserveEndInTx(env operator.Env, ctx context.Context, tx operator.DbTx, reserveId operator.Id, endTime time.Time, returnedNanoUsd int64) (bool, error) {
	return computeEnclaveReserveReturnInTx(ctx, tx, reserveId, &endTime, returnedNanoUsd)
}

// Returns returnedNanoUsd more of month reserveId to the balance in tx, an ended month's rest once its last interval
// is booked. Whether it moved.
func ComputeEnclaveReserveReturnInTx(env operator.Env, ctx context.Context, tx operator.DbTx, reserveId operator.Id, returnedNanoUsd int64) (bool, error) {
	return computeEnclaveReserveReturnInTx(ctx, tx, reserveId, nil, returnedNanoUsd)
}

// Guard the cumulative return and any first end time in the same database update.
func computeEnclaveReserveReturnInTx(ctx context.Context, tx operator.DbTx, reserveId operator.Id, endTime *time.Time, returnedNanoUsd int64) (bool, error) {
	if returnedNanoUsd < 0 {
		return false, fmt.Errorf("%w: a return of %d", ErrComputeReserveArgs, returnedNanoUsd)
	}
	tag, err := tx.Exec(ctx, `
		UPDATE compute_reserve SET
			returned_nano_usd = CASE WHEN $2 = 0 THEN returned_nano_usd ELSE coalesce(returned_nano_usd, 0) + $2 END,
			end_time = coalesce(end_time, $3)
		WHERE reserve_id = $1 AND kind = $4 AND drawn_nano_usd + coalesce(returned_nano_usd, 0) + $2 <= amount_nano_usd
			AND ($3::timestamptz IS NULL OR end_time IS NULL)
	`, reserveId, returnedNanoUsd, computeReserveTimeArg(endTime), int16(ComputeReserveKindEnclaveMonth))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected == 1, nil
}

// Sets whether month reserveId renews at its period's end, in tx.
func ComputeEnclaveReserveRenewSetInTx(env operator.Env, ctx context.Context, tx operator.DbTx, reserveId operator.Id, renew bool) error {
	_, err := tx.Exec(ctx, `UPDATE compute_reserve SET renew = $2 WHERE reserve_id = $1 AND kind = $3`,
		reserveId, renew, int16(ComputeReserveKindEnclaveMonth))
	return err
}

// What month reserve's enclave's unbooked intervals within its period, open or settled, will still draw: the settled
// ones' amounts and the open ones' holds.
func ComputeEnclaveReservePendingInTx(env operator.Env, ctx context.Context, tx operator.DbTx, reserve *ComputeReserve) (settled int64, open int64, err error) {
	return computeEnclaveReservePendingInTx(ctx, tx, reserve, nil)
}

// The same for a month about to end at endTime, so that its end and what it returns are one update: an interval that
// started at endTime or later never draws it.
func ComputeEnclaveReserveEndPendingInTx(env operator.Env, ctx context.Context, tx operator.DbTx, reserve *ComputeReserve, endTime time.Time) (settled int64, open int64, err error) {
	return computeEnclaveReservePendingInTx(ctx, tx, reserve, &endTime)
}

// The pending sums of reserve, an open one read as ended at endTime where that is given.
func computeEnclaveReservePendingInTx(ctx context.Context, tx operator.DbTx, reserve *ComputeReserve, endTime *time.Time) (settled int64, open int64, err error) {
	rows, err := tx.Query(ctx, `SELECT `+computeEnclaveReservePendingSql+`
		FROM (SELECT network_id, enclave_id, period_start, period_end, coalesce(end_time, $6::timestamptz) AS end_time
			FROM compute_reserve WHERE reserve_id = $1) r`,
		reserve.ReserveId, int16(ComputeOpStateSettled), int16(ComputeOpStateOpen),
		int16(ComputeChargeKindEnclaveRun), int16(ComputeChargeKindEnclaveDisk), computeReserveTimeArg(endTime))
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	if rows.Next() {
		if err := rows.Scan(&settled, &open); err != nil {
			return 0, 0, err
		}
	}
	return settled, open, rows.Err()
}

// What month reserve has left: its amount less what it paid and returned.
func (self *ComputeReserve) LeftNanoUsd() int64 {
	left := self.AmountNanoUsd - self.DrawnNanoUsd
	if self.ReturnedNanoUsd != nil {
		left -= *self.ReturnedNanoUsd
	}
	return max(0, left)
}

// networkId's months with anything left, open or ended and still owed a draw, in tx, locked FOR UPDATE, oldest first.
func ComputeEnclaveReservesOfNetworkInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id) ([]*ComputeReserve, error) {
	return computeReserveQuery(ctx, tx, `
		SELECT `+computeReserveColumns+` FROM compute_reserve
		WHERE network_id = $1 AND kind = $2 AND amount_nano_usd > drawn_nano_usd + coalesce(returned_nano_usd, 0)
		ORDER BY period_start, reserve_id
		FOR UPDATE
	`, networkId, int16(ComputeReserveKindEnclaveMonth))
}

// networkId's months, open first and then the rest by their period's start, newest first, up to limit: what GET
// api/compute/reserve answers.
func ComputeEnclaveReservesOfNetwork(env operator.Env, ctx context.Context, networkId operator.Id, enclaveId *operator.Id, limit int) ([]*ComputeReserve, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("%w: a page of %d months", ErrComputeReserveArgs, limit)
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var reserves []*ComputeReserve
	err = db.Db(ctx, func(conn operator.DbConn) error {
		sql := `
			SELECT ` + computeReserveColumns + ` FROM compute_reserve
			WHERE network_id = $1 AND kind = $2`
		args := []any{networkId, int16(ComputeReserveKindEnclaveMonth), limit}
		if enclaveId != nil {
			sql += ` AND enclave_id = $4`
			args = append(args, *enclaveId)
		}
		sql += `
			ORDER BY end_time IS NOT NULL, period_start DESC, reserve_id
			LIMIT $3`
		var err error
		reserves, err = computeReserveQuery(ctx, conn, sql, args...)
		return err
	})
	return reserves, err
}

// networkId's open months that renew and end after from, no later than to, in tx, soonest first.
func ComputeEnclaveReservesEndingInTx(ctx context.Context, tx operator.DbTx, networkId operator.Id, from time.Time, to time.Time) ([]*ComputeReserve, error) {
	return computeReserveQuery(ctx, tx, `
		SELECT `+computeReserveColumns+` FROM compute_reserve
		WHERE network_id = $1 AND kind = $2 AND end_time IS NULL AND renew AND $3 < period_end AND period_end <= $4
		ORDER BY period_end, reserve_id
	`, networkId, int16(ComputeReserveKindEnclaveMonth), from.UTC(), to.UTC())
}

// Only the latest month can wait for more credit. A newer month, even if it too has ended,
// supersedes all earlier instructions. Explicit release clears renew under the same network fence.
const computeEnclaveAwaitingRenewalSql = `r.renew AND r.end_time = r.period_end
	AND NOT EXISTS (
		SELECT 1 FROM compute_reserve newer
		WHERE newer.enclave_id = r.enclave_id AND newer.network_id = r.network_id
			AND newer.kind = r.kind AND newer.period_start > r.period_start
	)`

// Lock the last expired month if its renewal is still wanted. The caller already holds the network fence.
func ComputeEnclaveAwaitingRenewalInTx(ctx context.Context, tx operator.DbTx, networkId operator.Id, enclaveId operator.Id) (*ComputeReserve, error) {
	reserves, err := computeReserveQuery(ctx, tx, `
		SELECT `+computeReserveColumns+` FROM compute_reserve r
		WHERE r.network_id = $1 AND r.enclave_id = $2 AND r.kind = $3 AND `+computeEnclaveAwaitingRenewalSql+`
		FOR UPDATE
	`, networkId, enclaveId, int16(ComputeReserveKindEnclaveMonth))
	if err != nil || len(reserves) == 0 {
		return nil, err
	}
	return reserves[0], nil
}

// Page the months due for warning or renewal in (period end, id) order. An unfunded renewal
// is due again after new credit arrives, while the enclave runs on its ordinary balance (TIER-10).
func ComputeEnclaveReservesDue(env operator.Env, ctx context.Context, before time.Time, after *ComputeReserve, limit int) ([]*ComputeReserve, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("%w: a page of %d months", ErrComputeReserveArgs, limit)
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var reserves []*ComputeReserve
	err = db.Db(ctx, func(conn operator.DbConn) error {
		sql := `
			SELECT ` + computeReserveColumns + ` FROM compute_reserve r
			WHERE r.kind = $1 AND r.period_end <= $2
				AND (r.end_time IS NULL OR (` + computeEnclaveAwaitingRenewalSql + `
					AND EXISTS (
						SELECT 1 FROM compute_lot credit
						WHERE credit.network_id = r.network_id AND credit.create_time >= r.period_end
							AND credit.remaining_nano_usd > 0 AND credit.reversed_time IS NULL
					)
				))`
		args := []any{int16(ComputeReserveKindEnclaveMonth), before.UTC(), limit}
		if after != nil && after.PeriodEnd != nil {
			sql += ` AND (period_end, reserve_id) > ($4, $5)`
			args = append(args, after.PeriodEnd.UTC(), after.ReserveId)
		}
		sql += `
			ORDER BY period_end, reserve_id
			LIMIT $3`
		var err error
		reserves, err = computeReserveQuery(ctx, conn, sql, args...)
		return err
	})
	return reserves, err
}

// An enclave's newest incarnation as ENC's compute_enclave holds it (model/compute_enclave_migrations.go): what a month
// is priced, defaulted and checked by.
type ComputeEnclaveReserveFacts struct {
	EnclaveId   operator.Id
	Incarnation int64
	// ENC's role: 1 an agents' enclave, 2 the network's indexer enclave.
	Role             int16
	SponsorSidecarId operator.Id
	Shape            string
	// The incarnation's pinned retail price of an hour.
	PricePerHourNanoUsd int64
	// ENC's state word, its protocol's number (requested 1 to failed 11), and whether the enclave was removed.
	State   int16
	Removed bool
	// Its person turned its month off, at a start or since: no renewal reserves one until they turn it on.
	MonthOff bool
}

// ENC's role number of the network's indexer enclave (protocol's ENCLAVE_ROLE_INDEXER).
const ComputeEnclaveRoleIndexer int16 = 2

// Whether the enclave is the network's indexer enclave.
func (self *ComputeEnclaveReserveFacts) Indexer() bool {
	return self.Role == ComputeEnclaveRoleIndexer
}

// networkId's enclaveId's newest incarnation in tx; nil where ENC holds none.
func ComputeEnclaveReserveFactsInTx(env operator.Env, ctx context.Context, tx operator.DbQuerier, networkId operator.Id, enclaveId operator.Id) (*ComputeEnclaveReserveFacts, error) {
	rows, err := tx.Query(ctx, `
		SELECT incarnation, role, sponsor_sidecar_id, shape, price_per_hour_nano_usd, state, removed_time IS NOT NULL, month_off
		FROM compute_enclave
		WHERE network_id = $1 AND enclave_id = $2
		ORDER BY incarnation DESC
		LIMIT 1
	`, networkId, enclaveId)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	facts := &ComputeEnclaveReserveFacts{EnclaveId: enclaveId}
	if err := rows.Scan(&facts.Incarnation, &facts.Role, &facts.SponsorSidecarId, &facts.Shape, &facts.PricePerHourNanoUsd,
		&facts.State, &facts.Removed, &facts.MonthOff); err != nil {
		return nil, err
	}
	return facts, rows.Err()
}

// Whether the enclave's person turned its month reserve off (§48.13's "Defaults"), which a stop never does. A restart
// that nobody signed keeps the last incarnation's.
func computeEnclaveMonthMigrations() []*operator.Migration {
	return []*operator.Migration{{
		Id:  "compute_enclave_month_off",
		Sql: `ALTER TABLE compute_enclave ADD COLUMN month_off boolean NOT NULL DEFAULT false`,
	}}
}

// Waits, no longer than wait, for a change that holds enclaveId's newest incarnation, where recording off would change
// it, and holds nothing after. ENC keeps the row locked through a call to the provider, a room's create or delete, so
// the caller runs this before it takes the network fence, which must not be held that long.
func ComputeEnclaveMonthOffWait(env operator.Env, ctx context.Context, wait time.Duration, networkId operator.Id, enclaveId operator.Id, off bool) error {
	db, err := env.Db()
	if err != nil {
		return err
	}
	return db.Tx(ctx, func(tx operator.DbTx) error {
		_, err := tx.Exec(ctx, `
			SELECT 1 FROM compute_enclave
			WHERE network_id = $1 AND enclave_id = $2 AND month_off <> $3 AND incarnation = (
				SELECT max(incarnation) FROM compute_enclave WHERE network_id = $1 AND enclave_id = $2
			)
			FOR SHARE
		`, networkId, enclaveId, off)
		return err
	}, operator.DbIsolationReadCommitted, operator.DbLockTimeout(wait))
}

// Records in tx whether enclaveId's person turned its month off, on its newest incarnation, which the next takes it
// from. The caller holds the network fence, as the start that adds an incarnation does.
func ComputeEnclaveMonthOffSetInTx(ctx context.Context, tx operator.DbTx, networkId operator.Id, enclaveId operator.Id, off bool) error {
	_, err := tx.Exec(ctx, `
		UPDATE compute_enclave SET month_off = $3
		WHERE network_id = $1 AND enclave_id = $2 AND month_off <> $3 AND incarnation = (
			SELECT max(incarnation) FROM compute_enclave WHERE network_id = $1 AND enclave_id = $2
		)
	`, networkId, enclaveId, off)
	return err
}

// The enclave's month that starts last in tx, open or ended, locked FOR UPDATE; nil where it never had one. The caller
// already holds the network fence.
func ComputeEnclaveReserveLatestInTx(ctx context.Context, tx operator.DbTx, networkId operator.Id, enclaveId operator.Id) (*ComputeReserve, error) {
	reserves, err := computeReserveQuery(ctx, tx, `
		SELECT `+computeReserveColumns+` FROM compute_reserve
		WHERE network_id = $1 AND enclave_id = $2 AND kind = $3
		ORDER BY period_start DESC
		LIMIT 1
		FOR UPDATE
	`, networkId, enclaveId, int16(ComputeReserveKindEnclaveMonth))
	if err != nil || len(reserves) == 0 {
		return nil, err
	}
	return reserves[0], nil
}

// The enclave's month whose period starts at start in tx, open or ended, locked FOR UPDATE; nil where it had none. An
// enclave keeps one month a period (UNIQUE (enclave_id, period_start)). The caller already holds the network fence.
func ComputeEnclaveReserveStartingInTx(ctx context.Context, tx operator.DbTx, networkId operator.Id, enclaveId operator.Id, start time.Time) (*ComputeReserve, error) {
	reserves, err := computeReserveQuery(ctx, tx, `
		SELECT `+computeReserveColumns+` FROM compute_reserve
		WHERE network_id = $1 AND enclave_id = $2 AND kind = $3 AND period_start = $4
		FOR UPDATE
	`, networkId, enclaveId, int16(ComputeReserveKindEnclaveMonth), start.UTC())
	if err != nil || len(reserves) == 0 {
		return nil, err
	}
	return reserves[0], nil
}

// Opens reserve, an ended enclave month, again in tx as it now stands: its amount, period's end, source and renewal, no
// end and nothing returned; what its charges drew stays. A row Check refuses, one still ended, or one whose amount is
// under what it paid, is refused before any statement.
func ComputeEnclaveReserveReopenInTx(ctx context.Context, tx operator.DbTx, reserve *ComputeReserve) error {
	if reserve.Kind != ComputeReserveKindEnclaveMonth || reserve.EndTime != nil || reserve.ReturnedNanoUsd != nil ||
		reserve.AmountNanoUsd < reserve.DrawnNanoUsd {
		return fmt.Errorf("%w: month %s cannot open again", ErrComputeReserveArgs, reserve.ReserveId)
	}
	if err := reserve.Check(); err != nil {
		return fmt.Errorf("%w: %w", ErrComputeReserveArgs, err)
	}
	tag, err := tx.Exec(ctx, `
		UPDATE compute_reserve SET
			period_end = $2, amount_nano_usd = $3, returned_nano_usd = NULL, end_time = NULL, source = $4, renew = $5
		WHERE reserve_id = $1 AND kind = $6 AND end_time IS NOT NULL AND drawn_nano_usd = $7
	`, reserve.ReserveId, reserve.PeriodEnd.UTC(), reserve.AmountNanoUsd, int16(reserve.Source), reserve.Renew,
		int16(ComputeReserveKindEnclaveMonth), reserve.DrawnNanoUsd)
	if err != nil {
		return err
	}
	if tag.RowsAffected != 1 {
		return fmt.Errorf("%w: month %s is not ended as read", ErrComputeReserveArgs, reserve.ReserveId)
	}
	return nil
}

// The newest incarnation of each of networkId's indexer enclaves in tx, the newest enclave first: removed and stopped
// ones too, which the caller tells by their facts.
func ComputeIndexerEnclavesInTx(ctx context.Context, tx operator.DbQuerier, networkId operator.Id) ([]*ComputeEnclaveReserveFacts, error) {
	rows, err := tx.Query(ctx, `
		SELECT enclave_id, incarnation, role, sponsor_sidecar_id, shape, price_per_hour_nano_usd, state, removed, month_off
		FROM (
			SELECT DISTINCT ON (enclave_id) enclave_id, incarnation, role, sponsor_sidecar_id, shape,
				price_per_hour_nano_usd, state, removed_time IS NOT NULL AS removed, month_off, create_time
			FROM compute_enclave
			WHERE network_id = $1 AND role = $2
			ORDER BY enclave_id, incarnation DESC
		) newest
		ORDER BY create_time DESC, enclave_id
	`, networkId, ComputeEnclaveRoleIndexer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	enclaves := []*ComputeEnclaveReserveFacts{}
	for rows.Next() {
		facts := &ComputeEnclaveReserveFacts{}
		if err := rows.Scan(&facts.EnclaveId, &facts.Incarnation, &facts.Role, &facts.SponsorSidecarId, &facts.Shape,
			&facts.PricePerHourNanoUsd, &facts.State, &facts.Removed, &facts.MonthOff); err != nil {
			return nil, err
		}
		enclaves = append(enclaves, facts)
	}
	return enclaves, rows.Err()
}
