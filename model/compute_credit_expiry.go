// Credit expiry's reads and writes (DESIGN-SECOND-PASS.md §48.7, §48.11, §48.13, D-TIER-39, R-TIER-20, CO-140;
// DESIGN-COMPUTE fold items 10 and 28; tier-credit-expiry), which the controller's compute_lot.go and
// compute_credit_expiry.go run in their transactions, under the network's fence where they change its balance:
//
//	RestartsCreditYear                 the lot kinds that move the date: a purchase (card, crypto, x402 or a store), a
//	                                   plan's grant (Stripe or a store) and a pay-as-you-go block; never a promotion,
//	                                   which keeps its own 30 days, or an adjustment (a reading, raised as a question)
//	ComputeAccountCreditExpireMoveInTx the date moved to a year on, never back
//	ComputeCreditReservedInTx          what the network's reserves hold, which never expires: its compute_reserve
//	                                   rows, the months of every enclave including the indexer, and storage retention
//	ComputeCreditExpiryLotsInTx        the network's unreversed lots with something left, locked, in the order the
//	                                   lapse keeps the reserves' credit in
//	ComputeCreditExpiring              a page of the networks whose date is at or before a horizon and whose lots hold
//	                                   more than their reserves: the ones compute_credit_expiry notices or lapses
//
// A reserve is set aside, not spent: compute_account's settled balance and the lots that paid it still hold what an
// open reserve holds (tier-storage-retention-reserve's reading of §9.7's "available = settled - ... - what open
// reserves have yet to pay for"), so a lapse keeps that much of the lots and lapses the rest. Kind 2's amount is what
// it holds now; kind 1's amount is its period's price, of which it holds what its charges have not drawn and an early
// end has not returned (§48.17's column comments).

package model

import (
	"context"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// Whether a lot of this kind restarts its balance's year (§48.7's "Any credit added restarts the year"): a purchase,
// a subscription's grant and a pay-as-you-go block. A promotion keeps its own 30 days (9.11) and an operator's
// adjustment is no credit the person added (a reading; the question tier-credit-expiry-adjustment-lot).
func (self ComputeLotKind) RestartsCreditYear() bool {
	return self == ComputeLotKindPurchase || self == ComputeLotKindSubscription || self == ComputeLotKindPaygoBlock
}

// Moves networkId's credit_expire_time in tx to expire where that is later than the date it holds, or it holds none,
// so a credit added never shortens a year; the account as it stands after. The caller holds the network's fence and
// the account's row lock, as a credit does.
func ComputeAccountCreditExpireMoveInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id, expire time.Time) (*ComputeAccount, error) {
	accounts, err := computeAccountQuery(ctx, tx, `
		UPDATE compute_account SET credit_expire_time = GREATEST(credit_expire_time, $2::timestamptz)
		WHERE network_id = $1
		RETURNING `+computeAccountColumns,
		networkId, expire.UTC())
	if err != nil {
		return nil, err
	}
	if len(accounts) != 1 {
		return nil, fmt.Errorf("compute credit expiry: the network has no account to date")
	}
	return accounts[0], nil
}

// Credit committed to the account's storage and months, including the last intervals of an ended month until they
// are booked. Ending a month returns only its uncommitted part. Kind 2's amount is its current storage holding.
const computeCreditReservedSql = `(SELECT coalesce(sum(CASE WHEN r.kind = 2 THEN r.amount_nano_usd
	ELSE greatest(r.amount_nano_usd - r.drawn_nano_usd - coalesce(r.returned_nano_usd, 0), 0) END), 0)::bigint
	FROM compute_reserve r WHERE r.network_id = a.network_id AND (r.end_time IS NULL OR r.kind = 1))`

// What networkId's reserves hold in tx (see the file header), zero for a network with no account.
func ComputeCreditReservedInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id) (int64, error) {
	rows, err := tx.Query(ctx, `SELECT `+computeCreditReservedSql+` FROM compute_account a WHERE a.network_id = $1`, networkId)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	reserved := int64(0)
	if rows.Next() {
		if err := rows.Scan(&reserved); err != nil {
			return 0, err
		}
	}
	return max(reserved, 0), rows.Err()
}

// networkId's unreversed lots with something left, locked, in the order a lapse keeps the reserves' credit in: §9.4's
// draw order past the promotions, subscription grants, purchases, adjustments, then pay-as-you-go blocks, each oldest
// first, since the reserves' charges draw them so; then the promotions, which hold none of it and lapse whole.
func ComputeCreditExpiryLotsInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id) ([]*ComputeLot, error) {
	return computeLotQuery(ctx, tx, `
		SELECT `+computeLotColumns+` FROM compute_lot
		WHERE network_id = $1 AND remaining_nano_usd > 0 AND reversed_time IS NULL
		ORDER BY CASE kind WHEN $2 THEN 0 WHEN $3 THEN 1 WHEN $4 THEN 3 WHEN $5 THEN 4 ELSE 2 END, create_time, lot_id
		FOR UPDATE
	`, networkId, int16(ComputeLotKindSubscription), int16(ComputeLotKindPurchase), int16(ComputeLotKindPaygoBlock),
		int16(ComputeLotKindPromotion))
}

// One network compute_credit_expiry acts on.
type ComputeCreditExpiringNetwork struct {
	NetworkId operator.Id
	// The date in force: the later of the stored date and the terms' floor.
	ExpireTime time.Time
	// What its unreversed lots hold beyond its reserves: what lapses at the date, before any overrun is drawn.
	UnreservedNanoUsd int64
}

// Up to limit networks after after, in network order, whose date in force, the later of credit_expire_time and floor,
// is at or before horizon, whose account is not closed, and whose unreversed lots hold more than their reserves: what
// one page of compute_credit_expiry notices or lapses. A network whose credit lapsed holds no more than its reserves
// and is not listed again until a credit is added. One whose end waits for a time in which nothing can spend its credit
// (compute_credit_closed.go), last seen after closedSeen, isn't listed either.
func ComputeCreditExpiring(env operator.Env, ctx context.Context, floor time.Time, horizon time.Time, closedSeen time.Time, after *operator.Id, limit int) ([]*ComputeCreditExpiringNetwork, error) {
	if limit <= 0 {
		return []*ComputeCreditExpiringNetwork{}, nil
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	networks := []*ComputeCreditExpiringNetwork{}
	err = db.Db(ctx, func(conn operator.DbConn) error {
		networks = networks[:0]
		sql := `
			SELECT network_id, expire_time, unreserved FROM (
				SELECT a.network_id, GREATEST(a.credit_expire_time, $1::timestamptz) AS expire_time,
					(SELECT coalesce(sum(l.remaining_nano_usd), 0)::bigint FROM compute_lot l
						WHERE l.network_id = a.network_id AND l.remaining_nano_usd > 0 AND l.reversed_time IS NULL)
					- ` + computeCreditReservedSql + ` AS unreserved
				FROM compute_account a
				WHERE a.state <> $3 AND GREATEST(a.credit_expire_time, $1::timestamptz) <= $2
					AND NOT EXISTS (SELECT 1 FROM compute_credit_closed c WHERE c.network_id = a.network_id AND c.end_time IS NULL
						AND $4 < c.seen_time AND c.start_time < GREATEST(a.credit_expire_time, $1::timestamptz))`
		args := []any{floor.UTC(), horizon.UTC(), int16(ComputeAccountStateClosed), closedSeen.UTC()}
		if after != nil {
			sql += ` AND a.network_id > $5`
			args = append(args, *after)
		}
		sql += fmt.Sprintf(`
			) expiring
			WHERE unreserved > 0
			ORDER BY network_id LIMIT %d`, limit)
		rows, err := conn.Query(ctx, sql, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			network := &ComputeCreditExpiringNetwork{}
			if err := rows.Scan(&network.NetworkId, &network.ExpireTime, &network.UnreservedNanoUsd); err != nil {
				return err
			}
			network.ExpireTime = network.ExpireTime.UTC()
			networks = append(networks, network)
		}
		return rows.Err()
	})
	return networks, err
}
