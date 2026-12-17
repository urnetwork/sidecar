// A suspended network's hosted storage as the ledger keeps it (DESIGN-SECOND-PASS.md §48.11's "When the balance runs
// out", D-TIER-25, Q-TIER-22, CO-129; tier-storage-suspend-warnings): its suspension's time, compute_account's
// state_time while its state is suspended, from which its deletion is counted, and the warnings sent so far,
// compute_account's storage_warned_lead_days and storage_warned_time, the shortest lead sent and when, both set NULL by
// every change of the account's state (ComputeAccountStateSetInTx, ComputeAccountMoveInTx), so a top-up forgets them
// and a later suspension warns afresh.
//
//	ComputeStorageSuspendedOf      which of a page of networks are suspended, with their warnings, unlocked, for the
//	                               hourly storage job's first look
//	ComputeStorageSuspendedInTx    one network's, locked for the warning's own transaction, or read for the balance
//	                               route
//	ComputeStorageWarnedSetInTx    the shortest lead sent and when, written only while the same suspension stands

package model

import (
	"context"
	"errors"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// A warning written for a suspension that no longer stands: the account left it, or entered another, since the read.
var ErrComputeStorageSuspensionMoved = errors.New("compute storage: the account is no longer in the suspension read")

// A suspended network's hosted storage clock as compute_account holds it.
type ComputeStorageSuspended struct {
	NetworkId operator.Id
	// When the account was suspended: its state_time.
	StateTime time.Time
	// The shortest warning lead sent for this suspension, in days, and when; nil before the first.
	WarnedLeadDays *int
	WarnedTime     *time.Time
}

const computeStorageSuspendedColumns = `network_id, state_time, storage_warned_lead_days, storage_warned_time`

// Decode suspension times and any warning on this connection, normalizing times to utc.
func computeStorageSuspendedQuery(ctx context.Context, querier operator.DbQuerier, sql string, args ...any) ([]*ComputeStorageSuspended, error) {
	rows, err := querier.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	suspended := []*ComputeStorageSuspended{}
	for rows.Next() {
		row := &ComputeStorageSuspended{}
		var warnedLeadDays *int32
		if err := rows.Scan(&row.NetworkId, &row.StateTime, &warnedLeadDays, &row.WarnedTime); err != nil {
			return nil, err
		}
		row.StateTime = row.StateTime.UTC()
		if warnedLeadDays != nil {
			days := int(*warnedLeadDays)
			row.WarnedLeadDays = &days
		}
		if row.WarnedTime != nil {
			warnedTime := row.WarnedTime.UTC()
			row.WarnedTime = &warnedTime
		}
		suspended = append(suspended, row)
	}
	return suspended, rows.Err()
}

// The accounts among networkIds that are suspended with a state time, each with its warnings, in network order;
// unlocked, so a caller reads each again in its own transaction (ComputeStorageSuspendedInTx) before it writes.
func ComputeStorageSuspendedOf(env operator.Env, ctx context.Context, networkIds []operator.Id) ([]*ComputeStorageSuspended, error) {
	if len(networkIds) == 0 {
		return []*ComputeStorageSuspended{}, nil
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var suspended []*ComputeStorageSuspended
	err = db.Db(ctx, func(conn operator.DbConn) error {
		var err error
		suspended, err = computeStorageSuspendedQuery(ctx, conn, `
			SELECT `+computeStorageSuspendedColumns+` FROM compute_account
			WHERE network_id = ANY($1::uuid[]) AND state = $2 AND state_time IS NOT NULL
			ORDER BY network_id
		`, computeIdTexts(networkIds), int16(ComputeAccountStateSuspended))
		return err
	})
	if err != nil {
		return nil, err
	}
	return suspended, nil
}

// networkId's suspension in tx, with lock its account row locked FOR UPDATE; nil where the account is not suspended
// with a state time, or there is none.
func ComputeStorageSuspendedInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id, lock bool) (*ComputeStorageSuspended, error) {
	forUpdate := ``
	if lock {
		forUpdate = ` FOR UPDATE`
	}
	suspended, err := computeStorageSuspendedQuery(ctx, tx, `
		SELECT `+computeStorageSuspendedColumns+` FROM compute_account
		WHERE network_id = $1 AND state = $2 AND state_time IS NOT NULL`+forUpdate,
		networkId, int16(ComputeAccountStateSuspended))
	if err != nil || len(suspended) == 0 {
		return nil, err
	}
	return suspended[0], nil
}

// Records in tx that the warning of leadDays went out at sentTime for the suspension at stateTime: written only while
// the account is suspended at that state time, ErrComputeStorageSuspensionMoved otherwise. The account's version and
// update time stay as they are: a warning moves no balance.
func ComputeStorageWarnedSetInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id, stateTime time.Time, leadDays int, sentTime time.Time) error {
	if leadDays < 0 || sentTime.IsZero() || stateTime.IsZero() {
		return fmt.Errorf("%w: a warning names its suspension, a lead of zero days or more and when it went out", ErrComputeLotArgs)
	}
	result, err := tx.Exec(ctx, `
		UPDATE compute_account SET storage_warned_lead_days = $4, storage_warned_time = $5
		WHERE network_id = $1 AND state = $2 AND state_time = $3
	`, networkId, int16(ComputeAccountStateSuspended), stateTime.UTC(), int32(leadDays), sentTime.UTC())
	if err != nil {
		return err
	}
	if result.RowsAffected != 1 {
		return ErrComputeStorageSuspensionMoved
	}
	return nil
}
