// Searches in the ledger's stores (DESIGN-COMPUTE §9.7, §9.11, §14.5, §21.5, §21.8, D-BAL-14; BAL-M13-02): the search
// path's hold script on BAL-M12-02's prelude, the rows compute_search_purge deletes, and the search cap's override.
//
//	computeHoldSearchScript       one search's price held against the balance and the same budgets as a call, refused
//	                              in grace or suspended and where available less the unexpired promotional credit,
//	                              which pays no search, would fall below zero (the prelude's search class, §9.11);
//	                              ComputeProjectionHold runs it for the search path
//	ComputeSearchPurgeRowsInTx    the web search rows past an age that the purge may delete: booked or released,
//	                              never one whose liability or booking is still open
//	ComputeSearchRowsInTx         a set of rows by key, as the purge reads a search's refund
//	ComputeSearchRowsDeleteInTx   each row's charge, its lot draws and the row itself; the day and lifetime rows go on
//	                              counting them (§9.13)
//	ComputeSearchOldestInTx       the oldest search row kept, which pages past 72 hours (§14.5)
//	ComputeSearchCapOverrideSetInTx  §9.11's per-network override, compute_account.search_cap_override
//	                              (compute-plan-money-schema-gaps, QD-1252)
//
// A search's row names its network, request id, attempt and minute alone, never a ticket, a nonce, a payee or a
// transaction (R2-08), and it is kept, booked, as long as its charge row, at most 72 hours, the purge deleting both
// from 71 h 55 min (§9.7, compute-10). A search's refund, the negative charge of kind 6 that names it, keyed by the
// UUIDv5 of the search's charge (controller's ComputeOpKeyForRefund), goes with it.
//
// Each function takes the Env first (owner decision 594). The queries read compute_op's partial index on search rows
// (compute_op_search_start), whose predicate names kind 6 as a literal so every plan can use it.

package model

import (
	"context"
	"fmt"
	"strconv"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// The search path's hold (§9.7's search row, §21.8): BAL-M12-02's TEE hold with the prelude's search class, so the
// balance check takes the unexpired promotional credit out of what a search may hold against (§9.11) and the account's
// grace or suspension refuses it, as a call's does; every budget line is checked and reserved as a call's.
//
// KEYS: the projection, the unconfirmed set, each line's subject's counters.
// ARGV: op, kind, amount, reserve, unconfirmed max age ms, memo ttl ms, held retry ms, rebuild retry ms, the line
// count, then per line its subject, budget, period letter (d or m) and cap.
// Reply: as the TEE hold's: {outcome, retry ms, time ms}, a budget refusal adding the index of the line refused; a
// repeat of the derived key answers taken (time zero once its hold became an unsettled charge), or void or dropped.
var computeHoldSearchScript = &operator.RedisScript{
	Name: "compute-hold-search",
	Source: computeHoldPrelude + `
local op = ARGV[1]
local kind = ARGV[2]
local amount = cmp_int(ARGV[3], 'the amount')
local reserve = cmp_int(ARGV[4], 'the reserve')
local max_age = cmp_int(ARGV[5], 'the unconfirmed age')
local memo_ttl = cmp_int(ARGV[6], 'the memo ttl')
local lines = cmp_lines(9)
local now = cmp_now()
if not cmp_admits() then
	return {'held', ARGV[8], cmp_str(now)}
end
cmp_sweep(now, max_age, memo_ttl)
local first = cmp_repeat_hold(op)
if first then
	return first
end
local periods = cmp_periods(now)
local refused = cmp_check_balance('search', amount)
local refusedLine = nil
if not refused then
	refused, refusedLine = cmp_check_budgets(lines, reserve, periods)
end
if refused == 'held' then
	return {'held', ARGV[7], cmp_str(now)}
end
if refused == 'budget' then
	return {refused, '0', cmp_str(now), cmp_str(refusedLine)}
end
if refused then
	return {refused, '0', cmp_str(now)}
end
cmp_take(op, kind, amount, reserve, lines, periods, now)
return {'taken', '0', cmp_str(now)}
`,
}

// kind 6 as a SQL literal, so compute_op_search_start's predicate is proved under a generic plan as under a custom one.
var computeSearchKindSql = strconv.Itoa(int(ComputeChargeKindWebSearch))

// A search row's predicate beside its kind: a search's own row, booked or not, and never its refund's, whose amount is
// negative.
const computeSearchOwnRowSql = `(outcome IS NULL OR (outcome->>'amount_nano_usd')::bigint >= 0)`

// One row of a search the purge reads: its key, its start, which fixes its charge's partition, and its state.
type ComputeSearchRow struct {
	OpKey     operator.Id
	StartTime time.Time
	State     ComputeOpState
}

// The rows a query selects, each scanned.
func computeSearchRowQuery(ctx context.Context, querier operator.DbQuerier, sql string, args ...any) ([]*ComputeSearchRow, error) {
	rows, err := querier.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	searchRows := []*ComputeSearchRow{}
	for rows.Next() {
		row := &ComputeSearchRow{}
		var state int16
		if err := rows.Scan(&row.OpKey, &row.StartTime, &state); err != nil {
			return nil, err
		}
		row.StartTime = row.StartTime.UTC()
		row.State = ComputeOpState(state)
		searchRows = append(searchRows, row)
	}
	return searchRows, rows.Err()
}

// Up to limit web search rows that started before before, oldest first, locked, the purge may delete: a search's own,
// booked (applied) or released at no charge (void). An open row still holds its liability and a settled one waits on
// its booking, so neither is among them: compute_search_tickets and compute_op_recover release the first and
// compute_settle books the second, and a row past 72 hours either way pages through ComputeSearchOldestInTx. Rows
// another purge holds are passed over.
func ComputeSearchPurgeRowsInTx(env operator.Env, ctx context.Context, tx operator.DbTx, before time.Time, limit int) ([]*ComputeSearchRow, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("%w: a positive limit", ErrComputeSearchArgs)
	}
	return computeSearchRowQuery(ctx, tx, `
		SELECT op_key, start_time, state FROM compute_op
		WHERE kind = `+computeSearchKindSql+` AND start_time < $1 AND state IN ($2, $3) AND `+computeSearchOwnRowSql+`
		ORDER BY start_time, op_key
		LIMIT $4
		FOR UPDATE SKIP LOCKED
	`, before.UTC(), int16(ComputeOpStateApplied), int16(ComputeOpStateVoid), limit)
}

// The web search rows of opKeys that stand, locked, whatever their state: what the purge reads of a search's refund
// before it deletes the search.
func ComputeSearchRowsInTx(env operator.Env, ctx context.Context, tx operator.DbTx, opKeys []operator.Id) ([]*ComputeSearchRow, error) {
	if len(opKeys) == 0 {
		return []*ComputeSearchRow{}, nil
	}
	return computeSearchRowQuery(ctx, tx, `
		SELECT op_key, start_time, state FROM compute_op
		WHERE op_key = ANY($1::uuid[]) AND kind = `+computeSearchKindSql+`
		ORDER BY op_key
		FOR UPDATE
	`, computeIdTexts(opKeys))
}

// Deletes in tx each of rows' charge, its lot draws and its operation row, booked or released: what the purge deletes of
// a search and of its refund (§14.5). The day and lifetime rows the booking wrote are not touched, so they go on
// counting every deleted charge (§9.13). How many operation rows went.
func ComputeSearchRowsDeleteInTx(env operator.Env, ctx context.Context, tx operator.DbTx, rows []*ComputeSearchRow) (int64, error) {
	if len(rows) == 0 {
		return 0, nil
	}
	opKeys := []operator.Id{}
	startTimes := []time.Time{}
	for _, row := range rows {
		if row.State != ComputeOpStateApplied && row.State != ComputeOpStateVoid {
			return 0, fmt.Errorf("%w: a row the purge deletes is booked or released, not %s", ErrComputeSearchArgs, row.State)
		}
		opKeys = append(opKeys, row.OpKey)
		startTimes = append(startTimes, row.StartTime.UTC())
	}
	keyTexts := computeIdTexts(opKeys)
	if _, err := tx.Exec(ctx, `DELETE FROM compute_charge_lot WHERE charge_id = ANY($1::uuid[])`, keyTexts); err != nil {
		return 0, err
	}
	// each charge by its full key, so the delete reaches only the partitions of the rows' own days
	if _, err := tx.Exec(ctx, `
		DELETE FROM compute_charge
		WHERE kind = `+computeSearchKindSql+` AND (start_time, charge_id) IN (
			SELECT start_time, charge_id FROM unnest($1::timestamptz[], $2::uuid[]) AS doomed (start_time, charge_id)
		)
	`, startTimes, keyTexts); err != nil {
		return 0, err
	}
	result, err := tx.Exec(ctx, `
		DELETE FROM compute_op
		WHERE op_key = ANY($1::uuid[]) AND kind = `+computeSearchKindSql+` AND state IN ($2, $3)
	`, keyTexts, int16(ComputeOpStateApplied), int16(ComputeOpStateVoid))
	if err != nil {
		return 0, err
	}
	return result.RowsAffected, nil
}

// The start of the oldest web search row that stands, in any state, a refund's aside: what the purge pages on once it
// is past 72 hours (compute-10). nil for none.
func ComputeSearchOldestInTx(env operator.Env, ctx context.Context, tx operator.DbTx) (*time.Time, error) {
	rows, err := tx.Query(ctx, `
		SELECT start_time FROM compute_op
		WHERE kind = `+computeSearchKindSql+` AND `+computeSearchOwnRowSql+`
		ORDER BY start_time
		LIMIT 1
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	var oldest time.Time
	if err := rows.Scan(&oldest); err != nil {
		return nil, err
	}
	oldest = oldest.UTC()
	return &oldest, rows.Err()
}

// Sets networkId's search cap override in tx (§9.11): the most searches it may make a UTC day by URnetwork's review of
// its payment history, which ComputeSearchCap reads before the default caps, or nil to clear it, the defaults
// governing again. A network with no account gets one first, as its first credit makes it, so a review may set a cap
// ahead of a purchase. The account's version and update time stay as they are: the override is no change of its
// balance, and the projection carries none of it. The override the locked account held before, and the account after.
func ComputeSearchCapOverrideSetInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id, override *int64, now time.Time) (*int64, *ComputeAccount, error) {
	if networkId == (operator.Id{}) {
		return nil, nil, fmt.Errorf("%w: an override names its network", ErrComputeSearchArgs)
	}
	if override != nil {
		// SRCH's {cmpr_} script takes the cap as a Lua number, exact below 2^53
		if err := computeProjectionAmount("the search cap", *override); err != nil {
			return nil, nil, err
		}
	}
	locked, err := ComputeAccountForUpdateInTx(env, ctx, tx, networkId, now)
	if err != nil {
		return nil, nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE compute_account SET search_cap_override = $2 WHERE network_id = $1`, networkId, override); err != nil {
		return nil, nil, err
	}
	account, err := ComputeAccountInTx(env, ctx, tx, networkId)
	if err != nil {
		return nil, nil, err
	}
	if account == nil {
		return nil, nil, fmt.Errorf("compute search: the network's account did not read after its override")
	}
	return locked.SearchCapOverride, account, nil
}
