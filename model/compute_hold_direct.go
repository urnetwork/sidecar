// Direct calls in the ledger's stores (DESIGN-COMPUTE §9.7's direct row and Budgets as caps, §9.11's mismatch row,
// D-BAL-5, D-BAL-9, D-BAL-15; BAL-M12-21; Q-BAL-16 by the owner, QD-1678, which replaced QD-1260's (b)): the direct
// path's hold script on BAL-M12-02's prelude, the exposure rule's sums, and the record of the mismatches that refuse a
// network's direct calls. A direct call is charged the provider's whole charge, past its budget reservation where it
// runs over, its network paying the overrun past its budgets and URnetwork absorbing nothing: the reservation is what
// an admission takes of each budget's room, never a cap on the charge.
//
//	computeHoldDirectScript  one direct call's hold, in the network's one script, so parallel calls never spend one
//	                         room twice: the declared model's worst case against the balance, down to zero (CO-42);
//	                         the exposure rule, every open direct call of the network at its provider's costliest worst
//	                         case, this one's too, leaving it no more than DirectExposureNanoUsd below its floor; a
//	                         budget reservation in every applicable budget, the provider's costliest worst case or the
//	                         smallest room a budget has left where that is less and still covers the declared worst
//	                         case, else budget, or held where open reservations stand in the way; and the shortfalls,
//	                         each open call's costliest worst case past its reservation, within the request's bound.
//	                         ComputeProjectionHold runs it for the direct path
//	ComputeDirectExposureRead  the projection's dx and ds, the open direct calls' gap past their holds and their
//	                         shortfalls
//	compute_direct_mismatch  one row a direct call whose provider served a model other than the declared entry, beyond
//	                         its aliases, as the broker judged its receipt (§6.6): the network flagged, its direct calls
//	                         refused while a review finds a mismatch the network's, or while two mismatches no review
//	                         dismissed fall within DirectMismatchWindow of each other, never its enclaves or TEE calls
//	                         (§9.11)
//
// The mismatch record is the last steps of BAL's part of MG-C1 but compute_charge's overrun column (QD-1713), which
// follows it (ComputeLedgerMigrations appends ComputeDirectMismatchMigrations, then that column's step), under
// compute-1 by the owner's answer QD-1476 (bal-m12-21-direct-mismatch-row). A row is kept DirectMismatchRetention, 400
// days as disputes are, and deleted with its network: by the network's compute closure
// (ComputeDirectMismatchDeleteNetworkInTx, in controller's ComputeCloseNetwork), and by compute_rollup_day, which
// deletes a closed account's rows, one a late settlement recorded after the closure among them, beside those past
// their retention (ComputeDirectMismatchPruneInTx). The refusal the record brings is what bounds over time how far a
// lying device runs its network past its budgets' room (§9.7: at most DirectExposureNanoUsd at once across the
// network's open direct calls, and twice that in the window a second mismatch takes), so the direct hold's shortfall
// bound is D-BAL-15's DirectExposureNanoUsd, the network's exposure, which its network is charged (QD-1678).
//
// No row here names content (R-BAL-6): ids, a provider code, the declared catalog id and the provider's id of the
// model it served, each a printable token within the settings' bound, and minutes. The network is named in the row,
// which a review reads, and in no alarm (IC-13): the broker's alarm for a mismatch names its provider alone. Each
// function takes the Env first (owner decision 594).

package model

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// The direct path's hold (see the file header).
//
// KEYS: the projection, the unconfirmed set, each line's subject's counters.
// ARGV: op, kind, declared (the hold), costliest (the most the reservation takes), the exposure bound, the shortfall
// bound, unconfirmed max age ms, memo ttl ms, held retry ms, rebuild retry ms, the line count, then per line its
// subject, budget, period letter (d or m) and cap.
// Reply: {outcome, retry ms, time ms[, extra]}: taken adds the reservation taken in each line; budget adds the index of
// the line refused, which for a shortfall alone past its bound is the line whose room set the reservation; held (the
// projection absent or marked, or open holds, reservations or shortfalls in the way) and balance answer three values;
// a repeat answers taken with its hold's time and reservation (zero both once its hold became an unsettled charge),
// or void or dropped.
var computeHoldDirectScript = &operator.RedisScript{
	Name: "compute-hold-direct",
	Source: computeHoldPrelude + `
local op = ARGV[1]
local kind = ARGV[2]
local declared = cmp_int(ARGV[3], 'the declared worst case')
local costliest = cmp_int(ARGV[4], 'the costliest worst case')
local exposure_max = cmp_int(ARGV[5], 'the exposure bound')
local shortfall_max = cmp_int(ARGV[6], 'the shortfall bound')
local max_age = cmp_int(ARGV[7], 'the unconfirmed age')
local memo_ttl = cmp_int(ARGV[8], 'the memo ttl')
local lines = cmp_lines(11)
if costliest < declared then
	return error('compute: the costliest worst case is below the declared model')
end
local now = cmp_now()
if not cmp_admits() then
	return {'held', ARGV[10], cmp_str(now)}
end
cmp_sweep(now, max_age, memo_ttl)
local value = redis.call('HGET', KEYS[1], 'h:' .. op)
if value then
	local hold = cmp_hold_parse(value)
	return {'taken', '0', cmp_str(hold.time), cmp_str(hold.reserve)}
end
local first = cmp_repeat_hold(op)
if first then
	if first[1] == 'taken' then
		return {'taken', '0', '0', '0'}
	end
	return first
end
local periods = cmp_periods(now)
-- the balance holds the declared model's worst case, down to zero (CO-42)
local refused = cmp_check_balance('call', declared)
if refused == 'held' then
	return {'held', ARGV[9], cmp_str(now)}
end
if refused then
	return {refused, '0', cmp_str(now)}
end
-- the exposure rule: every open direct call at its costliest worst case, this one's too, at most exposure_max below
-- the floor; held where the open holds are what stand in the way
local settled = cmp_get(1, 'settled')
local unsettled = cmp_get(1, 'unsettled')
local bound = -cmp_get(1, 'floor') - exposure_max
if settled - unsettled - cmp_get(1, 'holds') - cmp_get(1, 'dx') - costliest < bound then
	if bound <= settled - unsettled - costliest then
		return {'held', ARGV[9], cmp_str(now)}
	end
	return {'balance', '0', cmp_str(now)}
end
-- every budget must have room for the declared model's worst case
local refusedLine = nil
refused, refusedLine = cmp_check_budgets(lines, declared, periods)
if refused == 'held' then
	return {'held', ARGV[9], cmp_str(now)}
end
if refused == 'budget' then
	return {'budget', '0', cmp_str(now), cmp_str(refusedLine)}
end
-- the reservation: the costliest worst case, or the smallest room a budget has left where that is less (D-BAL-15)
local reserve = costliest
local binding = -1
for i, line in ipairs(lines) do
	local _, room = cmp_budget_room(line, periods)
	if room < reserve then
		reserve = room
		binding = i - 1
	end
end
-- the shortfalls, the open ones with this one's, within shortfall_max
local shortfall = costliest - reserve
if shortfall_max < cmp_get(1, 'ds') + shortfall then
	if shortfall <= shortfall_max then
		return {'held', ARGV[9], cmp_str(now)}
	end
	return {'budget', '0', cmp_str(now), cmp_str(binding)}
end
cmp_take(op, kind, declared, reserve, lines, periods, now, costliest)
return {'taken', '0', cmp_str(now), cmp_str(reserve)}
`,
}

// The projection's direct sums: dx and ds, nil for one it lacks.
//
// KEYS: the projection. Reply: {dx, ds}.
var computeDirectExposureReadScript = &operator.RedisScript{
	Name: "compute-direct-exposure-read",
	Source: `
return redis.call('HMGET', KEYS[1], 'dx', 'ds')
`,
}

// Takes a direct call's hold (ComputeProjectionHold's direct branch; see the file header): request.HoldNanoUsd is the
// declared model's worst case, request.ReserveNanoUsd the provider's costliest worst case, the most the reservation
// takes, and request.ShortfallMaxNanoUsd the shortfalls' bound. The result's ReserveNanoUsd is the reservation taken.
func computeProjectionHoldDirect(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, request *ComputeHoldRequest) (*ComputeHoldResult, error) {
	if request.Kind != ComputeChargeKindInference {
		return nil, fmt.Errorf("%w: a direct call holds as inference, not %s", ErrComputeProjectionArgs, request.Kind)
	}
	if err := computeProjectionAmount("the hold", request.HoldNanoUsd); err != nil {
		return nil, err
	}
	if err := computeProjectionAmount("the costliest worst case", request.ReserveNanoUsd); err != nil {
		return nil, err
	}
	if request.ReserveNanoUsd < request.HoldNanoUsd {
		return nil, fmt.Errorf("%w: a provider's costliest worst case below the declared model's", ErrComputeProjectionArgs)
	}
	if err := computeProjectionAmount("the shortfall bound", request.ShortfallMaxNanoUsd); err != nil {
		return nil, err
	}
	if err := computeProjectionAmount("the exposure bound", settings.DirectExposureNanoUsd); err != nil {
		return nil, err
	}
	linesArgs, subjectIds, err := computeLinesArgs(settings, request.Lines)
	if err != nil {
		return nil, err
	}
	redis, err := computeProjectionRedis(env)
	if err != nil {
		return nil, err
	}
	projectionKey := ComputeProjectionKey(request.NetworkId)
	keys := []string{projectionKey, computeUnconfirmedKey(request.NetworkId)}
	for _, subjectId := range computeSubjectsOnce(subjectIds) {
		keys = append(keys, computeBudgetKeyOf(projectionKey, subjectId))
	}
	args := append([]string{
		hex.EncodeToString(request.OpKey[:]),
		strconv.Itoa(int(request.Kind)),
		strconv.FormatInt(request.HoldNanoUsd, 10),
		strconv.FormatInt(request.ReserveNanoUsd, 10),
		strconv.FormatInt(settings.DirectExposureNanoUsd, 10),
		strconv.FormatInt(request.ShortfallMaxNanoUsd, 10),
		computeMillis(settings.UnconfirmedHoldMaxAge),
		computeMillis(settings.ProjectionMemoTtl),
		computeMillis(settings.HeldRetry),
		computeMillis(settings.ProjectionRebuildRetry),
	}, linesArgs...)
	reply, err := redis.RunScript(ctx, computeHoldDirectScript, keys, args)
	if err != nil {
		return nil, err
	}
	values, err := computeReplyStrings(reply)
	if err != nil {
		return nil, err
	}
	if len(values) < 3 {
		return nil, fmt.Errorf("%w: a direct hold answers at least 3 values", ErrComputeProjectionReply)
	}
	outcome := ComputeHoldOutcome(values[0])
	if !slices.Contains([]ComputeHoldOutcome{ComputeHoldTaken, ComputeHoldHeld, ComputeHoldBalance, ComputeHoldBudget, ComputeHoldVoid, ComputeHoldDropped}, outcome) {
		return nil, fmt.Errorf("%w: the hold outcome %q", ErrComputeProjectionReply, values[0])
	}
	fourth := outcome == ComputeHoldTaken || outcome == ComputeHoldBudget
	if (fourth && len(values) != 4) || (!fourth && len(values) != 3) {
		return nil, fmt.Errorf("%w: a direct hold answering %s with %d values", ErrComputeProjectionReply, outcome, len(values))
	}
	retryMs, err1 := strconv.ParseInt(values[1], 10, 64)
	timeMs, err2 := strconv.ParseInt(values[2], 10, 64)
	if err1 != nil || err2 != nil {
		return nil, fmt.Errorf("%w: a hold's retry or time", ErrComputeProjectionReply)
	}
	result := &ComputeHoldResult{Outcome: outcome, RetryAfter: time.Duration(retryMs) * time.Millisecond}
	if 0 < timeMs {
		result.Time = time.UnixMilli(timeMs).UTC()
	}
	switch outcome {
	case ComputeHoldBudget:
		index, err := strconv.Atoi(values[3])
		if err != nil || index < 0 || len(request.Lines) <= index {
			return nil, fmt.Errorf("%w: a budget refusal's line %q", ErrComputeProjectionReply, values[3])
		}
		result.Line = request.Lines[index]
	case ComputeHoldTaken:
		reserve, err := strconv.ParseInt(values[3], 10, 64)
		// a reservation covers the declared worst case and passes no costliest one; a settled repeat answers zero
		if err != nil || (!result.Time.IsZero() && (reserve < request.HoldNanoUsd || request.ReserveNanoUsd < reserve)) {
			return nil, fmt.Errorf("%w: a direct hold's reservation %q", ErrComputeProjectionReply, values[3])
		}
		result.ReserveNanoUsd = reserve
	}
	return result, nil
}

// The open direct calls' sums, as the exposure rule reads them (§9.7).
type ComputeDirectExposure struct {
	// Each open direct call's costliest worst case past its hold: what the balance would owe were every one served at
	// its provider's costliest model.
	ExposureNanoUsd int64
	// Each open direct call's shortfall, its costliest worst case past its reservation: how far past its budgets' room
	// the network could be charged were every one served at its provider's costliest model (QD-1678).
	ShortfallNanoUsd int64
}

// networkId's open direct calls' sums from its projection, zero each where it has none.
func ComputeDirectExposureRead(env operator.Env, ctx context.Context, networkId operator.Id) (*ComputeDirectExposure, error) {
	redis, err := computeProjectionRedis(env)
	if err != nil {
		return nil, err
	}
	reply, err := redis.RunScript(ctx, computeDirectExposureReadScript, []string{ComputeProjectionKey(networkId)}, nil)
	if err != nil {
		return nil, err
	}
	values, err := computeReplyStrings(reply)
	if err != nil {
		return nil, err
	}
	if len(values) != 2 {
		return nil, fmt.Errorf("%w: an exposure read answers 2 values", ErrComputeProjectionReply)
	}
	exposure := &ComputeDirectExposure{}
	for i, target := range []*int64{&exposure.ExposureNanoUsd, &exposure.ShortfallNanoUsd} {
		if values[i] == "" {
			continue
		}
		parsed, err := strconv.ParseInt(values[i], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%w: %q", ErrComputeProjectionReply, values[i])
		}
		*target = parsed
	}
	return exposure, nil
}

// A mismatch or review the record cannot take: an id missing, a model id or reference that is no token.
var ErrComputeDirectMismatchArgs = errors.New("compute direct: mismatch arguments refused")

// The mismatch record's table.
const computeDirectMismatchTable = "compute_direct_mismatch"

// The mismatch record's steps (see the file header), the last of BAL's part of MG-C1 but the overrun column's after
// them: ComputeLedgerMigrations appends them, its table's columns are mapped under compute-1 in server's
// local/sidecar-columns.yml, and compute-1's words name it (QD-1476).
func ComputeDirectMismatchMigrations() []*operator.Migration {
	return []*operator.Migration{
		{
			// one row a direct call, by its operation key: the declared catalog id and the provider's id of the model
			// its receipt named, the call's minute, and an operator's review
			Id: computeDirectMismatchTable,
			Sql: `
				CREATE TABLE compute_direct_mismatch (
					op_key uuid NOT NULL,
					network_id uuid NOT NULL,
					provider smallint NOT NULL,
					catalog_id text NOT NULL,
					served_model text NOT NULL,
					mismatch_time timestamptz NOT NULL,
					review smallint,
					review_time timestamptz,
					review_ref text,
					PRIMARY KEY (op_key)
				)
			`,
		},
		{
			// a network's mismatches by time: the refusal's check at every direct admission
			Id: "compute_direct_mismatch_network",
			Sql: `
				CREATE INDEX compute_direct_mismatch_network ON compute_direct_mismatch (network_id, mismatch_time)
			`,
		},
	}
}

// An operator's review of a mismatch (§9.11), as compute_direct_mismatch.review holds it. Identifiers.
type ComputeDirectMismatchReview int16

const (
	// The network's own: its direct calls are refused while the review stands.
	ComputeDirectMismatchReviewNetwork ComputeDirectMismatchReview = 1
	// Dismissed: the provider's substitution, or no fault; it counts nowhere.
	ComputeDirectMismatchReviewDismissed ComputeDirectMismatchReview = 2
)

// The review's word, or review<n> for a number this build does not name.
func (self ComputeDirectMismatchReview) String() string {
	switch self {
	case ComputeDirectMismatchReviewNetwork:
		return "network"
	case ComputeDirectMismatchReviewDismissed:
		return "dismissed"
	}
	return fmt.Sprintf("review%d", int(self))
}

// compute_direct_mismatch: one direct call whose provider served a model other than the declared entry (§9.11).
type ComputeDirectMismatchRow struct {
	// The call's operation key, its charge's id.
	OpKey     operator.Id
	NetworkId operator.Id
	Provider  int16
	// The catalog id the call was admitted for, <provider>-<model>.
	CatalogId string
	// The provider's own id of the model its receipt named.
	ServedModel string
	// The call's minute.
	MismatchTime time.Time
	// An operator's review, nil while none; its time and reference with it.
	Review     *ComputeDirectMismatchReview
	ReviewTime *time.Time
	ReviewRef  *string
}

// compute_direct_mismatch's columns, in the order computeDirectMismatchScan reads them.
const computeDirectMismatchColumns = `op_key, network_id, provider, catalog_id, served_model, mismatch_time, review, review_time, review_ref`

func computeDirectMismatchQuery(ctx context.Context, querier operator.DbQuerier, sql string, args ...any) ([]*ComputeDirectMismatchRow, error) {
	rows, err := querier.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	mismatches := []*ComputeDirectMismatchRow{}
	for rows.Next() {
		mismatch := &ComputeDirectMismatchRow{}
		var review *int16
		if err := rows.Scan(&mismatch.OpKey, &mismatch.NetworkId, &mismatch.Provider, &mismatch.CatalogId, &mismatch.ServedModel,
			&mismatch.MismatchTime, &review, &mismatch.ReviewTime, &mismatch.ReviewRef); err != nil {
			return nil, err
		}
		mismatch.MismatchTime = mismatch.MismatchTime.UTC()
		if review != nil {
			value := ComputeDirectMismatchReview(*review)
			mismatch.Review = &value
		}
		if mismatch.ReviewTime != nil {
			utc := mismatch.ReviewTime.UTC()
			mismatch.ReviewTime = &utc
		}
		mismatches = append(mismatches, mismatch)
	}
	return mismatches, rows.Err()
}

// Records mismatch, its time kept to the settings' minute: false where its call's row stands already, as a receipt
// delivered twice, so a call counts once.
func ComputeDirectMismatchInsert(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, mismatch *ComputeDirectMismatchRow) (bool, error) {
	var zero operator.Id
	if mismatch.OpKey == zero || mismatch.NetworkId == zero || mismatch.Provider <= 0 || mismatch.MismatchTime.IsZero() {
		return false, fmt.Errorf("%w: a mismatch names its call, network, provider and time", ErrComputeDirectMismatchArgs)
	}
	if !computeOpTokenValid(mismatch.CatalogId, settings.CatalogIdMaxByteCount) || !computeOpTokenValid(mismatch.ServedModel, settings.CatalogIdMaxByteCount) {
		return false, fmt.Errorf("%w: a model id that is no token within %d bytes", ErrComputeDirectMismatchArgs, settings.CatalogIdMaxByteCount)
	}
	if mismatch.Review != nil || mismatch.ReviewTime != nil || mismatch.ReviewRef != nil {
		return false, fmt.Errorf("%w: a mismatch is recorded unreviewed", ErrComputeDirectMismatchArgs)
	}
	db, err := env.Db()
	if err != nil {
		return false, err
	}
	inserted := false
	err = db.Db(ctx, func(conn operator.DbConn) error {
		inserted = false
		result, err := conn.Exec(ctx, `
			INSERT INTO compute_direct_mismatch (op_key, network_id, provider, catalog_id, served_model, mismatch_time)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (op_key) DO NOTHING
		`, mismatch.OpKey, mismatch.NetworkId, mismatch.Provider, mismatch.CatalogId, mismatch.ServedModel,
			mismatch.MismatchTime.UTC().Truncate(settings.OpMinuteGrain))
		if err != nil {
			return err
		}
		inserted = result.RowsAffected == 1
		return nil
	}, operator.DbReadWrite)
	return inserted, err
}

// Whether networkId's direct calls are refused (§9.11): a mismatch an operator's review found the network's, or two
// mismatches no review dismissed within window of each other, so a mismatch more than window after every other one
// that stands counts afresh. A row past its retention is gone, and counts nowhere.
func ComputeDirectRefused(env operator.Env, ctx context.Context, networkId operator.Id, window time.Duration) (bool, error) {
	if window <= 0 {
		return false, fmt.Errorf("%w: the mismatch window is positive", ErrComputeDirectMismatchArgs)
	}
	db, err := env.Db()
	if err != nil {
		return false, err
	}
	refused := false
	err = db.Db(ctx, func(conn operator.DbConn) error {
		refused = false
		rows, err := conn.Query(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM compute_direct_mismatch WHERE network_id = $1 AND review = $2
			) OR EXISTS (
				SELECT 1 FROM compute_direct_mismatch a
				JOIN compute_direct_mismatch b ON b.network_id = a.network_id AND b.op_key <> a.op_key
					AND a.mismatch_time <= b.mismatch_time AND b.mismatch_time <= a.mismatch_time + make_interval(secs => $4)
				WHERE a.network_id = $1 AND a.review IS DISTINCT FROM $3 AND b.review IS DISTINCT FROM $3
			)
		`, networkId, int16(ComputeDirectMismatchReviewNetwork), int16(ComputeDirectMismatchReviewDismissed), window.Seconds())
		if err != nil {
			return err
		}
		defer rows.Close()
		if rows.Next() {
			if err := rows.Scan(&refused); err != nil {
				return err
			}
		}
		return rows.Err()
	})
	return refused, err
}

// Sets an operator's review of opKey's mismatch at now, with the review's reference (a ticket's id): the row as it
// stands after, ErrComputeOpNotFound where the call has no mismatch row. A later review replaces an earlier one, so a
// review that dismisses lifts a refusal the mismatch brought.
func ComputeDirectMismatchReviewSet(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, opKey operator.Id, review ComputeDirectMismatchReview, ref string, now time.Time) (*ComputeDirectMismatchRow, error) {
	if review != ComputeDirectMismatchReviewNetwork && review != ComputeDirectMismatchReviewDismissed {
		return nil, fmt.Errorf("%w: no review %s", ErrComputeDirectMismatchArgs, review)
	}
	if !computeOpTokenValid(ref, settings.DirectMismatchReviewRefMaxByteCount) {
		return nil, fmt.Errorf("%w: a review's reference is a token within %d bytes", ErrComputeDirectMismatchArgs, settings.DirectMismatchReviewRefMaxByteCount)
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var reviewed []*ComputeDirectMismatchRow
	err = db.Db(ctx, func(conn operator.DbConn) error {
		var err error
		reviewed, err = computeDirectMismatchQuery(ctx, conn, `
			UPDATE compute_direct_mismatch SET review = $2, review_time = $3, review_ref = $4
			WHERE op_key = $1
			RETURNING `+computeDirectMismatchColumns,
			opKey, int16(review), now.UTC(), ref)
		return err
	}, operator.DbReadWrite)
	if err != nil {
		return nil, err
	}
	if len(reviewed) != 1 {
		return nil, ErrComputeOpNotFound
	}
	return reviewed[0], nil
}

// networkId's mismatches, oldest first: what a review reads.
func ComputeDirectMismatchesOf(env operator.Env, ctx context.Context, networkId operator.Id) ([]*ComputeDirectMismatchRow, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var mismatches []*ComputeDirectMismatchRow
	err = db.Db(ctx, func(conn operator.DbConn) error {
		var err error
		mismatches, err = computeDirectMismatchQuery(ctx, conn, `
			SELECT `+computeDirectMismatchColumns+` FROM compute_direct_mismatch
			WHERE network_id = $1
			ORDER BY mismatch_time, op_key
		`, networkId)
		return err
	})
	return mismatches, err
}

// Deletes, in tx, networkIds' mismatches whose minute is before before, compute-1's 400 days, and every mismatch of
// those networks whose account is closed, the network deleted with its compute (§9.12), so none outlives its network
// by more than compute_rollup_day's day: how many went. compute_rollup_day passes each batch of the networks it walks,
// so the work stays within the batch's rows of the record's (network_id, mismatch_time) index.
func ComputeDirectMismatchPruneInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkIds []operator.Id, before time.Time) (int64, error) {
	if len(networkIds) == 0 {
		return 0, nil
	}
	result, err := tx.Exec(ctx, `
		DELETE FROM compute_direct_mismatch m
		WHERE m.network_id = ANY($1::uuid[]) AND (
			m.mismatch_time < $2
			OR EXISTS (SELECT 1 FROM compute_account a WHERE a.network_id = m.network_id AND a.state = $3)
		)
	`, computeIdTexts(networkIds), before.UTC(), int16(ComputeAccountStateClosed))
	if err != nil {
		return 0, err
	}
	return result.RowsAffected, nil
}

// Deletes, in tx, every mismatch of networkId: its compute closure's, as the network is deleted (compute-1's "deleted
// with the network"), reviewed or not, since a closed account admits no direct call for one to refuse. How many went.
func ComputeDirectMismatchDeleteNetworkInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id) (int64, error) {
	var zero operator.Id
	if networkId == zero {
		return 0, fmt.Errorf("%w: a deletion names its network", ErrComputeDirectMismatchArgs)
	}
	result, err := tx.Exec(ctx, `DELETE FROM compute_direct_mismatch WHERE network_id = $1`, networkId)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected, nil
}
