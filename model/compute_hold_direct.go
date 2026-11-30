// Direct calls in the ledger's stores (DESIGN-COMPUTE §9.7's direct row and Budgets as caps, §9.11's mismatch row,
// D-BAL-5, D-BAL-9, D-BAL-15, Q-BAL-16's (b), QD-1260; BAL-M12-21): the direct path's hold script on BAL-M12-02's
// prelude, the exposure rule's sums, and the record of the mismatches that refuse a network's direct calls.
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
//	                         refused after a review that finds it the network's, or at a second mismatch within
//	                         DirectMismatchWindow, never its enclaves or TEE calls (§9.11)
//
// The mismatch record waits on question bal-m12-21-direct-mismatch-row: no row of §2.8's list names the table yet
// (I-18), so ComputeDirectMismatchMigrations is declared and not registered, and no database built from the registered
// groups holds it. Until then the record fails closed where it matters: ComputeDirectMismatchStoreReady answers false,
// the direct path's shortfall bound is zero, so a call is admitted only where every applicable budget can take its
// provider's costliest worst case and nothing a lie serves is absorbed (the refusal the record would bring has nothing
// left to bound), and a mismatch reported meanwhile is refused with ErrComputeDirectMismatchUnkept for its caller to
// alarm on. A database that holds the table (the private stack's tests apply the declared steps) reads it as the
// answer's build will.
//
// No row here names content (R-BAL-6): ids, a provider code, the declared catalog id and the provider's id of the
// model it served, each a printable token within the settings' bound, and minutes. Each function takes the Env first
// (owner decision 594).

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
	// Each open direct call's shortfall, its costliest worst case past its reservation: what URnetwork could absorb.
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

var (
	// A mismatch the ledger cannot keep: compute_direct_mismatch is not in this database (question
	// bal-m12-21-direct-mismatch-row). Nothing is recorded; the caller alarms.
	ErrComputeDirectMismatchUnkept = errors.New("compute direct: no mismatch record in this database")
	// A mismatch or review the record cannot take: an id missing, a model id or reference that is no token.
	ErrComputeDirectMismatchArgs = errors.New("compute direct: mismatch arguments refused")
)

// The mismatch record's table.
const computeDirectMismatchTable = "compute_direct_mismatch"

// The mismatch record's steps (see the file header): declared for BAL's part of MG-C1 and not registered until
// question bal-m12-21-direct-mismatch-row's answer gives compute-1's row its words. With the answer, one change appends
// them to ComputeLedgerMigrations, maps the table's columns under compute-1 in server's local/sidecar-columns.yml and
// adds the row's words through check's metadataListAdditions.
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

// Whether the mismatch record is in this database: registered in BAL's part, or, while it is not, a table this
// database holds anyway, as the private stack's tests make it. A false answer is the record's fail-closed state (see the
// file header).
func ComputeDirectMismatchStoreReady(env operator.Env, ctx context.Context) (bool, error) {
	for _, migration := range ComputeMigrationPart(ComputeMigrationGroupC1, ComputeMigrationOwnerBal) {
		if migration.Id == computeDirectMismatchTable {
			return true, nil
		}
	}
	db, err := env.Db()
	if err != nil {
		return false, err
	}
	present := false
	err = db.Db(ctx, func(conn operator.DbConn) error {
		present = false
		rows, err := conn.Query(ctx, `SELECT to_regclass($1) IS NOT NULL`, computeDirectMismatchTable)
		if err != nil {
			return err
		}
		defer rows.Close()
		if rows.Next() {
			if err := rows.Scan(&present); err != nil {
				return err
			}
		}
		return rows.Err()
	})
	return present, err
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
// delivered twice, so a call counts once. ErrComputeDirectMismatchUnkept where the record is not in this database.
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
	ready, err := ComputeDirectMismatchStoreReady(env, ctx)
	if err != nil {
		return false, err
	}
	if !ready {
		return false, ErrComputeDirectMismatchUnkept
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
// mismatches no review dismissed within window of each other. ErrComputeDirectMismatchUnkept where the record is not
// in this database.
func ComputeDirectRefused(env operator.Env, ctx context.Context, networkId operator.Id, window time.Duration) (bool, error) {
	ready, err := ComputeDirectMismatchStoreReady(env, ctx)
	if err != nil {
		return false, err
	}
	if !ready {
		return false, ErrComputeDirectMismatchUnkept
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
// review that dismisses lifts a refusal the mismatch brought. ErrComputeDirectMismatchUnkept where the record is not in
// this database.
func ComputeDirectMismatchReviewSet(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, opKey operator.Id, review ComputeDirectMismatchReview, ref string, now time.Time) (*ComputeDirectMismatchRow, error) {
	if review != ComputeDirectMismatchReviewNetwork && review != ComputeDirectMismatchReviewDismissed {
		return nil, fmt.Errorf("%w: no review %s", ErrComputeDirectMismatchArgs, review)
	}
	if !computeOpTokenValid(ref, settings.DirectMismatchReviewRefMaxByteCount) {
		return nil, fmt.Errorf("%w: a review's reference is a token within %d bytes", ErrComputeDirectMismatchArgs, settings.DirectMismatchReviewRefMaxByteCount)
	}
	ready, err := ComputeDirectMismatchStoreReady(env, ctx)
	if err != nil {
		return nil, err
	}
	if !ready {
		return nil, ErrComputeDirectMismatchUnkept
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

// networkId's mismatches, oldest first: what a review reads. ErrComputeDirectMismatchUnkept where the record is not in
// this database.
func ComputeDirectMismatchesOf(env operator.Env, ctx context.Context, networkId operator.Id) ([]*ComputeDirectMismatchRow, error) {
	ready, err := ComputeDirectMismatchStoreReady(env, ctx)
	if err != nil {
		return nil, err
	}
	if !ready {
		return nil, ErrComputeDirectMismatchUnkept
	}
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
