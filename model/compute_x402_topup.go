// Agent purchases by x402 count to the caller's budget, never the balance.
// A network fence serializes retries with one another and with cache rebuilds.
// The script checks all open holds and charges the counters in one operation.
// The applied row is the durable count. It never enters the settlement queue.
package model

import (
	"context"
	"errors"
	"math"
	"strconv"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// The top-up id is derived from the signed payment. A void is safe only for
// a definitive rejection before settlement, never for an uncertain result.
type ComputeX402TopupRequest struct {
	NetworkId operator.Id
	SidecarId operator.Id
	ClientId  operator.Id
	MemberId  *operator.Id
	AgentId   operator.Id
	TopupId   operator.Id
	Quantity  int64
	Lines     []*ComputeBudgetLine
}

// Keys and line arguments follow the projection's hold script. The payment
// never touches holds or unsettled, even when the balance is empty.
var computeX402TopupScript = &operator.RedisScript{
	Name: "compute-x402-topup",
	Source: computeHoldPrelude + `
if not cmp_admits() then
	return {'held'}
end
local now = cmp_now()
local amount = cmp_int(ARGV[1], 'topup')
local ttl = cmp_int(ARGV[2], 'counter ttl')
local lines = cmp_lines(3)
local periods = cmp_periods(now)
local refusal, pos = cmp_check_budgets(lines, amount, periods)
if refusal then
	return {refusal, cmp_str(pos or 0)}
end
for _, line in ipairs(lines) do
	local ki = cmp_budget_index(line.subject)
	cmp_add(ki, 'c:' .. line.budget .. ':' .. periods[line.letter], amount)
	redis.call('HSET', KEYS[1], 's:' .. line.subject, '1')
	cmp_touch(ki, now, ttl)
end
return {'taken', cmp_str(now)}
`,
}

// Checks a top-up against the same counters as inference and search. A repeat
// of the same payment answers its first result. A different amount or principal
// cannot use it, even after a refusal.
func ComputeX402Topup(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, request *ComputeX402TopupRequest) (*ComputeHoldResult, error) {
	var zero operator.Id
	if request == nil || request.ClientId == zero || request.NetworkId == zero || request.AgentId == zero || request.SidecarId == zero || request.TopupId == zero ||
		request.Quantity < 1 || request.Quantity < settings.CryptoStepMinCount || request.Quantity > settings.CryptoStepMaxCount ||
		settings.CreditStepNanoUsd <= 0 || request.Quantity > math.MaxInt64/settings.CreditStepNanoUsd {
		return nil, ErrComputeOpArgs
	}
	amount := request.Quantity * settings.CreditStepNanoUsd
	if err := computeProjectionAmount("topup", amount); err != nil {
		return nil, err
	}
	day := false
	for _, line := range request.Lines {
		if line == nil {
			return nil, ErrComputeOpArgs
		}
		if line.SubjectId == request.AgentId && line.Budget == ComputeBudgetAgent && line.Period == ComputeBudgetPeriodDay {
			day = true
		}
	}
	if !day {
		return nil, ErrComputeBudgetsUnread
	}
	lineArgs, subjectIds, err := computeLinesArgs(settings, request.Lines)
	if err != nil {
		return nil, err
	}
	networkId := request.NetworkId
	projectionKey := ComputeProjectionKey(networkId)
	keys := []string{projectionKey, computeUnconfirmedKey(networkId)}
	for _, subjectId := range computeSubjectsOnce(subjectIds) {
		keys = append(keys, computeBudgetKeyOf(projectionKey, subjectId))
	}
	args := append([]string{strconv.FormatInt(amount, 10), computeMillis(settings.BudgetCounterTtl)}, lineArgs...)
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var answer *ComputeHoldResult
	changed := false
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		answer = nil
		if err := ComputeFenceInTx(env, ctx, tx, networkId); err != nil {
			return err
		}
		standing, err := ComputeOpGetInTx(env, ctx, tx, networkId, request.TopupId)
		if err == nil {
			if standing.Kind != ComputeChargeKindX402Topup || standing.SubjectRef != request.ClientId || standing.SidecarId != request.SidecarId || standing.AgentId == nil ||
				*standing.AgentId != request.AgentId || standing.ReserveNanoUsd != amount || (standing.MemberId == nil) != (request.MemberId == nil) ||
				standing.MemberId != nil && *standing.MemberId != *request.MemberId {
				return ErrComputeOpArgs
			}
			answer = &ComputeHoldResult{Outcome: ComputeHoldTaken, Time: standing.StartTime, ReserveNanoUsd: amount}
			if standing.State == ComputeOpStateVoid {
				answer.Outcome = ComputeHoldVoid
				return nil
			}
			if standing.State != ComputeOpStateApplied {
				return ErrComputeOpArgs
			}
			return nil
		}
		if !errors.Is(err, ErrComputeOpNotFound) {
			return err
		}
		if changed {
			// A transaction retry must first recover the counters from durable rows.
			return ErrComputeProjectionReply
		}
		redis, err := computeProjectionRedis(env)
		if err != nil {
			return err
		}
		changed = true
		reply, err := redis.RunScript(ctx, computeX402TopupScript, keys, args)
		if err != nil {
			return err
		}
		values, err := computeReplyStrings(reply)
		if err != nil {
			return err
		}
		if len(values) == 0 {
			return ErrComputeProjectionReply
		}
		answer = &ComputeHoldResult{Outcome: ComputeHoldOutcome(values[0])}
		switch answer.Outcome {
		case ComputeHoldHeld:
			answer.RetryAfter = settings.HeldRetry
			return nil
		case ComputeHoldBudget:
			if len(values) != 2 {
				return ErrComputeProjectionReply
			}
			i, err := strconv.Atoi(values[1])
			if err != nil || i < 0 || i >= len(request.Lines) {
				return ErrComputeProjectionReply
			}
			answer.Line = request.Lines[i]
			return nil
		case ComputeHoldTaken:
			if len(values) != 2 {
				return ErrComputeProjectionReply
			}
		default:
			return ErrComputeProjectionReply
		}
		ms, err := strconv.ParseInt(values[1], 10, 64)
		if err != nil || ms <= 0 {
			return ErrComputeProjectionReply
		}
		now := time.UnixMilli(ms).UTC()
		answer.Time, answer.ReserveNanoUsd = now, amount
		// Even an empty network belongs to the rollup's account scan so that
		// a refused or abandoned payment ages out with the other operations.
		account, err := ComputeAccountForUpdateInTx(env, ctx, tx, networkId, now)
		if err != nil {
			return err
		}
		if account.State == ComputeAccountStateClosed {
			return ErrComputeOpArgs
		}
		op := &ComputeOp{NetworkId: networkId, OpKey: request.TopupId, SubjectRef: request.ClientId,
			Kind: ComputeChargeKindX402Topup, State: ComputeOpStateApplied, SidecarId: request.SidecarId,
			MemberId: request.MemberId, AgentId: &request.AgentId, StartTime: now, ReserveNanoUsd: amount,
			Outcome: &ComputeOpOutcome{EndTime: now, SettleTime: now, AmountNanoUsd: amount}}
		insertArgs, err := computeOpInsertArgs(settings, op)
		if err != nil {
			return err
		}
		result, err := tx.Exec(ctx, computeOpInsertSql, insertArgs...)
		if err != nil {
			return err
		}
		if result.RowsAffected != 1 {
			return ErrComputeOpArgs
		}
		return ComputeOpMarkDroppedInTx(env, ctx, tx, []operator.Id{op.OpKey})
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		if changed {
			// An uncertain commit can only over-count. Invalidate before retry.
			return nil, errors.Join(err, ComputeProjectionMarkRebuild(env, ctx, networkId))
		}
		return nil, err
	}
	return answer, nil
}

// Budget-only rows have no charge partition to drop them with.
func ComputeX402TopupsPruneInTx(ctx context.Context, tx operator.DbTx, networkIds []operator.Id, before time.Time) error {
	_, err := tx.Exec(ctx, `DELETE FROM compute_op WHERE network_id=ANY($1::uuid[]) AND kind=8 AND start_time<$2 AND projection_dropped IS TRUE`, computeIdTexts(networkIds), before.UTC())
	return err
}

// Claims an admitted payment once, on its own client, network, UTC day and
// amount. A retry of a payment possibly already on chain cannot void it.
// The provider reference is a constant marker. No wallet or signature is kept.
func ComputeX402TopupClaim(env operator.Env, ctx context.Context, networkId, clientId, topupId operator.Id, amount int64) (bool, error) {
	db, err := env.Db()
	if err != nil {
		return false, err
	}
	clock, err := env.Clock()
	if err != nil {
		return false, err
	}
	claimed := false
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		claimed = false
		if err := ComputeFenceInTx(env, ctx, tx, networkId); err != nil {
			return err
		}
		day := ComputeUtcDay(clock.Now())
		result, err := tx.Exec(ctx, `
			UPDATE compute_op SET provider_ref='x402'
			WHERE network_id=$1 AND subject_ref=$2 AND op_key=$3 AND kind=8 AND state=$4
				AND reserve_nano_usd=$5 AND provider_ref IS NULL AND start_time >= $6 AND start_time < $7
		`, networkId, clientId, topupId, int16(ComputeOpStateApplied), amount, day, day.AddDate(0, 0, 1))
		if err != nil {
			return err
		}
		claimed = result.RowsAffected == 1
		return nil
	}, operator.DbIsolationReadCommitted)
	return claimed, err
}

// Releases a claimed count after a definite refusal before settlement. Only
// the payee can make that determination. The next admission rebuilds first.
func ComputeX402TopupVoid(env operator.Env, ctx context.Context, networkId, topupId operator.Id) error {
	db, err := env.Db()
	if err != nil {
		return err
	}
	return db.Tx(ctx, func(tx operator.DbTx) error {
		if err := ComputeFenceInTx(env, ctx, tx, networkId); err != nil {
			return err
		}
		result, err := tx.Exec(ctx, `
			UPDATE compute_op SET state=$3
			WHERE network_id=$1 AND op_key=$2 AND kind=8 AND state=$4 AND provider_ref='x402'
		`, networkId, topupId, int16(ComputeOpStateVoid), int16(ComputeOpStateApplied))
		if err != nil {
			return err
		}
		if result.RowsAffected == 0 {
			return nil
		}
		return ComputeProjectionMarkRebuild(env, ctx, networkId)
	}, operator.DbIsolationReadCommitted)
}
