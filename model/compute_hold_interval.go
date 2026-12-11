// The network's enclave interval hold (DESIGN-COMPUTE §9.7 and §9.9, BAL-M14-01). A requested incarnation needs the
// full interval before a provider can be asked. A running incarnation can reserve the remaining room above its
// floor. Both share the ledger's network slot and ignore budget counters.

package model

import (
	"context"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// The lifecycle phase for which the orchestrator requests a reservation.
type ComputeIntervalHoldMode string

const (
	ComputeIntervalHoldRequested ComputeIntervalHoldMode = "requested"
	ComputeIntervalHoldRunning   ComputeIntervalHoldMode = "running"
)

// The interval path's hold. Running enclaves may use grace. Temporary competition for funds and a missing or
// rebuilding projection answer held, so neither can cause a balance stop. A partial hold carries its actual amount
// on every replay. An unconfirmed reservation reclaimed by the sweep can be taken again by the same slot.
//
// KEYS: the projection and the unconfirmed set.
// ARGV: op, kind, amount, mode, unconfirmed max age ms, memo ttl ms, held retry ms, rebuild retry ms.
// Reply: {outcome, retry ms, time ms, held amount}.
var computeHoldIntervalScript = &operator.RedisScript{
	Name: "compute-hold-interval",
	Source: computeHoldPrelude + `
local op = ARGV[1]
local kind = ARGV[2]
local amount = cmp_int(ARGV[3], 'the interval amount')
local running = ARGV[4] == 'running'
local max_age = cmp_int(ARGV[5], 'the unconfirmed age')
local memo_ttl = cmp_int(ARGV[6], 'the memo ttl')
local now = cmp_now()
if not cmp_admits() then
	return {'held', ARGV[8], cmp_str(now), '0'}
end
cmp_sweep(now, max_age, memo_ttl)
local first = cmp_repeat_hold(op)
if first then
	local value = redis.call('HGET', KEYS[1], 'h:' .. op)
	if value then
		first[4] = cmp_str(cmp_hold_parse(value).amount)
		return first
	elseif first[1] ~= 'void' or redis.call('HGET', KEYS[1], 'x:' .. op) ~= 's' then
		first[4] = '0'
		return first
	end
end
local state = cmp_get(1, 'state')
if state ~= 1 and state ~= 2 and (not running or state ~= 3) then
	return {'balance', '0', cmp_str(now), '0'}
end
local free = cmp_get(1, 'settled') - cmp_get(1, 'unsettled') + cmp_get(1, 'floor')
if free <= 0 or (not running and free < amount) then
	return {'balance', '0', cmp_str(now), '0'}
end
local wanted = math.min(amount, free)
local room = free - cmp_get(1, 'holds')
if room < wanted then
	return {'held', ARGV[7], cmp_str(now), '0'}
end
if first then
	redis.call('HDEL', KEYS[1], 'x:' .. op)
end
cmp_take(op, kind, wanted, wanted, {}, {}, now)
return {'taken', '0', cmp_str(now), cmp_str(wanted)}
`,
}

// Reserves the interval in one network slot and returns the amount that actually stands there.
func computeProjectionHoldInterval(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, request *ComputeHoldRequest) (*ComputeHoldResult, error) {
	switch request.IntervalMode {
	case ComputeIntervalHoldRequested, ComputeIntervalHoldRunning:
	default:
		return nil, ErrComputeHoldPathUnbuilt
	}
	if request.Kind != ComputeChargeKindEnclaveRun || request.HoldNanoUsd <= 0 || request.ReserveNanoUsd != request.HoldNanoUsd ||
		len(request.Lines) != 0 || request.ShortfallMaxNanoUsd != 0 {
		return nil, fmt.Errorf("%w: an enclave holds its running time without budget lines", ErrComputeProjectionArgs)
	}
	if err := computeProjectionAmount("the interval hold", request.HoldNanoUsd); err != nil {
		return nil, err
	}
	redis, err := computeProjectionRedis(env)
	if err != nil {
		return nil, err
	}
	keys := []string{ComputeProjectionKey(request.NetworkId), computeUnconfirmedKey(request.NetworkId)}
	args := []string{
		hex.EncodeToString(request.OpKey[:]),
		strconv.Itoa(int(request.Kind)),
		strconv.FormatInt(request.HoldNanoUsd, 10),
		string(request.IntervalMode),
		computeMillis(settings.UnconfirmedHoldMaxAge),
		computeMillis(settings.ProjectionMemoTtl),
		computeMillis(settings.HeldRetry),
		computeMillis(settings.ProjectionRebuildRetry),
	}
	reply, err := redis.RunScript(ctx, computeHoldIntervalScript, keys, args)
	if err != nil {
		return nil, err
	}
	values, err := computeReplyStrings(reply)
	if err != nil {
		return nil, err
	}
	if len(values) != 4 {
		return nil, fmt.Errorf("%w: an interval hold answers four values", ErrComputeProjectionReply)
	}
	outcome := ComputeHoldOutcome(values[0])
	switch outcome {
	case ComputeHoldTaken, ComputeHoldHeld, ComputeHoldBalance, ComputeHoldVoid, ComputeHoldDropped:
	default:
		return nil, fmt.Errorf("%w: the interval hold outcome %q", ErrComputeProjectionReply, values[0])
	}
	retryMillis, retryErr := strconv.ParseInt(values[1], 10, 64)
	timeMillis, timeErr := strconv.ParseInt(values[2], 10, 64)
	holdNanoUsd, amountErr := strconv.ParseInt(values[3], 10, 64)
	if retryErr != nil || timeErr != nil || amountErr != nil || retryMillis < 0 || timeMillis < 0 ||
		holdNanoUsd < 0 || computeLuaMaxExactInteger < holdNanoUsd ||
		(outcome == ComputeHoldTaken && timeMillis > 0) != (holdNanoUsd > 0) {
		return nil, fmt.Errorf("%w: an interval hold's retry, time or amount", ErrComputeProjectionReply)
	}
	result := &ComputeHoldResult{
		Outcome:        outcome,
		RetryAfter:     time.Duration(retryMillis) * time.Millisecond,
		ReserveNanoUsd: holdNanoUsd,
	}
	if timeMillis != 0 {
		result.Time = time.UnixMilli(timeMillis).UTC()
	}
	return result, nil
}
