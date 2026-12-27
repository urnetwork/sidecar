// The network's enclave interval hold (DESIGN-COMPUTE §9.7 and §9.9, BAL-M14-01). A requested incarnation needs the
// full interval before a provider can be asked. A running incarnation can reserve the remaining room above its
// floor. Both share the ledger's network slot and ignore budget counters.
//
// An enclave with a month (DESIGN-SECOND-PASS.md §48.13; tier-month-reserve-shapes) is held from what its month has
// left for the interval first, its caller reading that from PostgreSQL, and from the balance and the floor only for the
// rest: the projection's settled leaves the month out, so model calls and searches never reach it. At suspension a
// running interval is held from its month alone, and the network's indexer enclave's also from its grace past the
// floor, 72 hours of its price; any other enclave with no month left is refused, which stops it (§9.9). The indexer's
// grace counts in every state its running interval may be held in, not at suspension alone: the floor runs out before
// the review that suspends the account, in the same pass or in the backlog of one after an outage, and the indexer
// stops only once its grace is spent (TIER-10).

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
// ARGV: op, kind, amount, mode, unconfirmed max age ms, memo ttl ms, held retry ms, rebuild retry ms, the month's room,
// a running interval's grace past the floor, 1 to take the whole interval or nothing.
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
local month = cmp_int(ARGV[9], 'the month room')
local grace = cmp_int(ARGV[10], 'the grace')
local state = cmp_get(1, 'state')
local open = state == 1 or state == 2 or (running and state == 3)
local suspended = running and state == 4
local covered = math.min(amount, math.max(0, month))
if not open and not (suspended and (covered > 0 or grace > 0)) then
	return {'balance', '0', cmp_str(now), '0'}
end
local wanted = covered
local rest = amount - covered
if rest > 0 and (open or grace > 0) then
	local free = cmp_get(1, 'settled') - cmp_get(1, 'unsettled') + cmp_get(1, 'floor')
	if running then
		free = free + math.max(0, grace)
	end
	if free <= 0 or (not running and free < rest) then
		if covered == 0 or not running then
			return {'balance', '0', cmp_str(now), '0'}
		end
	else
		local part = math.min(rest, free)
		local room = free - cmp_get(1, 'holds')
		if room < part then
			if covered == 0 or not running then
				return {'held', ARGV[7], cmp_str(now), '0'}
			end
			part = math.max(0, room)
		end
		wanted = covered + part
	end
end
if wanted <= 0 or (ARGV[11] == '1' and wanted < amount) then
	return {'balance', '0', cmp_str(now), '0'}
end
if first then
	redis.call('HDEL', KEYS[1], 'x:' .. op)
end
cmp_take(op, kind, wanted, wanted, {}, {}, now)
return {'taken', '0', cmp_str(now), cmp_str(wanted)}
`,
}

// Confirms the exact interval reservation. A durable claim may restore a swept hold or replace a tentative
// amount from a retry. A requested interval that cannot cover its restored liability remains held.
var computeConfirmIntervalScript = &operator.RedisScript{
	Name: "compute-confirm-interval",
	Source: computeHoldPrelude + `
local op = ARGV[1]
local kind = ARGV[2]
local amount = cmp_int(ARGV[3], 'the interval amount')
local running = ARGV[4] == 'running'
local restore = ARGV[5] == '1'
local pending_start = cmp_int(ARGV[8], 'the pending interval start')
local month = math.max(0, cmp_int(ARGV[9], 'the month room'))
local now = cmp_now()
if not cmp_admits() then
	if pending_start == 0 then
		cmp_invalidate_rebuild()
	end
	return {'absent'}
end
cmp_sweep(now, cmp_int(ARGV[6], 'the unconfirmed age'), cmp_int(ARGV[7], 'the memo ttl'))
if redis.call('HEXISTS', KEYS[1], 'c:' .. op) == 1 then
	return {'settled'}
end
local memo = redis.call('HGET', KEYS[1], 'x:' .. op)
if memo == 'd' then
	return {'dropped'}
end
if memo == 'v' then
	return {'void'}
end
local current = 0
local taken = now
local hold_state = 'u'
local value = redis.call('HGET', KEYS[1], 'h:' .. op)
if value then
	local hold = cmp_hold_parse(value)
	if hold.kind ~= kind or hold.costliest or #hold.lines ~= 0 or hold.amount ~= hold.reserve
		or (hold.state ~= 'u' and hold.state ~= 'c' and hold.state ~= 'p') then
		return error('compute: the reservation is not an interval')
	end
	current = hold.amount
	taken = hold.time
	hold_state = hold.state
	if hold_state == 'p' and pending_start > 0 and taken ~= pending_start then
		return {'absent'}
	end
end
if not restore and current ~= amount then
	return {'absent'}
end
local state = cmp_get(1, 'state')
local room = cmp_get(1, 'settled') - cmp_get(1, 'unsettled') + cmp_get(1, 'floor') - cmp_get(1, 'holds') + current
local confirmed_state = 'c'
if pending_start > 0 and hold_state ~= 'c' then
	confirmed_state = 'p'
	taken = pending_start
end
cmp_add(1, 'holds', amount - current)
redis.call('HSET', KEYS[1], 'h:' .. op, cmp_hold_format({
	state = confirmed_state, kind = kind, amount = amount, reserve = amount, time = taken, lines = {}
}))
redis.call('ZREM', KEYS[2], op)
if memo then
	redis.call('HDEL', KEYS[1], 'x:' .. op)
end
if not running and (room + month < amount or (state ~= 1 and state ~= 2)) then
	return {'held'}
end
return {'confirmed'}
`,
}

// Confirms an interval reservation. A durable open row can restore its hold under the SQL fence.
func ComputeProjectionConfirmInterval(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, networkId, opKey operator.Id, mode ComputeIntervalHoldMode, amount int64, restore bool) (ComputeScriptOutcome, error) {
	return computeProjectionConfirmInterval(env, ctx, settings, networkId, opKey, mode, amount, restore, 0, 0)
}

// Confirms an interval reservation of an enclave whose month has monthNanoUsd left for it, which a requested
// interval's room counts beside the balance (see the file header).
func ComputeProjectionConfirmIntervalReserved(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, networkId, opKey operator.Id, mode ComputeIntervalHoldMode, amount int64, restore bool, monthNanoUsd int64) (ComputeScriptOutcome, error) {
	return computeProjectionConfirmInterval(env, ctx, settings, networkId, opKey, mode, amount, restore, 0, monthNanoUsd)
}

// Confirms a running interval whose SQL commit could not be verified, preserving its grid start across a rebuild.
func ComputeProjectionConfirmPendingInterval(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, networkId, opKey operator.Id, amount int64, start time.Time) (ComputeScriptOutcome, error) {
	millis, err := computeProjectionIntervalStart(settings, start)
	if err != nil {
		return "", err
	}
	return computeProjectionConfirmInterval(env, ctx, settings, networkId, opKey, ComputeIntervalHoldRunning, amount, false, millis, 0)
}

func computeProjectionIntervalStart(settings *ComputeLedgerSettings, start time.Time) (int64, error) {
	grid := settings.EnclaveInterval.Milliseconds()
	millis := start.UnixMilli()
	if grid <= 0 || millis <= 0 || computeLuaMaxExactInteger < millis || millis%grid != 0 || start.Nanosecond()%int(time.Millisecond) != 0 {
		return 0, fmt.Errorf("%w: an interval needs its exact grid start", ErrComputeProjectionArgs)
	}
	return millis, nil
}

// Apply the hold mode, retry time and monthly contribution in one projection update.
func computeProjectionConfirmInterval(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, networkId, opKey operator.Id, mode ComputeIntervalHoldMode, amount int64, restore bool, pendingMillis int64, monthNanoUsd int64) (ComputeScriptOutcome, error) {
	if mode != ComputeIntervalHoldRequested && mode != ComputeIntervalHoldRunning {
		return "", ErrComputeHoldPathUnbuilt
	}
	if amount <= 0 || computeLuaMaxExactInteger < amount || monthNanoUsd < 0 || computeLuaMaxExactInteger < monthNanoUsd {
		return "", fmt.Errorf("%w: the interval amount is out of range", ErrComputeProjectionArgs)
	}
	redis, err := computeProjectionRedis(env)
	if err != nil {
		return "", err
	}
	restoreArg := "0"
	if restore {
		restoreArg = "1"
	}
	reply, err := redis.RunScript(ctx, computeConfirmIntervalScript,
		[]string{ComputeProjectionKey(networkId), computeUnconfirmedKey(networkId)}, []string{
			hex.EncodeToString(opKey[:]),
			strconv.Itoa(int(ComputeChargeKindEnclaveRun)),
			strconv.FormatInt(amount, 10),
			string(mode),
			restoreArg,
			computeMillis(settings.UnconfirmedHoldMaxAge),
			computeMillis(settings.ProjectionMemoTtl),
			strconv.FormatInt(pendingMillis, 10),
			strconv.FormatInt(monthNanoUsd, 10),
		})
	if err != nil {
		return "", err
	}
	return computeScriptOutcome(reply, ComputeScriptConfirmed, ComputeScriptHeld, ComputeScriptVoid,
		ComputeScriptSettled, ComputeScriptDropped, ComputeScriptAbsent)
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
	if request.IntervalReserveNanoUsd < 0 || computeLuaMaxExactInteger < request.IntervalReserveNanoUsd ||
		request.IntervalGraceNanoUsd < 0 || computeLuaMaxExactInteger < request.IntervalGraceNanoUsd {
		return nil, fmt.Errorf("%w: an interval's month or grace is out of range", ErrComputeProjectionArgs)
	}
	redis, err := computeProjectionRedis(env)
	if err != nil {
		return nil, err
	}
	wholeArg := "0"
	if request.IntervalWhole {
		wholeArg = "1"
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
		strconv.FormatInt(request.IntervalReserveNanoUsd, 10),
		strconv.FormatInt(request.IntervalGraceNanoUsd, 10),
		wholeArg,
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
