package model

import (
	"context"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// An in-flight move in the projection's rebuild field. The SQL transaction decides which key owns the
// reservation. The Redis mark prevents admissions between those decisions.
type ComputeIntervalTransfer struct {
	SourceKey        operator.Id
	DestinationKey   operator.Id
	SourceStart      time.Time
	DestinationStart time.Time
	HoldNanoUsd      int64
}

func (self *ComputeIntervalTransfer) marker() string {
	return fmt.Sprintf("interval:%x:%x:%d:%d:%d", self.SourceKey[:], self.DestinationKey[:],
		self.SourceStart.UnixMilli(), self.DestinationStart.UnixMilli(), self.HoldNanoUsd)
}

func (self *ComputeIntervalTransfer) valid() bool {
	return self.SourceKey != (operator.Id{}) && self.DestinationKey != (operator.Id{}) &&
		self.SourceKey != self.DestinationKey && self.SourceStart.UnixMilli() > 0 &&
		self.DestinationStart.After(self.SourceStart) && self.DestinationStart.UnixMilli() <= computeLuaMaxExactInteger &&
		self.HoldNanoUsd > 0 && self.HoldNanoUsd <= computeLuaMaxExactInteger
}

func computeIntervalTransferMarker(mark string) (*ComputeIntervalTransfer, error) {
	mark = strings.TrimPrefix(mark, "1:")
	if !strings.HasPrefix(mark, "interval:") {
		return nil, nil
	}
	parts := strings.Split(mark, ":")
	malformed := fmt.Errorf("%w: malformed interval transfer mark", ErrComputeProjectionReply)
	if len(parts) != 6 {
		return nil, malformed
	}
	source, sourceErr := hex.DecodeString(parts[1])
	destination, destinationErr := hex.DecodeString(parts[2])
	from, fromErr := strconv.ParseInt(parts[3], 10, 64)
	to, toErr := strconv.ParseInt(parts[4], 10, 64)
	hold, holdErr := strconv.ParseInt(parts[5], 10, 64)
	if sourceErr != nil || destinationErr != nil || len(source) != 16 || len(destination) != 16 ||
		fromErr != nil || toErr != nil || holdErr != nil {
		return nil, malformed
	}
	transfer := &ComputeIntervalTransfer{
		SourceKey: operator.Id(source), DestinationKey: operator.Id(destination),
		SourceStart: time.UnixMilli(from).UTC(), DestinationStart: time.UnixMilli(to).UTC(), HoldNanoUsd: hold,
	}
	if !transfer.valid() || transfer.marker() != mark {
		return nil, malformed
	}
	return transfer, nil
}

// "1:" queues an independent rebuild without discarding the transfer owner's mark.
const computeIntervalTransferMarkLua = `
local function cmp_interval_transfer_mark(mark)
	return mark and (string.sub(mark, 1, 9) == 'interval:' or string.sub(mark, 1, 11) == '1:interval:')
end
`

// The common arguments and validation for scripts that can touch exactly the pair named by the mark.
const computeIntervalTransferPrelude = computeHoldPrelude + `
local token = ARGV[1]
local source = ARGV[2]
local destination = ARGV[3]
local kind = ARGV[4]
local amount = cmp_int(ARGV[5], 'the interval amount')
local source_time = cmp_int(ARGV[6], 'the source slot')
local destination_time = cmp_int(ARGV[7], 'the destination slot')
local memo_ttl = cmp_int(ARGV[8], 'the memo ttl')
local mark = redis.call('HGET', KEYS[1], 'rebuild')
local owned = mark == token or mark == '1:' .. token

local function interval_hold(value)
	if not value then
		return nil
	end
	local hold = cmp_hold_parse(value)
	if hold.kind ~= kind or hold.amount <= 0 or hold.reserve ~= hold.amount or #hold.lines ~= 0 or hold.costliest
		or (hold.state ~= 'u' and hold.state ~= 'c') then
		return error('compute: the transfer found an incompatible hold')
	end
	return hold
end

local function eligible(value)
	local hold = interval_hold(value)
	return hold and hold.state == 'c' and hold.amount == amount
end

local function write_hold(op, at)
	redis.call('HSET', KEYS[1], 'h:' .. op, cmp_hold_format({
		state = 'c', kind = kind, amount = amount, reserve = amount, time = at, lines = {}
	}))
end

local function delete_hold(op)
	redis.call('HDEL', KEYS[1], 'h:' .. op)
	redis.call('ZREM', KEYS[2], op)
end
`

// Moves the confirmed reservation without checking for free credit or changing the holds total. Repeating an
// unacknowledged swap requires the exact mark and destination reservation.
var computeProjectionIntervalSwapScript = &operator.RedisScript{
	Name: "compute-interval-transfer-swap",
	Source: computeIntervalTransferPrelude + `
if not cmp_present() or (mark and not owned) then
	return {'held'}
end
local from = redis.call('HGET', KEYS[1], 'h:' .. source)
local to = redis.call('HGET', KEYS[1], 'h:' .. destination)
if redis.call('HEXISTS', KEYS[1], 'c:' .. source) == 1 or redis.call('HEXISTS', KEYS[1], 'c:' .. destination) == 1 then
	return {'held'}
end
if owned then
	if not from and eligible(to) then
		return {'confirmed'}
	end
	return {'held'}
end
if not eligible(from) or to or redis.call('HEXISTS', KEYS[1], 'x:' .. destination) == 1 then
	return {'held'}
end
redis.call('HSET', KEYS[1], 'rebuild', token)
write_hold(destination, destination_time)
delete_hold(source)
cmp_memo(source, 'v', memo_ttl)
return {'confirmed'}
`,
}

// Reconciles an in-flight pair with the committed SQL state. No unrelated hold, charge or counter is read or changed.
var computeProjectionIntervalRepairScript = &operator.RedisScript{
	Name: "compute-interval-transfer-repair",
	Source: computeIntervalTransferPrelude + `
if not cmp_present() then
	return {'held'}
end
local action = ARGV[9]
local from = redis.call('HGET', KEYS[1], 'h:' .. source)
local to = redis.call('HGET', KEYS[1], 'h:' .. destination)
local charge = redis.call('HGET', KEYS[1], 'c:' .. destination)
local source_charge = redis.call('HEXISTS', KEYS[1], 'c:' .. source) == 1
if action == 'committed-open' then
	if mark or charge or source_charge then
		return {'held'}
	end
	local memo = redis.call('HGET', KEYS[1], 'x:' .. destination)
	if memo and memo ~= 's' then
		return {'held'}
	end
	local old = interval_hold(from)
	local existing = interval_hold(to)
	local counted = (old and old.amount or 0) + (existing and existing.amount or 0)
	if cmp_get(1, 'holds') < counted then
		return {'held'}
	end
	cmp_add(1, 'holds', amount - counted)
	write_hold(destination, destination_time)
	delete_hold(source)
	redis.call('ZREM', KEYS[2], destination)
	redis.call('HDEL', KEYS[1], 'x:' .. destination)
	cmp_memo(source, 'v', memo_ttl)
	return {'confirmed'}
end
if not owned or from or source_charge then
	return {'held'}
end
if action == 'restore' then
	if not eligible(to) or charge then
		return {'held'}
	end
	write_hold(source, source_time)
	delete_hold(destination)
	redis.call('HDEL', KEYS[1], 'x:' .. source)
elseif action == 'open' then
	if not eligible(to) or charge then
		return {'held'}
	end
elseif action == 'settled' then
	if to then
		if charge or not eligible(to) then
			return {'held'}
		end
	elseif charge ~= kind .. '|' .. ARGV[10] then
		return {'held'}
	end
elseif action == 'discard' or action == 'void' then
	if charge or (to and not eligible(to)) then
		return {'held'}
	end
	if to then
		cmp_add(1, 'holds', -amount)
		delete_hold(destination)
	end
	if action == 'void' then
		cmp_memo(destination, 'v', memo_ttl)
	end
else
	return error('compute: unknown interval transfer repair')
end
if mark == '1:' .. token then
	redis.call('HSET', KEYS[1], 'rebuild', '1')
else
	redis.call('HDEL', KEYS[1], 'rebuild')
end
return {'confirmed'}
`,
}

func computeProjectionIntervalTransfer(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, networkId operator.Id,
	transfer *ComputeIntervalTransfer, script *operator.RedisScript, extra ...string) (bool, error) {
	if !transfer.valid() {
		return false, fmt.Errorf("%w: an interval transfer needs an exact reservation and two ordered slots", ErrComputeProjectionArgs)
	}
	redis, err := computeProjectionRedis(env)
	if err != nil {
		return false, err
	}
	args := []string{
		transfer.marker(), hex.EncodeToString(transfer.SourceKey[:]), hex.EncodeToString(transfer.DestinationKey[:]),
		strconv.Itoa(int(ComputeChargeKindEnclaveRun)), strconv.FormatInt(transfer.HoldNanoUsd, 10),
		strconv.FormatInt(transfer.SourceStart.UnixMilli(), 10), strconv.FormatInt(transfer.DestinationStart.UnixMilli(), 10),
		computeMillis(settings.ProjectionMemoTtl),
	}
	reply, err := redis.RunScript(ctx, script, []string{ComputeProjectionKey(networkId), computeUnconfirmedKey(networkId)}, append(args, extra...))
	if err != nil {
		return false, err
	}
	outcome, err := computeScriptOutcome(reply, ComputeScriptConfirmed, ComputeScriptHeld)
	return outcome == ComputeScriptConfirmed, err
}
