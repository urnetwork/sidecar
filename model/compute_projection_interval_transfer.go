package model

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// A terminal projection for one of the two slots must wait for its transfer owner.
var ErrComputeIntervalTransferHeld = errors.New("compute projection: interval transfer owns the operation")

// An in-flight move in the projection's rebuild field. The SQL transaction decides which key owns the
// reservation. The Redis mark prevents admissions between those decisions.
type ComputeIntervalTransfer struct {
	SourceKey         operator.Id
	DestinationKey    operator.Id
	SourceStart       time.Time
	DestinationStart  time.Time
	HoldNanoUsd       int64
	generation        string
	opAttribution     [32]byte
	chargeAttribution [32]byte
	queuedRebuild     bool
	manifest          string
}

func (self *ComputeIntervalTransfer) marker() string {
	return fmt.Sprintf("interval:%x:%x:%d:%d:%d:%s:%x:%x", self.SourceKey[:], self.DestinationKey[:],
		self.SourceStart.UnixMilli(), self.DestinationStart.UnixMilli(), self.HoldNanoUsd, self.generation,
		self.opAttribution, self.chargeAttribution)
}

func (self *ComputeIntervalTransfer) rawMarker() string {
	if self.queuedRebuild {
		return "1:" + self.marker() + self.manifest
	}
	return self.marker() + self.manifest
}

func (self *ComputeIntervalTransfer) matchesPair(source, destination *ComputeOp) bool {
	return self.SourceKey == source.OpKey && self.SourceStart.Equal(source.StartTime) &&
		self.DestinationKey == destination.OpKey && self.DestinationStart.Equal(destination.StartTime)
}

// Whether this owner names the operation whose terminal projection is waiting.
func (self *ComputeIntervalTransfer) Contains(key operator.Id) bool {
	return self.SourceKey == key || self.DestinationKey == key
}

func (self *ComputeIntervalTransfer) newGeneration() error {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	self.generation = hex.EncodeToString(nonce[:])
	return nil
}

func (self *ComputeIntervalTransfer) validTag() bool {
	return self.SourceKey != (operator.Id{}) && self.DestinationKey != (operator.Id{}) &&
		self.SourceKey != self.DestinationKey && self.SourceStart.UnixMilli() > 0 &&
		self.DestinationStart.After(self.SourceStart) && self.DestinationStart.UnixMilli() <= computeLuaMaxExactInteger &&
		self.HoldNanoUsd > 0 && self.HoldNanoUsd <= computeLuaMaxExactInteger
}

func (self *ComputeIntervalTransfer) valid(settings *ComputeLedgerSettings) bool {
	if !self.validTag() {
		return false
	}
	_, fromErr := computeProjectionIntervalStart(settings, self.SourceStart)
	_, toErr := computeProjectionIntervalStart(settings, self.DestinationStart)
	return fromErr == nil && toErr == nil
}

func computeIntervalTransferMarker(mark string) (*ComputeIntervalTransfer, error) {
	tag, rest, hasManifest := strings.Cut(mark, "|")
	queuedRebuild := strings.HasPrefix(tag, "1:")
	tag = strings.TrimPrefix(tag, "1:")
	if !strings.HasPrefix(tag, "interval:") {
		return nil, nil
	}
	parts := strings.Split(tag, ":")
	malformed := fmt.Errorf("%w: malformed interval transfer mark", ErrComputeProjectionReply)
	if len(parts) != 9 {
		return nil, malformed
	}
	source, sourceErr := hex.DecodeString(parts[1])
	destination, destinationErr := hex.DecodeString(parts[2])
	from, fromErr := strconv.ParseInt(parts[3], 10, 64)
	to, toErr := strconv.ParseInt(parts[4], 10, 64)
	hold, holdErr := strconv.ParseInt(parts[5], 10, 64)
	generation, generationErr := hex.DecodeString(parts[6])
	opAttribution, opErr := hex.DecodeString(parts[7])
	chargeAttribution, chargeErr := hex.DecodeString(parts[8])
	if sourceErr != nil || destinationErr != nil || len(source) != 16 || len(destination) != 16 ||
		fromErr != nil || toErr != nil || holdErr != nil || generationErr != nil || len(generation) != 16 ||
		opErr != nil || len(opAttribution) != 32 || chargeErr != nil || len(chargeAttribution) != 32 {
		return nil, malformed
	}
	transfer := &ComputeIntervalTransfer{
		SourceKey: operator.Id(source), DestinationKey: operator.Id(destination),
		SourceStart: time.UnixMilli(from).UTC(), DestinationStart: time.UnixMilli(to).UTC(), HoldNanoUsd: hold,
		generation: hex.EncodeToString(generation), queuedRebuild: queuedRebuild,
		opAttribution: [32]byte(opAttribution), chargeAttribution: [32]byte(chargeAttribution),
	}
	if hasManifest {
		transfer.manifest = "|" + rest
	}
	if !transfer.validTag() || transfer.marker() != tag {
		return nil, malformed
	}
	return transfer, nil
}

const computeIntervalTransferHoldLua = `
local function eligible(value, kind, amount, at)
	if not value then
		return nil
	end
	local hold = cmp_hold_parse(value)
	if hold.kind ~= kind or hold.amount <= 0 or hold.reserve ~= hold.amount or #hold.lines ~= 0 or hold.costliest
		or (hold.state ~= 'u' and hold.state ~= 'c') then
		return error('compute: the transfer found an incompatible hold')
	end
	return hold.state == 'c' and hold.amount == amount and (not at or hold.time == at)
end

-- A vanished field cannot establish where the aggregate liability went.
local function complete_aggregates()
	local holds, unsettled = cmp_get(1, 'holds'), cmp_get(1, 'unsettled')
	local max = 2 ^ 53 - 1
	if holds < 0 or max < holds or unsettled < 0 or max < unsettled then
		return false
	end
	local fields = redis.call('HGETALL', KEYS[1])
	for i = 1, #fields, 2 do
		local field, value = fields[i], fields[i + 1]
		local prefix = string.sub(field, 1, 2)
		if prefix == 'h:' then
			local amount = cmp_hold_parse(value).amount
			if amount < 0 or holds < amount then
				return false
			end
			holds = holds - amount
		elseif prefix == 'c:' then
			local amount = cmp_int(cmp_split(value, '|')[2], 'a charge')
			if amount < 0 or unsettled < amount then
				return false
			end
			unsettled = unsettled - amount
		end
	end
	return holds == 0 and unsettled == 0
end
`

// The common arguments for scripts that can change the pair named by the mark.
const computeIntervalTransferPrelude = computeHoldPrelude + computeIntervalTransferHoldLua + `
local token = ARGV[1]
local source = ARGV[2]
local destination = ARGV[3]
local kind = ARGV[4]
local amount = cmp_int(ARGV[5], 'the interval amount')
local source_time = cmp_int(ARGV[6], 'the source slot')
local destination_time = cmp_int(ARGV[7], 'the destination slot')
local memo_ttl = cmp_int(ARGV[8], 'the memo ttl')
local mark = redis.call('HGET', KEYS[1], 'rebuild')
local owned = cmp_interval_transfer_tag(mark) == token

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

// Moves the confirmed reservation without changing the holds total. A staged attempt that adopts an existing
// swap replaces its generation before committing the SQL move.
var computeProjectionIntervalSwapScript = &operator.RedisScript{
	Name: "compute-interval-transfer-swap",
	Source: computeIntervalTransferPrelude + `
local previous = ARGV[9]
if not cmp_present() or cmp_get(1, 'holds') < amount then
	return {'held'}
end
local from = redis.call('HGET', KEYS[1], 'h:' .. source)
local to = redis.call('HGET', KEYS[1], 'h:' .. destination)
if redis.call('HEXISTS', KEYS[1], 'c:' .. source) == 1 or redis.call('HEXISTS', KEYS[1], 'c:' .. destination) == 1
	or redis.call('HEXISTS', KEYS[1], 'x:' .. destination) == 1 then
	return {'held'}
end
if owned then
	if not from and eligible(to, kind, amount, destination_time) then
		return {'confirmed'}
	end
	return {'held'}
end
local expected = previous ~= '' and previous or false
if mark ~= expected then
	return {'held'}
end
if mark then
	if from or not eligible(to, kind, amount, destination_time) then
		return {'held'}
	end
	if string.sub(mark, 1, 2) == '1:' then
		token = '1:' .. token
	end
	redis.call('HSET', KEYS[1], 'rebuild', cmp_rebuild_mark(token, mark))
else
	if not eligible(from, kind, amount) or to then
		return {'held'}
	end
	redis.call('HSET', KEYS[1], 'rebuild', token)
	write_hold(destination, destination_time)
	delete_hold(source)
	cmp_memo(source, 'v', memo_ttl)
end
return {'confirmed'}
`,
}

// A committed open row can prove transfer completion only while its exact confirmed reservation is present.
var computeProjectionIntervalVerifyScript = &operator.RedisScript{
	Name: "compute-interval-transfer-verify",
	Source: computeHoldPrelude + computeIntervalTransferHoldLua + `
local destination = ARGV[1]
local kind = ARGV[2]
local amount = cmp_int(ARGV[3], 'the interval amount')
local source = ARGV[4]
if not cmp_admits() or cmp_get(1, 'holds') < amount
	or redis.call('HEXISTS', KEYS[1], 'c:' .. destination) == 1
	or redis.call('HEXISTS', KEYS[1], 'x:' .. destination) == 1 then
	return {'held'}
end
if source ~= '' and (redis.call('HEXISTS', KEYS[1], 'h:' .. source) == 1 or redis.call('HEXISTS', KEYS[1], 'c:' .. source) == 1) then
	return {'held'}
end
local to = redis.call('HGET', KEYS[1], 'h:' .. destination)
if not eligible(to, kind, amount) or not complete_aggregates() then
	return {'held'}
end
return {'confirmed'}
`,
}

// Projects the committed pair outcome and reopens admission under the exact owner.
var computeProjectionIntervalRepairScript = &operator.RedisScript{
	Name: "compute-interval-transfer-repair",
	Source: computeIntervalTransferPrelude + `
if not owned or not cmp_present() then
	return {'held'}
end
local action = ARGV[9]
local target = ARGV[10] == 'source' and source or destination
local debit = cmp_int(ARGV[11], 'the committed interval charge')
local from = redis.call('HGET', KEYS[1], 'h:' .. source)
local to = redis.call('HGET', KEYS[1], 'h:' .. destination)
local source_charge = redis.call('HGET', KEYS[1], 'c:' .. source)
local destination_charge = redis.call('HGET', KEYS[1], 'c:' .. destination)
if from or (to and (source_charge or destination_charge)) then
	return {'held'}
end
if to and not eligible(to, kind, amount, destination_time) then
	return {'held'}
end
local charge, other_charge = destination_charge, source_charge
if target == source then
	charge, other_charge = source_charge, destination_charge
end
if other_charge or (charge and (action ~= 'settled' and action ~= 'booked' or charge ~= kind .. '|' .. ARGV[11])) then
	return {'held'}
end

if not complete_aggregates() then
	return {'held'}
end

local apply_account = false
if action == 'booked' or action == 'expired' then
	local version = ARGV[12]
	if not version or not string.match(version, '^%d+$') or (1 < #version and string.sub(version, 1, 1) == '0') then
		return error('compute: the account version is no decimal string')
	end
	local present = redis.call('HGET', KEYS[1], 'version')
	if not present or not string.match(present, '^%d+$') or (1 < #present and string.sub(present, 1, 1) == '0') then
		return {'held'}
	end
	if #version < #present or (#version == #present and version < present) then
		return {'held'}
	end
	if present == version then
		-- Promo is evaluated at the reader's time. These three fields are tied to the version.
		local account = redis.call('HMGET', KEYS[1], 'settled', 'floor', 'state')
		if account[1] ~= ARGV[13] or account[2] ~= ARGV[15] or account[3] ~= ARGV[16] then
			return {'held'}
		end
	else
		apply_account = true
	end
end

if action == 'open' then
	if not to then
		return {'held'}
	end
	if target == source then
		write_hold(source, source_time)
		delete_hold(destination)
		redis.call('HDEL', KEYS[1], 'x:' .. source)
	end
elseif action == 'settled' then
	if to then
		cmp_add(1, 'holds', -amount)
		delete_hold(destination)
		cmp_add(1, 'unsettled', debit)
		redis.call('HSET', KEYS[1], 'c:' .. target, kind .. '|' .. ARGV[11])
	elseif not charge then
		return {'held'}
	end
	redis.call('HDEL', KEYS[1], 'x:' .. target)
elseif action == 'void' or action == 'booked' or action == 'expired' then
	if to then
		cmp_add(1, 'holds', -amount)
		delete_hold(destination)
	end
	if charge then
		cmp_add(1, 'unsettled', -debit)
		redis.call('HDEL', KEYS[1], 'c:' .. target)
	end
	if apply_account then
		redis.call('HSET', KEYS[1], 'version', ARGV[12], 'settled', ARGV[13], 'promo', ARGV[14], 'floor', ARGV[15], 'state', ARGV[16])
	end
	if action == 'void' or action == 'booked' then
		cmp_memo(target, action == 'void' and 'v' or 'd', memo_ttl)
	end
else
	return error('compute: unknown interval transfer repair')
end
if cmp_rebuild_mark_tag(mark) ~= token or string.find(mark, '|', 1, true) then
	redis.call('HSET', KEYS[1], 'rebuild', cmp_rebuild_mark('1', mark))
else
	redis.call('HDEL', KEYS[1], 'rebuild')
end
return {'confirmed'}
`,
}

func computeProjectionIntervalTransfer(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, networkId operator.Id,
	transfer *ComputeIntervalTransfer, script *operator.RedisScript, extra ...string) (bool, error) {
	if !transfer.valid(settings) || transfer.generation == "" {
		return false, fmt.Errorf("%w: an interval transfer needs an exact reservation, two ordered slots and a generation", ErrComputeProjectionArgs)
	}
	args := []string{
		transfer.marker(), hex.EncodeToString(transfer.SourceKey[:]), hex.EncodeToString(transfer.DestinationKey[:]),
		strconv.Itoa(int(ComputeChargeKindEnclaveRun)), strconv.FormatInt(transfer.HoldNanoUsd, 10),
		strconv.FormatInt(transfer.SourceStart.UnixMilli(), 10), strconv.FormatInt(transfer.DestinationStart.UnixMilli(), 10),
		computeMillis(settings.ProjectionMemoTtl),
	}
	keys := []string{ComputeProjectionKey(networkId), computeUnconfirmedKey(networkId)}
	redis, err := computeProjectionRedis(env)
	if err != nil {
		return false, err
	}
	reply, err := redis.RunScript(ctx, script, keys, append(args, extra...))
	return computeIntervalTransferConfirmed(reply, err)
}

func computeProjectionVerifyFirstInterval(env operator.Env, ctx context.Context, source, destination *ComputeOp) (bool, error) {
	if destination.ReserveNanoUsd <= 0 || destination.ReserveNanoUsd > computeLuaMaxExactInteger {
		return false, fmt.Errorf("%w: the interval amount is out of range", ErrComputeProjectionArgs)
	}
	sourceKey := ""
	if source != nil {
		sourceKey = hex.EncodeToString(source.OpKey[:])
	}
	keys := []string{ComputeProjectionKey(destination.NetworkId)}
	args := []string{
		hex.EncodeToString(destination.OpKey[:]), strconv.Itoa(int(ComputeChargeKindEnclaveRun)),
		strconv.FormatInt(destination.ReserveNanoUsd, 10), sourceKey,
	}
	redis, err := computeProjectionRedis(env)
	if err != nil {
		return false, err
	}
	reply, err := redis.RunScript(ctx, computeProjectionIntervalVerifyScript, keys, args)
	return computeIntervalTransferConfirmed(reply, err)
}

// Whether an interval transfer script confirmed, from its RunScript's reply and error: held is false with no
// error, and any other reply is an error. It takes the reply, not the keys, so each caller names its keys at its
// own RunScript, where the CROSSSLOT lint (§22.4) reads them.
func computeIntervalTransferConfirmed(reply *operator.RedisReply, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	outcome, err := computeScriptOutcome(reply, ComputeScriptConfirmed, ComputeScriptHeld)
	return outcome == ComputeScriptConfirmed, err
}
