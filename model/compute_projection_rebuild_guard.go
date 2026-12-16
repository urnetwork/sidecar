package model

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// The current projection cannot be safely replaced by this snapshot.
var ErrComputeRebuildHeld = errors.New("compute rebuild: projection authority is unresolved")

// Ownership and exact interval evidence collected before reading SQL, while the network fence is held.
type ComputeProjectionRebuildGeneration struct {
	networkId operator.Id
	mark      string
	intervals []computeRebuildIntervalEvidence
	checked   bool
	keep      map[operator.Id]bool
}

type computeRebuildIntervalEvidence struct {
	opKey    operator.Id
	start    time.Time
	pending  bool
	value    string
	present  bool
	terminal ComputeOpState
}

var computeProjectionBeginRebuildScript = &operator.RedisScript{
	Name: "compute-projection-begin-rebuild",
	Source: computeHoldPrelude + `
local mark = redis.call('HGET', KEYS[1], 'rebuild')
local tag = cmp_rebuild_mark_tag(mark)
if (cmp_present() and not mark) or (tag and tag ~= '1' and string.sub(tag, 1, 2) ~= 'r:') then
	return {'held'}
end
local manifest = cmp_rebuild_manifest(mark)
if not manifest then
	return {'held'}
end
local witnessed = {}
for i = 1, #manifest, 3 do
	witnessed[manifest[i]] = manifest[i + 1]
end

local max = cmp_int(ARGV[3], 'the maximum exact integer')
local enclave_kind = tonumber(ARGV[2])
local function amount_of(value)
	local amount = string.match(value, '^[^|]*|[^|]*|(%d+)|')
	if amount and #amount <= 16 and tonumber(amount) <= max then
		return tonumber(amount)
	end
end
local observed = {}
local observed_total = 0
local inconsistent = false
local fields = redis.call('HGETALL', KEYS[1])
for i = 1, #fields, 2 do
	local field, value = fields[i], fields[i + 1]
	if string.sub(field, 1, 2) == 'h:' then
		local amount = amount_of(value)
		if not amount or max - observed_total < amount then
			inconsistent = true
		else
			observed_total = observed_total + amount
		end
		local _, kind = string.match(value, '^([^|]*)|(%d+)')
		local enclave = kind and tonumber(kind) == enclave_kind
		local pending = value == 'p' or string.sub(value, 1, 2) == 'p|'
		if witnessed[field] then
			if witnessed[field] ~= value then
				inconsistent = true
			end
			observed[field] = true
		elseif pending or (enclave and cmp_enclave_hold_state(field, value, ARGV[2]) ~= 'u') then
			table.insert(manifest, field)
			table.insert(manifest, value)
			table.insert(manifest, '')
			observed[field] = true
		end
	end
end

local next_mark = cmp_rebuild_mark_with_manifest(ARGV[1], manifest)
local reply = {'marked', next_mark}
local witnessed_missing = 0
for i = 1, #manifest, 3 do
	local field, value = manifest[i], manifest[i + 1]
	table.insert(reply, field)
	table.insert(reply, value)
	table.insert(reply, observed[field] and '1' or '0')
	table.insert(reply, manifest[i + 2])
	if not observed[field] then
		local amount = amount_of(value)
		if not amount or max - witnessed_missing < amount then
			inconsistent = true
		else
			witnessed_missing = witnessed_missing + amount
		end
	end
end
local stored = redis.call('HGET', KEYS[1], 'holds')
if stored or cmp_present() or observed_total > 0 then
	local total = stored and #stored <= 16 and string.match(stored, '^%d+$') and tonumber(stored)
	-- The surviving aggregate can expose lost fields for which no exact witness was ever captured.
	if not total or max < total or total < observed_total or total - observed_total > witnessed_missing then
		inconsistent = true
	end
end
if inconsistent then
	redis.call('HSET', KEYS[1], 'rebuild', cmp_rebuild_mark('interval-recovery', next_mark))
	return {'held'}
end
redis.call('HSET', KEYS[1], 'rebuild', next_mark)
return reply
`,
}

// Takes rebuild ownership before reading SQL and inherits any predecessor's interval witnesses. The caller
// holds the network fence through publication.
func ComputeProjectionBeginRebuild(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, networkId operator.Id) (*ComputeProjectionRebuildGeneration, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	generation := &ComputeProjectionRebuildGeneration{
		networkId: networkId,
		mark:      "r:" + hex.EncodeToString(nonce[:]),
	}
	redis, err := computeProjectionRedis(env)
	if err != nil {
		return nil, err
	}
	key := ComputeProjectionKey(networkId)
	reply, err := redis.RunScript(ctx, computeProjectionBeginRebuildScript, []string{key},
		[]string{generation.mark, strconv.Itoa(int(ComputeChargeKindEnclaveRun)), strconv.FormatInt(computeLuaMaxExactInteger, 10)})
	if err != nil {
		return nil, err
	}
	values, err := computeReplyStrings(reply)
	if err != nil {
		return nil, err
	}
	if len(values) < 2 || (len(values)-2)%4 != 0 || values[0] != "marked" {
		return nil, ErrComputeRebuildHeld
	}
	tag, _, _ := strings.Cut(values[1], "|")
	if tag != generation.mark {
		return nil, ErrComputeRebuildHeld
	}
	generation.mark = values[1]
	for at := 2; at < len(values); at += 4 {
		evidence, err := computeRebuildIntervalField(settings, values[at], values[at+1], values[at+3])
		if err != nil {
			return nil, err
		}
		switch values[at+2] {
		case "1":
			evidence.present = true
		case "0":
		default:
			return nil, ErrComputeRebuildHeld
		}
		generation.intervals = append(generation.intervals, *evidence)
	}
	slices.SortFunc(generation.intervals, func(a, b computeRebuildIntervalEvidence) int {
		return a.opKey.Cmp(b.opKey)
	})
	return generation, nil
}

func computeRebuildIntervalField(settings *ComputeLedgerSettings, field, value, receipt string) (*computeRebuildIntervalEvidence, error) {
	parts := strings.Split(value, "|")
	pending := parts[0] == "p"
	kind := strconv.Itoa(int(ComputeChargeKindEnclaveRun))
	if !pending && (len(parts) < 2 || parts[0] != "c" || parts[1] != kind) {
		return nil, fmt.Errorf("%w: unexpected evidence in rebuild reply", ErrComputeRebuildHeld)
	}
	if !strings.HasPrefix(field, "h:") || len(parts) != 6 || parts[1] != kind || parts[5] != "0" || parts[2] != parts[3] {
		return nil, fmt.Errorf("%w: invalid confirmed interval evidence", ErrComputeRebuildHeld)
	}
	opKey, keyErr := hex.DecodeString(field[2:])
	amount, amountErr := strconv.ParseInt(parts[2], 10, 64)
	at, timeErr := strconv.ParseInt(parts[4], 10, 64)
	if keyErr != nil || len(opKey) != 16 || hex.EncodeToString(opKey) != field[2:] ||
		amountErr != nil || amount <= 0 || amount > computeLuaMaxExactInteger ||
		timeErr != nil || at <= 0 || at > computeLuaMaxExactInteger {
		return nil, fmt.Errorf("%w: invalid interval key, amount or time", ErrComputeRebuildHeld)
	}
	evidence := &computeRebuildIntervalEvidence{opKey: operator.Id(opKey), pending: pending, value: value}
	grid := settings.EnclaveInterval.Milliseconds()
	if pending {
		if grid <= 0 || at%grid != 0 {
			return nil, fmt.Errorf("%w: pending interval is off its grid", ErrComputeRebuildHeld)
		}
		evidence.start = time.UnixMilli(at).UTC()
	}
	if receipt == "" {
		return evidence, nil
	}
	state, start, _ := strings.Cut(receipt, "|")
	ms, err := strconv.ParseInt(start, 10, 64)
	if grid <= 0 || err != nil || ms <= 0 || ms > computeLuaMaxExactInteger || ms%grid != 0 || (pending && ms != at) {
		return nil, fmt.Errorf("%w: invalid terminal interval receipt", ErrComputeRebuildHeld)
	}
	evidence.start = time.UnixMilli(ms).UTC()
	switch state {
	case "b":
		evidence.terminal = ComputeOpStateApplied
	case "v":
		evidence.terminal = ComputeOpStateVoid
	default:
		return nil, fmt.Errorf("%w: unknown terminal interval receipt", ErrComputeRebuildHeld)
	}
	return evidence, nil
}

// Confirms which witnessed intervals lack a durable claim. Intact in-window pending evidence stays reserved.
// Missing, legacy, and aged pending evidence require an exact durable claim before publication.
func ComputeRebuildPendingIntervalsInTx(env operator.Env, ctx context.Context, tx operator.DbTx, settings *ComputeLedgerSettings,
	generation *ComputeProjectionRebuildGeneration, operations []*ComputeOp, now time.Time) error {
	if generation == nil || generation.mark == "" {
		return ErrComputeRebuildHeld
	}
	generation.checked = false
	if len(generation.intervals) == 0 {
		generation.checked = true
		return nil
	}
	if settings.RecoverBatchRowCount <= 0 {
		return fmt.Errorf("%w: interval claim batch size", ErrComputeRebuildHeld)
	}
	byKey := make(map[operator.Id]*ComputeOp, len(operations))
	for _, op := range operations {
		byKey[op.OpKey] = op
	}
	keep := map[operator.Id]bool{}
	for batch := range slices.Chunk(generation.intervals, settings.RecoverBatchRowCount) {
		var keys []operator.Id
		for _, interval := range batch {
			if byKey[interval.opKey] == nil {
				keys = append(keys, interval.opKey)
			}
		}
		if len(keys) != 0 {
			// Read by the global operation primary key, then check attribution. Filtering the query by a
			// claimed network or start would make a conflicting operation look absent.
			claims, err := computeOpQuery(ctx, tx, `SELECT `+computeOpColumns+` FROM compute_op WHERE op_key = ANY($1::uuid[])`,
				computeIdTexts(keys))
			if err != nil {
				return err
			}
			for _, claim := range claims {
				if claim.State == ComputeOpStateOpen || claim.State == ComputeOpStateSettled {
					return fmt.Errorf("%w: a live interval was missing from the SQL snapshot", ErrComputeRebuildHeld)
				}
				byKey[claim.OpKey] = claim
			}
		}
		var check []computeRebuildIntervalEvidence
		for _, interval := range batch {
			op := byKey[interval.opKey]
			if op == nil {
				if !interval.pending && !interval.terminal.Valid() {
					return fmt.Errorf("%w: a confirmed enclave interval has no operation claim", ErrComputeRebuildHeld)
				}
				check = append(check, interval)
				continue
			}
			grid := settings.EnclaveInterval.Milliseconds()
			if op.NetworkId != generation.networkId || op.Kind != ComputeChargeKindEnclaveRun || !op.State.Valid() ||
				grid <= 0 || op.StartTime.UnixMilli() <= 0 || op.StartTime.UnixMilli()%grid != 0 ||
				op.StartTime.Nanosecond()%int(time.Millisecond) != 0 || (!interval.start.IsZero() && !op.StartTime.Equal(interval.start)) ||
				(op.Outcome != nil && op.Outcome.AmountNanoUsd < 0) || (interval.terminal.Valid() && interval.terminal != op.State) {
				return fmt.Errorf("%w: a durable operation differs from its interval hold", ErrComputeRebuildHeld)
			}
			if interval.terminal.Valid() {
				check = append(check, interval)
			}
		}
		booked, err := computeRebuildBookedIntervals(ctx, tx, generation.networkId, check)
		if err != nil {
			return err
		}
		for _, interval := range check {
			hasCharge := booked[interval.opKey]
			pastRetention := settings.ChargeRetention > 0 && interval.start.Before(now.Add(-settings.ChargeRetention))
			if interval.terminal.Valid() {
				if interval.terminal == ComputeOpStateVoid && hasCharge {
					return fmt.Errorf("%w: a canceled interval has a booked charge", ErrComputeRebuildHeld)
				}
				if !hasCharge && byKey[interval.opKey] == nil && !pastRetention {
					return fmt.Errorf("%w: a terminal receipt lacks retained SQL evidence", ErrComputeRebuildHeld)
				}
				continue
			}
			if hasCharge {
				continue
			}
			if !interval.present {
				return fmt.Errorf("%w: missing pending interval lacks a durable claim", ErrComputeRebuildHeld)
			}
			if settings.ChargeRetention <= 0 || pastRetention {
				return fmt.Errorf("%w: an aged pending interval lacks a terminal claim", ErrComputeRebuildHeld)
			}
			keep[interval.opKey] = true
		}
	}
	generation.keep = keep
	generation.checked = true
	return nil
}

func computeRebuildGuardArgs(snapshot *ComputeProjectionSnapshot) ([]string, error) {
	generation := snapshot.RebuildGeneration
	if generation == nil {
		return []string{"", "0"}, nil
	}
	if !generation.checked || generation.networkId != snapshot.NetworkId {
		return nil, ErrComputeRebuildHeld
	}
	for _, hold := range snapshot.Holds {
		if generation.keep[hold.OpKey] {
			return nil, ErrComputeRebuildHeld
		}
	}
	for _, charge := range snapshot.Charges {
		if generation.keep[charge.OpKey] {
			return nil, ErrComputeRebuildHeld
		}
	}
	args := []string{generation.mark}
	for _, interval := range generation.intervals {
		keep := "0"
		if generation.keep[interval.opKey] {
			keep = "1"
		}
		value := ""
		if interval.present {
			value = interval.value
		}
		args = append(args, hex.EncodeToString(interval.opKey[:]), value, keep)
	}
	return append(args, strconv.Itoa(len(generation.intervals))), nil
}

func computeRebuildBookedIntervals(ctx context.Context, tx operator.DbTx, networkId operator.Id, intervals []computeRebuildIntervalEvidence) (map[operator.Id]bool, error) {
	if len(intervals) == 0 {
		return nil, nil
	}
	keys := make([]operator.Id, 0, len(intervals))
	starts := make([]string, 0, len(intervals))
	for _, interval := range intervals {
		keys = append(keys, interval.opKey)
		starts = append(starts, interval.start.Format(time.RFC3339Nano))
	}
	rows, err := tx.Query(ctx, `
		SELECT charge.charge_id, charge.network_id, charge.kind, charge.amount_nano_usd
		FROM unnest($1::uuid[], $2::timestamptz[]) AS requested(op_key, start_time)
		JOIN compute_charge AS charge ON charge.charge_id = requested.op_key AND charge.start_time = requested.start_time
	`, computeIdTexts(keys), starts)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	booked := make(map[operator.Id]bool, len(intervals))
	for rows.Next() {
		var opKey, chargeNetworkId operator.Id
		var kind int16
		var amount int64
		if err := rows.Scan(&opKey, &chargeNetworkId, &kind, &amount); err != nil {
			return nil, err
		}
		if chargeNetworkId != networkId || ComputeChargeKind(kind) != ComputeChargeKindEnclaveRun || amount < 0 {
			return nil, fmt.Errorf("%w: a booked charge differs from its interval witness", ErrComputeRebuildHeld)
		}
		booked[opKey] = true
	}
	return booked, rows.Err()
}
