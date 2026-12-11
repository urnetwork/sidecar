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
	opKey   operator.Id
	start   time.Time
	pending bool
	value   string
}

var computeProjectionBeginRebuildScript = &operator.RedisScript{
	Name: "compute-projection-begin-rebuild",
	Source: computeHoldPrelude + `
local mark = redis.call('HGET', KEYS[1], 'rebuild')
if (cmp_present() and not mark) or (mark and mark ~= '1' and string.sub(mark, 1, 2) ~= 'r:') then
	return {'held'}
end
redis.call('HSET', KEYS[1], 'rebuild', ARGV[1])
local reply = {'marked'}
local confirmed_prefix = 'c|' .. ARGV[2] .. '|'
local fields = redis.call('HGETALL', KEYS[1])
for i = 1, #fields, 2 do
	local field, value = fields[i], fields[i + 1]
	if string.sub(field, 1, 2) == 'h:' and (value == 'p' or string.sub(value, 1, 2) == 'p|'
		or string.sub(value, 1, #confirmed_prefix) == confirmed_prefix) then
		table.insert(reply, field)
		table.insert(reply, value)
	end
end
return reply
`,
}

// Takes rebuild ownership before reading SQL. A new owner displaces any unacknowledged predecessor. The caller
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
		[]string{generation.mark, strconv.Itoa(int(ComputeChargeKindEnclaveRun))})
	if err != nil {
		return nil, err
	}
	values, err := computeReplyStrings(reply)
	if err != nil {
		return nil, err
	}
	if len(values) == 0 || len(values)%2 != 1 || values[0] != "marked" {
		return nil, ErrComputeRebuildHeld
	}
	for at := 1; at < len(values); at += 2 {
		evidence, err := computeRebuildIntervalField(settings, values[at], values[at+1])
		if err != nil {
			return nil, err
		}
		generation.intervals = append(generation.intervals, *evidence)
	}
	slices.SortFunc(generation.intervals, func(a, b computeRebuildIntervalEvidence) int {
		return a.opKey.Cmp(b.opKey)
	})
	return generation, nil
}

func computeRebuildIntervalField(settings *ComputeLedgerSettings, field, value string) (*computeRebuildIntervalEvidence, error) {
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
	if keyErr != nil || len(opKey) != 16 || amountErr != nil || amount <= 0 || amount > computeLuaMaxExactInteger ||
		timeErr != nil || at <= 0 || at > computeLuaMaxExactInteger {
		return nil, fmt.Errorf("%w: invalid interval key, amount or time", ErrComputeRebuildHeld)
	}
	evidence := &computeRebuildIntervalEvidence{opKey: operator.Id(opKey), pending: pending, value: value}
	if pending {
		grid := settings.EnclaveInterval.Milliseconds()
		if grid <= 0 || at%grid != 0 {
			return nil, fmt.Errorf("%w: pending interval is off its grid", ErrComputeRebuildHeld)
		}
		evidence.start = time.UnixMilli(at).UTC()
	}
	return evidence, nil
}

// Confirms which captured intervals lack a durable claim. In-window pending evidence stays reserved. Unresolved
// legacy holds and aged pending evidence stay held until an exact lifecycle or terminal claim can adjudicate them.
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
				if !interval.pending {
					return fmt.Errorf("%w: a confirmed enclave interval has no operation claim", ErrComputeRebuildHeld)
				}
				check = append(check, interval)
				continue
			}
			grid := settings.EnclaveInterval.Milliseconds()
			if op.NetworkId != generation.networkId || op.Kind != ComputeChargeKindEnclaveRun || !op.State.Valid() ||
				grid <= 0 || op.StartTime.UnixMilli() <= 0 || op.StartTime.UnixMilli()%grid != 0 ||
				(interval.pending && !op.StartTime.Equal(interval.start)) {
				return fmt.Errorf("%w: a durable operation differs from its interval hold", ErrComputeRebuildHeld)
			}
		}
		booked, err := computeRebuildBookedIntervals(ctx, tx, generation.networkId, check)
		if err != nil {
			return err
		}
		for _, interval := range check {
			if booked[interval.opKey] {
				continue
			}
			if settings.ChargeRetention <= 0 || interval.start.Before(now.Add(-settings.ChargeRetention)) {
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
		args = append(args, hex.EncodeToString(interval.opKey[:]), interval.value, keep)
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
		SELECT charge.charge_id, charge.network_id, charge.kind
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
		if err := rows.Scan(&opKey, &chargeNetworkId, &kind); err != nil {
			return nil, err
		}
		if chargeNetworkId != networkId || ComputeChargeKind(kind) != ComputeChargeKindEnclaveRun {
			return nil, fmt.Errorf("%w: a booked charge differs from its pending interval", ErrComputeRebuildHeld)
		}
		booked[opKey] = true
	}
	return booked, rows.Err()
}
