// Ask your admin (§48.15, QD-1956). One expiring field per member
// and action kind in the network's compute slot. This survives the
// requesting app closing, even when no administrator received its hint.
package model

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"time"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar"
)

// The inbox's retention limit, independent of billing periods.
type ComputeRequestSettings struct {
	Lifetime time.Duration
}

// Keep requests for seven days at most.
func DefaultComputeRequestSettings() *ComputeRequestSettings {
	return &ComputeRequestSettings{Lifetime: 7 * 24 * time.Hour}
}

// The member and action form the field. Repetition replaces it and renews
// only its own expiration. A refresh removes already covered suggestions
// atomically with the read so it cannot delete a newer request.
var computeRequestScript = &operator.RedisScript{
	Name: "compute-plan-request",
	Source: `
if #ARGV == 3 then
    redis.call('HSET', KEYS[1], ARGV[1], ARGV[2])
    redis.call('HPEXPIRE', KEYS[1], ARGV[3], 'FIELDS', 1, ARGV[1])
    return {}
end
local levels = { mini = 1, pro = 2, ultra = 3 }
local rows = redis.call('HGETALL', KEYS[1])
local visible = {}
for i = 1, #rows, 2 do
    local row = cjson.decode(rows[i + 1])
    local level = levels[row.plan]
    if row.requested_ms <= tonumber(ARGV[1]) or (level and level <= tonumber(ARGV[2])) then
        redis.call('HDEL', KEYS[1], rows[i])
    else
        table.insert(visible, rows[i + 1])
    end
end
return visible
`,
}

// The server derives both the member and the plan. A caller can supply
// only one of the fixed action identifiers.
func ComputeRequestPlan(env operator.Env, ctx context.Context, networkId operator.Id, memberId operator.Id, action string, current string) error {
	plan := sidecar.ComputeSuggestedPlan(action, current)
	if plan == "" || memberId == (operator.Id{}) || networkId == (operator.Id{}) {
		return errors.New("invalid compute plan request")
	}
	clock, err := env.Clock()
	if err != nil {
		return err
	}
	redis, err := env.Redis()
	if err != nil {
		return err
	}
	row := &sidecar.ComputePlanRequest{MemberId: memberId.String(), Action: action, Plan: plan, RequestedMs: clock.Now().UnixMilli()}
	data, err := json.Marshal(row)
	if err != nil {
		return err
	}
	_, err = redis.RunScript(ctx, computeRequestScript, []string{ComputeProjectionKey(networkId) + ":requests"}, []string{row.MemberId + ":" + action, string(data), computeMillis(DefaultComputeRequestSettings().Lifetime)})
	return err
}

// The visible requests from newest to oldest. The handler checks the
// administrator's current role before every read.
func ComputePlanRequests(env operator.Env, ctx context.Context, networkId operator.Id, level ComputeTierLevel) ([]*sidecar.ComputePlanRequest, error) {
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	redis, err := env.Redis()
	if err != nil {
		return nil, err
	}
	cutoff := clock.Now().Add(-DefaultComputeRequestSettings().Lifetime).UnixMilli()
	reply, err := redis.RunScript(ctx, computeRequestScript, []string{ComputeProjectionKey(networkId) + ":requests"}, []string{strconv.FormatInt(cutoff, 10), strconv.Itoa(int(level))})
	if err != nil {
		return nil, err
	}
	values, err := computeReplyStrings(reply)
	if err != nil {
		return nil, err
	}
	rows := []*sidecar.ComputePlanRequest{}
	for _, value := range values {
		row := &sidecar.ComputePlanRequest{}
		if err := json.Unmarshal([]byte(value), row); err != nil {
			return nil, err
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].RequestedMs != rows[j].RequestedMs {
			return rows[i].RequestedMs > rows[j].RequestedMs
		}
		if rows[i].MemberId != rows[j].MemberId {
			return rows[i].MemberId < rows[j].MemberId
		}
		return rows[i].Action < rows[j].Action
	})
	return rows, nil
}
