// Direct-call questions belong to the network and provider. The operation row owns
// settlement exactly once. Every answer and every new overrun locks the same question.
package model

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// Additions after the existing ledger migrations, so old writers can finish unchanged.
func computeOverrunMigrations() []*operator.Migration {
	return []*operator.Migration{
		{Id: "compute_charge_declared", Sql: `ALTER TABLE compute_charge ADD COLUMN declared_id text`},
		{Id: "compute_overrun_question", Sql: `
   CREATE TABLE compute_overrun_question (
    network_id uuid NOT NULL,
    provider smallint NOT NULL,
    first_time timestamptz,
    latest_time timestamptz,
    window_start timestamptz,
    overrun_count bigint NOT NULL DEFAULT 0,
    overrun_nano_usd bigint NOT NULL DEFAULT 0,
    since_answer bigint NOT NULL DEFAULT 0,
    paused boolean NOT NULL DEFAULT false,
    answer text NOT NULL DEFAULT '' CHECK (answer IN ('','keep','stop','resume')),
    answer_time timestamptz,
    sidecar_id uuid,
    revision bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (network_id, provider)
   )
  `},
		{Id: "compute_op_binding", Sql: `ALTER TABLE compute_op ADD COLUMN binding_budget text`},
		{Id: "compute_charge_binding", Sql: `ALTER TABLE compute_charge ADD COLUMN binding_budget text`},
	}
}

// The line that limited a reservation, in a fixed vocabulary (QD-1979).
// A policy-specific name never leaves the live counters.
func (self *ComputeBudgetLine) BindingBudget() *string {
	if self == nil || (self.Period != ComputeBudgetPeriodDay && self.Period != ComputeBudgetPeriodMonth) {
		return nil
	}
	name := self.Budget
	switch name {
	case ComputeBudgetAgent, ComputeBudgetDevice, ComputeBudgetCeiling, ComputeBudgetTagged:
	default:
		name = "policy"
	}
	binding := name + "_" + self.Period.String()
	return &binding
}

// Network closure holds the same account row for update. A call already
// authorized may settle late, without resurrecting its question.
func computeOverrunClosed(ctx context.Context, tx operator.DbTx, networkId operator.Id) (bool, error) {
	accounts, err := computeAccountQuery(ctx, tx, `SELECT `+computeAccountColumns+` FROM compute_account WHERE network_id=$1 FOR SHARE`, networkId)
	if err != nil {
		return false, err
	}
	return len(accounts) > 0 && accounts[0].State == ComputeAccountStateClosed, nil
}

// Delete provider choices on closure as well as final network deletion.
func ComputeOverrunDeleteInTx(ctx context.Context, tx operator.DbTx, networkId operator.Id) error {
	_, err := tx.Exec(ctx, `DELETE FROM compute_overrun_question WHERE network_id=$1`, networkId)
	return err
}

// A decision applied to an old revision, or an action unavailable in the current state.
var ErrComputeOverrunConflict = errors.New("compute: refresh the provider decision")

// One durable question. The answer records the last choice, including a resume,
// until the next unanswered overrun. Counts and sums are for the life of the row.
type ComputeOverrunQuestion struct {
	Provider       int16
	FirstTime      *time.Time
	LatestTime     *time.Time
	WindowStart    *time.Time
	OverrunCount   int64
	OverrunNanoUsd int64
	SinceAnswer    int64
	Paused         bool
	Answer         string
	AnswerTime     *time.Time
	SidecarId      *operator.Id
	Revision       int64
}

// Whether an overrun still needs a decision.
func (self *ComputeOverrunQuestion) Open() bool {
	return self.Answer == "" && self.OverrunCount > 0
}

// The lock serializes simultaneous first calls and decisions. One conflict waits
// for the winner before reading that winner's latest committed version.
func computeOverrunLock(ctx context.Context, tx operator.DbTx, networkId operator.Id, provider int16) (*ComputeOverrunQuestion, error) {
	if _, err := tx.Exec(ctx, `INSERT INTO compute_overrun_question (network_id, provider) VALUES ($1,$2) ON CONFLICT DO NOTHING`, networkId, provider); err != nil {
		return nil, err
	}
	questions, err := computeOverrunRead(ctx, tx, ` WHERE network_id=$1 AND provider=$2 FOR UPDATE`, networkId, provider)
	if err != nil {
		return nil, err
	}
	if len(questions) != 1 {
		return nil, ErrComputeOverrunConflict
	}
	return questions[0], nil
}

// Reads the same fields for admission display and for locked changes.
func computeOverrunRead(ctx context.Context, tx operator.DbTx, suffix string, args ...any) ([]*ComputeOverrunQuestion, error) {
	rows, err := tx.Query(ctx, `SELECT provider, first_time, latest_time, window_start, overrun_count, overrun_nano_usd, since_answer, paused, answer, answer_time, sidecar_id, revision FROM compute_overrun_question`+suffix, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var questions []*ComputeOverrunQuestion
	for rows.Next() {
		q := &ComputeOverrunQuestion{}
		if err := rows.Scan(&q.Provider, &q.FirstTime, &q.LatestTime, &q.WindowStart, &q.OverrunCount, &q.OverrunNanoUsd, &q.SinceAnswer, &q.Paused, &q.Answer, &q.AnswerTime, &q.SidecarId, &q.Revision); err != nil {
			return nil, err
		}
		questions = append(questions, q)
	}
	return questions, rows.Err()
}

// The provider states for one network. The handler filters the fields per role.
func ComputeOverrunsInTx(ctx context.Context, tx operator.DbTx, networkId operator.Id) ([]*ComputeOverrunQuestion, error) {
	return computeOverrunRead(ctx, tx, ` WHERE network_id=$1 ORDER BY provider`, networkId)
}

// Persists a locked question. A revision identifies one actionable state, so
// later charges under a kept answer never invalidate an answer retry.
func (self *ComputeOverrunQuestion) save(ctx context.Context, tx operator.DbTx, networkId operator.Id) error {
	result, err := tx.Exec(ctx, `
  UPDATE compute_overrun_question SET first_time=$3, latest_time=$4, window_start=$5,
   overrun_count=$6, overrun_nano_usd=$7, since_answer=$8, paused=$9,
   answer=$10, answer_time=$11, sidecar_id=$12, revision=$13
  WHERE network_id=$1 AND provider=$2`,
		networkId, self.Provider, self.FirstTime, self.LatestTime, self.WindowStart, self.OverrunCount,
		self.OverrunNanoUsd, self.SinceAnswer, self.Paused, self.Answer, self.AnswerTime, self.SidecarId, self.Revision)
	if err != nil {
		return err
	}
	if result.RowsAffected != 1 {
		return ErrComputeOverrunConflict
	}
	return nil
}

// What changed in this settlement only. Replayed settlements raise no hint or metric.
type ComputeOverrunChange struct {
	Revision int64
	Notify   bool
	Paused   bool
}

// Applies an overrun even if the provider was stopped after the call started.
// Minute-grained timestamps can arrive out of order from simultaneous settlements.
func (self *ComputeOverrunQuestion) add(now time.Time, overrun int64, window time.Duration) ComputeOverrunChange {
	change := ComputeOverrunChange{}
	if self.FirstTime == nil || now.Before(*self.FirstTime) {
		self.FirstTime = &now
	}
	latest := self.LatestTime
	if latest == nil || latest.Before(now) {
		self.LatestTime = &now
	}
	self.OverrunCount++
	self.OverrunNanoUsd += overrun
	self.SinceAnswer++
	switch self.Answer {
	case "keep":
		change.Notify = self.SinceAnswer == 1 || latest == nil || ComputeUtcDay(now).After(ComputeUtcDay(*latest))
	case "stop":
		// An already authorized call still settles without re-opening a stopped provider.
	default:
		change.Notify = true
		if self.Answer == "resume" || self.WindowStart == nil {
			self.Answer = ""
			self.AnswerTime = nil
			self.SidecarId = nil
			self.WindowStart = &now
			self.Revision++
		} else if !self.Paused {
			if now.After(self.WindowStart.Add(window)) {
				self.WindowStart = &now
			} else if !now.Before(self.WindowStart.Add(-window)) {
				self.Paused = true
				self.Revision++
				change.Paused = true
			}
		}
	}
	change.Revision = self.Revision
	return change
}

// The device's decision refers to the version the user saw.
type ComputeOverrunDecision struct {
	NetworkId operator.Id
	SidecarId operator.Id
	Provider  int16
	Answer    string
	Revision  int64
}

// An identical retry reuses the original answer. A late retry cannot undo a newer choice.
func (self *ComputeOverrunQuestion) decide(decision *ComputeOverrunDecision, now time.Time) (bool, error) {
	if decision.Revision != self.Revision {
		if decision.Revision == self.Revision-1 && self.Answer == decision.Answer && self.SidecarId != nil && *self.SidecarId == decision.SidecarId {
			return false, nil
		}
		return false, ErrComputeOverrunConflict
	}
	switch decision.Answer {
	case "keep":
		if !self.Open() {
			return false, ErrComputeOverrunConflict
		}
	case "stop":
		if self.Answer == "stop" {
			return false, ErrComputeOverrunConflict
		}
	case "resume":
		if self.Answer != "stop" {
			return false, ErrComputeOverrunConflict
		}
	default:
		return false, ErrComputeOverrunConflict
	}
	self.Answer = decision.Answer
	sidecarId := decision.SidecarId
	self.SidecarId = &sidecarId
	self.AnswerTime = &now
	self.Paused = false
	self.SinceAnswer = 0
	self.WindowStart = nil
	self.Revision++
	return true, nil
}

// The answer and its revision commit together. No answer changes a charge.
func ComputeAnswerOverrun(env operator.Env, ctx context.Context, decision *ComputeOverrunDecision) (bool, error) {
	if decision == nil || decision.NetworkId == (operator.Id{}) || decision.SidecarId == (operator.Id{}) || decision.Provider <= 0 || decision.Revision < 0 {
		return false, ErrComputeOverrunConflict
	}
	db, err := env.Db()
	if err != nil {
		return false, err
	}
	clock, err := env.Clock()
	if err != nil {
		return false, err
	}
	changed := false
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		closed, err := computeOverrunClosed(ctx, tx, decision.NetworkId)
		if err != nil {
			return err
		}
		if closed {
			return ErrComputeOverrunConflict
		}
		q, err := computeOverrunLock(ctx, tx, decision.NetworkId, decision.Provider)
		if err != nil {
			return err
		}
		changed, err = q.decide(decision, clock.Now().UTC())
		if err != nil || !changed {
			return err
		}
		return q.save(ctx, tx, decision.NetworkId)
	}, operator.DbIsolationReadCommitted)
	return changed && err == nil, err
}

// A provider-specific pause survives cache loss. Admission reads the row directly
// so a late projection update cannot re-enable the provider or strand a resume.
func ComputeDirectRefused(env operator.Env, ctx context.Context, networkId operator.Id, provider int16) (bool, error) {
	if provider <= 0 {
		return false, fmt.Errorf("%w: no provider", ErrComputeDirectMismatchArgs)
	}
	db, err := env.Db()
	if err != nil {
		return false, err
	}
	refused := false
	err = db.Db(ctx, func(conn operator.DbConn) error {
		rows, err := conn.Query(ctx, `SELECT EXISTS (SELECT 1 FROM compute_overrun_question WHERE network_id=$1 AND provider=$2 AND paused)`, networkId, provider)
		if err != nil {
			return err
		}
		defer rows.Close()
		if !rows.Next() {
			if rows.Err() != nil {
				return rows.Err()
			}
			return ErrComputeOverrunConflict
		}
		return rows.Scan(&refused)
	}, operator.DbReadWrite)
	return refused, err
}

// Revision and pause flag share a single hash field pair. A delayed
// notification cannot reverse a newer decision. A deleted or cold projection
// stays absent until a rebuild writes its version.
var computeOverrunProjectScript = &operator.RedisScript{
	Name: "compute-overrun-project",
	Source: `
if redis.call('HEXISTS',KEYS[1],'version') == 0 then
 return {'absent'}
end
local field = 'overrun_revision:' .. ARGV[1]
local old = redis.call('HGET',KEYS[1],field)
if old and (#old > #ARGV[2] or (#old == #ARGV[2] and old > ARGV[2])) then
 return {'stale'}
end
redis.call('HSET',KEYS[1],field,ARGV[2])
local pause = 'provider_paused:' .. ARGV[1]
if ARGV[3] == 'true' then
 redis.call('HSET',KEYS[1],pause,'1')
else
 redis.call('HDEL',KEYS[1],pause)
end
return {'saved'}
`,
}

// Redis is only a projection. The broker always checks the durable row
// before authorizing a direct call, including on a cold or lagging cache.
func ComputeOverrunProject(env operator.Env, ctx context.Context, networkId operator.Id, provider int16, revision int64, paused bool) error {
	redis, err := computeProjectionRedis(env)
	if err != nil {
		return err
	}
	args := []string{strconv.Itoa(int(provider)), strconv.FormatInt(revision, 10), strconv.FormatBool(paused)}
	reply, err := redis.RunScript(ctx, computeOverrunProjectScript, []string{ComputeProjectionKey(networkId)}, args)
	if err != nil {
		return err
	}
	values, err := computeReplyStrings(reply)
	if err != nil {
		return err
	}
	if len(values) != 1 || (values[0] != "saved" && values[0] != "absent" && values[0] != "stale") {
		return ErrComputeProjectionReply
	}
	return nil
}

// Fixed direct-inference provider codes (§4.6). Unknown providers cannot name
// a metric label, create a decision from a request or become a policy entry.
func ComputeDirectProviderSlug(provider int16) (string, bool) {
	switch provider {
	case 2:
		return "engy", true
	case 3:
		return "saygm", true
	}
	return "", false
}

// New registrations must also have a direct adapter. The tee-only route stays separate.
func ComputeDirectProviderCode(slug string) (int16, bool) {
	for _, provider := range []int16{2, 3} {
		if name, _ := ComputeDirectProviderSlug(provider); name == slug {
			return provider, true
		}
	}
	return 0, false
}

// A visible call. A pending operation and its booked row have the same charge id.
type ComputeOverrunItem struct {
	ChargeId operator.Id  `json:"charge_id"`
	AgentId  *operator.Id `json:"agent_id,omitempty"`
	// Whose agent it is, for a viewer who may not read the agent's card.
	MemberId       *operator.Id `json:"member_id,omitempty"`
	Provider       int16        `json:"provider"`
	CatalogId      string       `json:"catalog_id"`
	DeclaredId     string       `json:"declared_id,omitempty"`
	BindingBudget  string       `json:"binding_budget,omitempty"`
	AmountNanoUsd  int64        `json:"amount_nano_usd"`
	OverrunNanoUsd int64        `json:"overrun_nano_usd"`
	SettleTimeMs   int64        `json:"settle_time_ms"`
}

// A network snapshot or a single member's calls. Community has no broker
// membership projection, so only the calling sidecar's own amounts are visible.
type ComputeOverrunFilter struct {
	NetworkId   operator.Id
	MemberId    *operator.Id
	SidecarId   *operator.Id
	Since       time.Time
	WindowStart time.Time
	Limit       int
	Before      *ComputeChargesCursor
}

// Reads both sides of the booking handoff in the same snapshot. An operation
// becoming applied cannot disappear between reads or appear twice.
func ComputeOverrunItemsInTx(ctx context.Context, tx operator.DbTx, filter *ComputeOverrunFilter) ([]*ComputeOverrunItem, map[int16]int64, map[int16]int64, error) {
	var beforeTime *time.Time
	var beforeId *operator.Id
	if filter.Before != nil {
		beforeTime = &filter.Before.StartTime
		beforeId = &filter.Before.ChargeId
	}
	rows, err := tx.Query(ctx, `
 WITH calls AS (
   SELECT charge_id,agent_id,member_id,provider,catalog_id,declared_id,binding_budget,amount_nano_usd,overrun_nano_usd,settle_time
     FROM compute_charge
    WHERE network_id=$1 AND kind=$2 AND overrun_nano_usd>0 AND start_time >= $3
     AND ($4::uuid IS NULL OR member_id=$4) AND ($5::uuid IS NULL OR sidecar_id=$5)
   UNION ALL
   SELECT op_key,agent_id,member_id,provider,coalesce(outcome->>'served_id',catalog_id),
          CASE WHEN outcome ? 'served_id' THEN catalog_id END,binding_budget,
          (outcome->>'amount_nano_usd')::bigint,(outcome->>'amount_nano_usd')::bigint-reserve_nano_usd,
          (outcome->>'settle_time')::timestamptz
     FROM compute_op
    WHERE network_id=$1 AND kind=$2 AND state=$6 AND costliest_nano_usd IS NOT NULL AND start_time >= $3
     AND (outcome->>'amount_nano_usd')::bigint > reserve_nano_usd
     AND ($4::uuid IS NULL OR member_id=$4) AND ($5::uuid IS NULL OR sidecar_id=$5)
 ), page AS (
   SELECT * FROM calls WHERE $7::timestamptz IS NULL OR (settle_time,charge_id)<($7,$8::uuid)
    ORDER BY settle_time DESC,charge_id DESC LIMIT $9
 ), totals AS (
   SELECT provider,count(*) AS call_count,sum(overrun_nano_usd)::bigint AS amount
   FROM calls WHERE settle_time>=$10 GROUP BY provider
 )
 SELECT p.charge_id,p.agent_id,p.member_id,coalesce(p.provider,t.provider),p.catalog_id,p.declared_id,p.binding_budget,
   p.amount_nano_usd,p.overrun_nano_usd,p.settle_time,t.call_count,t.amount
 FROM page p FULL JOIN totals t USING(provider)
 ORDER BY p.settle_time DESC NULLS LAST,p.charge_id DESC
 `, filter.NetworkId, int16(ComputeChargeKindInference), filter.Since, filter.MemberId, filter.SidecarId,
		int16(ComputeOpStateSettled), beforeTime, beforeId, filter.Limit+1, filter.WindowStart)
	if err != nil {
		return nil, nil, nil, err
	}
	defer rows.Close()
	counts := map[int16]int64{}
	sums := map[int16]int64{}
	items := []*ComputeOverrunItem{}
	for rows.Next() {
		var chargeId, agentId, memberId *operator.Id
		var provider int16
		var catalogId, declaredId, bindingBudget *string
		var amount, overrun, count, sum *int64
		var settled *time.Time
		if err := rows.Scan(&chargeId, &agentId, &memberId, &provider, &catalogId, &declaredId, &bindingBudget, &amount, &overrun, &settled, &count, &sum); err != nil {
			return nil, nil, nil, err
		}
		if count != nil && sum != nil {
			counts[provider] = *count
			sums[provider] = *sum
		}
		if chargeId == nil {
			continue
		}
		if amount == nil || overrun == nil || settled == nil || catalogId == nil {
			return nil, nil, nil, ErrComputeOpArgs
		}
		item := &ComputeOverrunItem{ChargeId: *chargeId, AgentId: agentId, MemberId: memberId, Provider: provider, CatalogId: *catalogId, AmountNanoUsd: *amount, OverrunNanoUsd: *overrun, SettleTimeMs: settled.UnixMilli()}
		if bindingBudget != nil {
			item.BindingBudget = *bindingBudget
		}
		if declaredId != nil {
			item.DeclaredId = *declaredId
		}
		items = append(items, item)
	}
	return items, counts, sums, rows.Err()
}
