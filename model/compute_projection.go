// The {cmp_<network_id>} projection (DESIGN-COMPUTE §9.7, §14.4, D-BAL-13; BAL-M12-02): Redis's side of the compute
// balance, a cache of Postgres's ledger, rebuilt from it before a lost or failed-over shard admits again, and never
// the only record of a debt. Every key of a network shares its hash tag, declared here and nowhere else
// (computeservice's helpers name the same strings), so each call is one script on one slot:
//
//	{cmp_<network_id>}                 settled, the unsettled charges' sum, the open holds' sum, promo, the floor,
//	                                   the running enclaves' accrued time, the state, the account version as a
//	                                   decimal string, a rebuild mark and the web search clause's version accepted
//	                                   (compute_terms.go); each hold and each unsettled charge under its operation key
//	                                   (compute_projection_scripts.go has the fields)
//	{cmp_<network_id>}:u               the unconfirmed holds by the Redis TIME each was taken
//	{cmp_<network_id>}:b:<subject_id>  a subject's budget counters for the UTC day and month
//
// The calls, each acting once per operation key, a repeat answering its first outcome:
//
//	ComputeProjectionHold     a TEE call's, a direct call's or a search's hold and its budget reservations,
//	                          unconfirmed; held while the projection is absent or marked, or while open holds or
//	                          reservations stand in the way; balance or budget where the room is not there. Each branch
//	                          is a script of its own over computeHoldPrelude: the direct call's is
//	                          compute_hold_direct.go's (BAL-M12-21), with the exposure rule, the search's
//	                          compute_hold_search.go's (BAL-M13-02), and the interval's compute_hold_interval.go's
//	                          (BAL-M14-01), which takes no budget lines
//	ComputeProjectionConfirm  the hold confirmed once its operation row committed
//	ComputeProjectionSettle   the hold turned into an unsettled charge of the outcome's amount
//	ComputeProjectionVoid     the hold and its reservations released at no charge
//	ComputeProjectionDrop     a booked batch's unsettled charges dropped, settled taken from the committed account
//	                          when its version is newer
//	ComputeProjectionRebuild  the whole projection written from a snapshot, the mark cleared
//	ComputeProjectionRead     available for admission alone, and the balance the states and auto-renew read
//
// Budgets (§16.4): each hold names its ComputeBudgetLines, a subject, a budget, a period and a cap. The broker resolves
// them (computeservice's budget_lines.go): ComputeDefaultBudgetLines gives §16.5's defaults by sidecar and agent
// from settings, and a network whose policy names budgets the ledger cannot read is refused budget.
//
// Each function takes the Env first (owner decision 594) and reaches Redis only through it. Safe for concurrent use:
// the scripts are the serialization, one network's at a time.

package model

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// Lua holds numbers as doubles, exact up to here: every amount, cap and time a script takes stays at or below it.
const computeLuaMaxExactInteger int64 = 1<<53 - 1

var (
	// A call the projection cannot take: an amount out of range, a malformed line, a kind that is not written.
	ErrComputeProjectionArgs = errors.New("compute projection: arguments refused")
	// A hold path with no script or no explicit enclave interval mode.
	ErrComputeHoldPathUnbuilt = errors.New("compute projection: this hold path is not built")
	// A top-up came without its agent's budget for the day, which it is checked against.
	ErrComputeBudgetsUnread = errors.New("compute projection: no budget of the agent's day to check against")
	// A script's reply this package does not know: the Redis it reached runs other code.
	ErrComputeProjectionReply = errors.New("compute projection: an unknown reply")
)

// The network's projection: {cmp_<network_id>}.
func ComputeProjectionKey(networkId operator.Id) string {
	return "{cmp_" + hex.EncodeToString(networkId[:]) + "}"
}

// A subject's budget counters, in its network's slot: {cmp_<network_id>}:b:<subject_id>.
func ComputeBudgetKey(networkId operator.Id, subjectId operator.Id) string {
	return computeBudgetKeyOf(ComputeProjectionKey(networkId), subjectId)
}

// A subject's budget counters beside projectionKey, its network's projection: what a call's loop over its subjects
// builds from the projection's key made once before it, so the lint sees one tag on every pass.
func computeBudgetKeyOf(projectionKey string, subjectId operator.Id) string {
	return projectionKey + ":b:" + hex.EncodeToString(subjectId[:])
}

// The network's unconfirmed holds by the Redis TIME each was taken: {cmp_<network_id>}:u.
func computeUnconfirmedKey(networkId operator.Id) string {
	return ComputeProjectionKey(networkId) + ":u"
}

// How a hold is taken (§9.7): which script, and so which of the prelude's classes.
type ComputeHoldPath int

const (
	// A remote call through a provider's TEE: its model's worst case, down to zero.
	ComputeHoldPathTee ComputeHoldPath = 1
	// A direct call: the declared model's worst case and a budget reservation, under the exposure rule (BAL-M12-21).
	ComputeHoldPathDirect ComputeHoldPath = 2
	// One web search's price, past promotional credit (BAL-M13-02).
	ComputeHoldPathSearch ComputeHoldPath = 3
	// An enclave's next 10 minutes, down to minus the floor (BAL-M14-01).
	ComputeHoldPathInterval ComputeHoldPath = 4
)

// One budget a hold is checked and reserved against (§16.4): a subject's budget for a UTC day or month, capped at what
// its subjects may be charged in that period.
type ComputeBudgetLine struct {
	// The agent, the sidecar, the member or the network the budget binds.
	SubjectId operator.Id
	// Which of the subject's budgets: a short name of [a-z0-9_], at most the settings' ProjectionBudgetNameMaxByteCount,
	// so two budgets of one subject count apart,
	// as a device's ceiling across all its calls does beside its budget for calls naming no agent.
	Budget string
	// Day or month; a run's budget is the device's to keep, never the broker's.
	Period ComputeBudgetPeriod
	// What the subject may be charged in the period, in nano-USD.
	CapNanoUsd int64
}

// The default budgets' names (§16.5).
const (
	// An agent id's, or a tagged subject's own: $5 a day and $50 a month.
	ComputeBudgetAgent  = "agent"
	ComputeBudgetTagged = "tagged"
	// An untagged device's, for its calls naming no agent: $20 a day and $200 a month.
	ComputeBudgetDevice = "device"
	// An untagged device's ceiling across all its agents and calls: $50 a day (CO-41).
	ComputeBudgetCeiling = "ceiling"
)

// The names of the budgets only a policy caps (§16.4), the device's own (sidecar's ComputeBudgetName*).
const (
	// An untagged device's across all its calls: a policy's per subject, which stands in for the device's own budget
	// and its ceiling in its period.
	ComputeBudgetSubject = "subject"
	// A member's across their devices and their agents' enclaves.
	ComputeBudgetMember = "member"
	// The network's.
	ComputeBudgetNetwork = "network"
)

// The cap of a line that only counts, which no policy caps: the most a script's number holds exactly, some nine
// million dollars.
const ComputeBudgetUncappedNanoUsd = int64(computeLuaMaxExactInteger)

// Who a call is for, as the broker read it from the signed projection, for §16.5's default budgets.
type ComputeBudgetCaller struct {
	SidecarId operator.Id
	// The agent the call names, nil for none.
	AgentId *operator.Id
	// A tagged sidecar, an enclave among them.
	Tagged bool
}

// §16.5's budgets for caller, from settings, before the network's policy changes any: a call naming an agent counts to
// the agent's budget; an untagged device's call naming none to the device's own; every untagged device's call to its
// ceiling; a tagged sidecar's call to its own as a tagged subject.
func ComputeDefaultBudgetLines(settings *ComputeLedgerSettings, caller *ComputeBudgetCaller) ([]*ComputeBudgetLine, error) {
	lines := []*ComputeBudgetLine{}
	add := func(subjectId operator.Id, budget string, dayNanoUsd int64, monthNanoUsd int64) {
		lines = append(lines, &ComputeBudgetLine{SubjectId: subjectId, Budget: budget, Period: ComputeBudgetPeriodDay, CapNanoUsd: dayNanoUsd})
		if 0 <= monthNanoUsd {
			lines = append(lines, &ComputeBudgetLine{SubjectId: subjectId, Budget: budget, Period: ComputeBudgetPeriodMonth, CapNanoUsd: monthNanoUsd})
		}
	}
	if caller.AgentId != nil {
		add(*caller.AgentId, ComputeBudgetAgent, settings.DefaultAgentDayNanoUsd, settings.DefaultAgentMonthNanoUsd)
	}
	if caller.Tagged {
		add(caller.SidecarId, ComputeBudgetTagged, settings.DefaultAgentDayNanoUsd, settings.DefaultAgentMonthNanoUsd)
		return lines, nil
	}
	if caller.AgentId == nil {
		add(caller.SidecarId, ComputeBudgetDevice, settings.DefaultDeviceDayNanoUsd, settings.DefaultDeviceMonthNanoUsd)
	}
	// a day's ceiling, no month's
	add(caller.SidecarId, ComputeBudgetCeiling, settings.DefaultDeviceCeilingDayNanoUsd, -1)
	return lines, nil
}

// The budgets an operation may have counted to, where its row does not say whether its caller was tagged: a rebuild's
// and a late settlement's, never a hold's. An untagged device's operation always names its member, so one that names
// none was a tagged sidecar's. One that does name a member may also be an agents' enclave's, which counts to its
// sponsor (§9.4), so it counts to both classes' budgets: a counter under a name its sidecar's holds never ask for binds
// nothing, and leaving one out would hand its sidecar a fresh budget. Caps are not read here.
func ComputeDefaultCountedLines(settings *ComputeLedgerSettings, caller *ComputeBudgetCaller, memberId *operator.Id) ([]*ComputeBudgetLine, error) {
	counted := *caller
	counted.Tagged = true
	lines, err := ComputeDefaultBudgetLines(settings, &counted)
	if err != nil || memberId == nil {
		return lines, err
	}
	counted.Tagged = false
	untagged, err := ComputeDefaultBudgetLines(settings, &counted)
	if err != nil {
		return nil, err
	}
	for _, line := range untagged {
		if line.Budget != ComputeBudgetAgent {
			// the agent's own lines are the same for both classes, and are there already
			lines = append(lines, line)
		}
	}
	return lines, nil
}

// The lines only a policy caps, a day's and a month's each and uncapped here: the sidecar's own across its calls, nil
// for a tagged one, whose own is ComputeBudgetTagged's; the member's, nil where the call counts to none; and the
// network's. Every hold carries them, capped or not, so a budget a policy names in the middle of a month binds what was
// charged before it.
func ComputePolicyCountedLines(networkId operator.Id, sidecarId *operator.Id, memberId *operator.Id) []*ComputeBudgetLine {
	lines := []*ComputeBudgetLine{}
	add := func(subjectId operator.Id, budget string) {
		for _, period := range []ComputeBudgetPeriod{ComputeBudgetPeriodDay, ComputeBudgetPeriodMonth} {
			lines = append(lines, &ComputeBudgetLine{SubjectId: subjectId, Budget: budget, Period: period, CapNanoUsd: ComputeBudgetUncappedNanoUsd})
		}
	}
	if sidecarId != nil {
		add(*sidecarId, ComputeBudgetSubject)
	}
	if memberId != nil {
		add(*memberId, ComputeBudgetMember)
	}
	add(networkId, ComputeBudgetNetwork)
	return lines
}

// A budget's name's letters: lowercase letters, digits and _, so it sits in a counter's field between colons.
var computeBudgetNamePattern = regexp.MustCompile(`^[a-z0-9_]+$`)

// Whether name is a budget's name: its letters, and no longer than the settings' bound.
func computeBudgetNameValid(settings *ComputeLedgerSettings, name string) bool {
	return name != "" && len(name) <= settings.ProjectionBudgetNameMaxByteCount && computeBudgetNamePattern.MatchString(name)
}

// The period's letter in a script's line: d or m.
func (self ComputeBudgetPeriod) letter() (string, error) {
	switch self {
	case ComputeBudgetPeriodDay:
		return "d", nil
	case ComputeBudgetPeriodMonth:
		return "m", nil
	}
	return "", fmt.Errorf("%w: a budget's period is a day or a month at the broker, not %s", ErrComputeProjectionArgs, self)
}

// A counter's period field for the UTC day or month t falls in: d:YYYYMMDD or m:YYYYMM, as the scripts write them.
func ComputeBudgetPeriodField(period ComputeBudgetPeriod, t time.Time) (string, error) {
	switch period {
	case ComputeBudgetPeriodDay:
		return "d:" + t.UTC().Format("20060102"), nil
	case ComputeBudgetPeriodMonth:
		return "m:" + t.UTC().Format("200601"), nil
	}
	return "", fmt.Errorf("%w: a budget's period is a day or a month at the broker, not %s", ErrComputeProjectionArgs, period)
}

// Checks an amount a script takes: zero or more, and exact in Lua.
func computeProjectionAmount(what string, amount int64) error {
	if amount < 0 || computeLuaMaxExactInteger < amount {
		return fmt.Errorf("%w: %s %d is out of range", ErrComputeProjectionArgs, what, amount)
	}
	return nil
}

// subjectIds each once, in order: the subjects whose counters a call declares after the projection and the
// unconfirmed set. Each call builds its keys from these in a loop of its own, which sidecartest/crossslot's lint reads.
func computeSubjectsOnce(subjectIds []operator.Id) []operator.Id {
	once := []operator.Id{}
	for _, subjectId := range subjectIds {
		if !slices.Contains(once, subjectId) {
			once = append(once, subjectId)
		}
	}
	return once
}

// A line's ARGV, subject, budget, period letter and cap, checked.
func computeLineArgs(settings *ComputeLedgerSettings, line *ComputeBudgetLine) ([]string, error) {
	if !computeBudgetNameValid(settings, line.Budget) {
		return nil, fmt.Errorf("%w: the budget name %q", ErrComputeProjectionArgs, line.Budget)
	}
	letter, err := line.Period.letter()
	if err != nil {
		return nil, err
	}
	if err := computeProjectionAmount("a budget's cap", line.CapNanoUsd); err != nil {
		return nil, err
	}
	return []string{hex.EncodeToString(line.SubjectId[:]), line.Budget, letter, strconv.FormatInt(line.CapNanoUsd, 10)}, nil
}

// The lines' ARGV, their count first, and their subjects.
func computeLinesArgs(settings *ComputeLedgerSettings, lines []*ComputeBudgetLine) ([]string, []operator.Id, error) {
	if settings.ProjectionHoldMaxLineCount < len(lines) {
		return nil, nil, fmt.Errorf("%w: %d budget lines, past %d", ErrComputeProjectionArgs, len(lines), settings.ProjectionHoldMaxLineCount)
	}
	args := []string{strconv.Itoa(len(lines))}
	subjectIds := []operator.Id{}
	for _, line := range lines {
		lineArgs, err := computeLineArgs(settings, line)
		if err != nil {
			return nil, nil, err
		}
		args = append(args, lineArgs...)
		subjectIds = append(subjectIds, line.SubjectId)
	}
	return args, subjectIds, nil
}

// A duration in whole milliseconds, at least one, as a script's ttl or age takes it.
func computeMillis(duration time.Duration) string {
	return strconv.FormatInt(max(1, duration.Milliseconds()), 10)
}

// The env's Redis, which a ledger call needs.
func computeProjectionRedis(env operator.Env) (operator.Redis, error) {
	return env.Redis()
}

// The reply's strings, in order: an array of bulk strings or integers, nil elements read as "".
func computeReplyStrings(reply *operator.RedisReply) ([]string, error) {
	if reply == nil || reply.Kind != operator.RedisReplyArray {
		return nil, fmt.Errorf("%w: not an array", ErrComputeProjectionReply)
	}
	values := []string{}
	for _, element := range reply.Replies {
		switch {
		case element == nil || element.Kind == operator.RedisReplyNil:
			values = append(values, "")
		case element.Kind == operator.RedisReplyBulk:
			values = append(values, string(element.Bulk))
		case element.Kind == operator.RedisReplyInteger:
			values = append(values, strconv.FormatInt(element.Integer, 10))
		default:
			return nil, fmt.Errorf("%w: a nested array", ErrComputeProjectionReply)
		}
	}
	return values, nil
}

// What a hold came to.
type ComputeHoldOutcome string

const (
	// The hold is taken, unconfirmed until the operation's row commits.
	ComputeHoldTaken ComputeHoldOutcome = "taken"
	// Refused for now: the projection is absent or marked, or open holds or reservations, not the balance or a
	// budget, stand in the way. RetryAfter says when to ask again (§6.6's held).
	ComputeHoldHeld ComputeHoldOutcome = "held"
	// Refused: the balance cannot cover it, or the account is in grace or worse (402 COMPUTE_BALANCE).
	ComputeHoldBalance ComputeHoldOutcome = "balance"
	// Refused: a budget line's charges and the reservation would pass its cap.
	ComputeHoldBudget ComputeHoldOutcome = "budget"
	// A repeat of an operation that was released at no charge, or whose unconfirmed hold was dropped past its age.
	ComputeHoldVoid ComputeHoldOutcome = "void"
	// A repeat of an operation already booked.
	ComputeHoldDropped ComputeHoldOutcome = "dropped"
)

// One hold to take.
type ComputeHoldRequest struct {
	NetworkId operator.Id
	// The operation key: its charge's charge_id.
	OpKey operator.Id
	Kind  ComputeChargeKind
	Path  ComputeHoldPath
	// The balance hold: a TEE call's worst case, a direct call's declared model's (CO-42).
	HoldNanoUsd int64
	// The budget reservation asked for: a TEE call's and a search's is its hold; a direct call asks its provider's
	// costliest worst case, which its script cuts to the smallest room a budget has left where that still covers the
	// hold (D-BAL-15), and counts the call at under the exposure rule.
	ReserveNanoUsd int64
	Lines          []*ComputeBudgetLine
	// A direct call's alone: the most its shortfall and the network's open shortfalls may come to, the settings'
	// DirectExposureNanoUsd, which the mismatch record's refusal bounds over time (compute_hold_direct.go).
	ShortfallMaxNanoUsd int64
	// A requested incarnation needs its full first interval. A running incarnation may take a partial interval.
	IntervalMode ComputeIntervalHoldMode
	// An interval's alone: what its enclave's month has left for it, held before the balance; and once the balance is
	// spent the network's indexer enclave's grace past the floor (DESIGN-SECOND-PASS.md §48.13;
	// compute_hold_interval.go).
	IntervalReserveNanoUsd int64
	IntervalGraceNanoUsd   int64
	// A running interval's alone: refused for the balance unless all of it can be held, in place of a part.
	IntervalWhole bool
}

// What a hold came to.
type ComputeHoldResult struct {
	Outcome ComputeHoldOutcome
	// When to ask again, for held.
	RetryAfter time.Duration
	// The Redis TIME of the hold, the operation's start; for a refusal, when it was refused; zero for a repeat whose
	// hold has settled.
	Time time.Time
	// The line that refused a call or limited a direct reservation (§44.4), when applicable.
	Line *ComputeBudgetLine
	// For taken, the reservation the hold took: the request's for a TEE call and a search, the script's for a direct
	// call or an enclave interval. An interval's reservation is its actual hold and has no budget lines.
	ReserveNanoUsd int64
}

// Takes request's hold (see the file header): a TEE call's by the TEE script, a direct call's by the direct path's
// (computeHoldDirectScript), a search's by the search path's (computeHoldSearchScript), and an interval's by
// computeHoldIntervalScript.
func ComputeProjectionHold(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, request *ComputeHoldRequest) (*ComputeHoldResult, error) {
	var script *operator.RedisScript
	switch request.Path {
	case ComputeHoldPathTee:
		if request.Kind != ComputeChargeKindInference {
			return nil, fmt.Errorf("%w: a TEE call holds as inference, not %s", ErrComputeProjectionArgs, request.Kind)
		}
		script = computeProjectionHoldScript
	case ComputeHoldPathDirect:
		return computeProjectionHoldDirect(env, ctx, settings, request)
	case ComputeHoldPathSearch:
		if request.Kind != ComputeChargeKindWebSearch {
			return nil, fmt.Errorf("%w: a search holds as web_search, not %s", ErrComputeProjectionArgs, request.Kind)
		}
		script = computeHoldSearchScript
	case ComputeHoldPathInterval:
		return computeProjectionHoldInterval(env, ctx, settings, request)
	default:
		return nil, ErrComputeHoldPathUnbuilt
	}
	if request.ShortfallMaxNanoUsd != 0 {
		return nil, fmt.Errorf("%w: only a direct call has a shortfall", ErrComputeProjectionArgs)
	}
	if err := computeProjectionAmount("the hold", request.HoldNanoUsd); err != nil {
		return nil, err
	}
	if err := computeProjectionAmount("the reservation", request.ReserveNanoUsd); err != nil {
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
		computeMillis(settings.UnconfirmedHoldMaxAge),
		computeMillis(settings.ProjectionMemoTtl),
		computeMillis(settings.HeldRetry),
		computeMillis(settings.ProjectionRebuildRetry),
	}, linesArgs...)
	reply, err := redis.RunScript(ctx, script, keys, args)
	if err != nil {
		return nil, err
	}
	values, err := computeReplyStrings(reply)
	if err != nil {
		return nil, err
	}
	// three values, and a budget refusal's fourth, the line it refused on
	if len(values) < 3 {
		return nil, fmt.Errorf("%w: a hold answers 3 values", ErrComputeProjectionReply)
	}
	outcome := ComputeHoldOutcome(values[0])
	if !slices.Contains([]ComputeHoldOutcome{ComputeHoldTaken, ComputeHoldHeld, ComputeHoldBalance, ComputeHoldBudget, ComputeHoldVoid, ComputeHoldDropped}, outcome) {
		return nil, fmt.Errorf("%w: the hold outcome %q", ErrComputeProjectionReply, values[0])
	}
	if (outcome == ComputeHoldBudget && len(values) != 4) || (outcome != ComputeHoldBudget && len(values) != 3) {
		return nil, fmt.Errorf("%w: a hold answering %s with %d values", ErrComputeProjectionReply, outcome, len(values))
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
	if outcome == ComputeHoldBudget {
		index, err := strconv.Atoi(values[3])
		if err != nil || index < 0 || len(request.Lines) <= index {
			return nil, fmt.Errorf("%w: a budget refusal's line %q", ErrComputeProjectionReply, values[3])
		}
		result.Line = request.Lines[index]
	}
	if outcome == ComputeHoldTaken && !result.Time.IsZero() {
		result.ReserveNanoUsd = request.ReserveNanoUsd
	}
	return result, nil
}

// What a confirm, settle or void came to.
type ComputeScriptOutcome string

const (
	ComputeScriptConfirmed ComputeScriptOutcome = "confirmed"
	ComputeScriptSettled   ComputeScriptOutcome = "settled"
	ComputeScriptVoid      ComputeScriptOutcome = "void"
	ComputeScriptDropped   ComputeScriptOutcome = "dropped"
	ComputeScriptHeld      ComputeScriptOutcome = "held"
	// No projection, or, for a confirm, no hold of this key: a rebuild from the rows restores what is due.
	ComputeScriptAbsent ComputeScriptOutcome = "absent"
)

// One outcome a script answered, among those it may.
func computeScriptOutcome(reply *operator.RedisReply, allowed ...ComputeScriptOutcome) (ComputeScriptOutcome, error) {
	values, err := computeReplyStrings(reply)
	if err != nil {
		return "", err
	}
	if len(values) != 1 || !slices.Contains(allowed, ComputeScriptOutcome(values[0])) {
		return "", fmt.Errorf("%w: %v", ErrComputeProjectionReply, values)
	}
	return ComputeScriptOutcome(values[0]), nil
}

// Confirms opKey's hold once its operation row committed (D-BAL-13). subjectIds holds every subject the hold may
// name, a superset of its lines' subjects (the row's sidecar, agent, member and network): their counters are where
// its reservations move.
func ComputeProjectionConfirm(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, networkId operator.Id, opKey operator.Id, subjectIds []operator.Id) (ComputeScriptOutcome, error) {
	redis, err := computeProjectionRedis(env)
	if err != nil {
		return "", err
	}
	projectionKey := ComputeProjectionKey(networkId)
	keys := []string{projectionKey, computeUnconfirmedKey(networkId)}
	for _, subjectId := range computeSubjectsOnce(subjectIds) {
		keys = append(keys, computeBudgetKeyOf(projectionKey, subjectId))
	}
	reply, err := redis.RunScript(ctx, computeProjectionConfirmScript, keys, []string{
		hex.EncodeToString(opKey[:]),
		computeMillis(settings.UnconfirmedHoldMaxAge),
		computeMillis(settings.ProjectionMemoTtl),
		computeMillis(settings.BudgetCounterTtl),
	})
	if err != nil {
		return "", err
	}
	return computeScriptOutcome(reply, ComputeScriptConfirmed, ComputeScriptVoid, ComputeScriptDropped, ComputeScriptAbsent)
}

// One settlement's first script.
type ComputeSettleRequest struct {
	NetworkId operator.Id
	OpKey     operator.Id
	Kind      ComputeChargeKind
	Path      ComputeHoldPath
	// The outcome's amount, committed to the row first.
	AmountNanoUsd int64
	// The row's reservation, which caps what each counter is charged for a kind held at its worst case where the hold
	// is gone; a direct call's charge counts whole (QD-1678).
	ReserveNanoUsd int64
	// The row's start time, whose UTC day and month a charge with no hold counts to.
	StartTime time.Time
	// The lines the hold was reserved under, as the resolver gives them again; read only where the hold is gone.
	Lines []*ComputeBudgetLine
	// Every subject the operation names, the lines' among them.
	SubjectIds []operator.Id
}

// Turns request's hold into an unsettled charge of its amount (§9.7). A TEE call and a search cap the charge and its
// counters at the Redis reservation. An interval's committed outcome was already capped by its durable operation
// and it has no budget counters.
// A direct call is charged the provider's whole charge, past its hold and past its budget reservation where it runs
// over (BAL-M12-21; Q-BAL-16 by the owner, QD-1678): the unsettled charge and every counter take the whole amount, so a
// budget the overrun passes is spent past its cap and refuses the calls after it.
func ComputeProjectionSettle(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, request *ComputeSettleRequest) (ComputeScriptOutcome, error) {
	capAtHold := "1"
	if request.Path == ComputeHoldPathDirect {
		if request.Kind != ComputeChargeKindInference {
			return "", fmt.Errorf("%w: a direct call settles as inference, not %s", ErrComputeProjectionArgs, request.Kind)
		}
		capAtHold = "0"
	}
	if request.Path == ComputeHoldPathInterval {
		if (request.Kind != ComputeChargeKindEnclaveRun && request.Kind != ComputeChargeKindEnclaveHostEgress) || len(request.Lines) != 0 {
			return "", fmt.Errorf("%w: the interval path settles enclave charges without budget lines", ErrComputeProjectionArgs)
		}
		capAtHold = "0"
	}
	if !request.Kind.Written() || request.Kind == ComputeChargeKindAdjustment {
		return "", fmt.Errorf("%w: an operation of kind %s settles no hold", ErrComputeProjectionArgs, request.Kind)
	}
	if err := computeProjectionAmount("the charge", request.AmountNanoUsd); err != nil {
		return "", err
	}
	if err := computeProjectionAmount("the reservation", request.ReserveNanoUsd); err != nil {
		return "", err
	}
	startMs := request.StartTime.UnixMilli()
	if err := computeProjectionAmount("the start", startMs); err != nil {
		return "", err
	}
	linesArgs, lineSubjectIds, err := computeLinesArgs(settings, request.Lines)
	if err != nil {
		return "", err
	}
	redis, err := computeProjectionRedis(env)
	if err != nil {
		return "", err
	}
	projectionKey := ComputeProjectionKey(request.NetworkId)
	keys := []string{projectionKey, computeUnconfirmedKey(request.NetworkId)}
	for _, subjectId := range computeSubjectsOnce(append(slices.Clone(request.SubjectIds), lineSubjectIds...)) {
		keys = append(keys, computeBudgetKeyOf(projectionKey, subjectId))
	}
	args := append([]string{
		hex.EncodeToString(request.OpKey[:]),
		strconv.Itoa(int(request.Kind)),
		strconv.FormatInt(request.AmountNanoUsd, 10),
		capAtHold,
		strconv.FormatInt(request.ReserveNanoUsd, 10),
		strconv.FormatInt(startMs, 10),
		computeMillis(settings.UnconfirmedHoldMaxAge),
		computeMillis(settings.ProjectionMemoTtl),
		computeMillis(settings.BudgetCounterTtl),
	}, linesArgs...)
	reply, err := redis.RunScript(ctx, computeProjectionSettleScript, keys, args)
	if err != nil {
		return "", err
	}
	return computeScriptOutcome(reply, ComputeScriptSettled, ComputeScriptVoid, ComputeScriptDropped, ComputeScriptAbsent, ComputeScriptHeld)
}

// Releases opKey's hold at no charge (§9.7); subjectIds as for ComputeProjectionConfirm.
func ComputeProjectionVoid(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, networkId operator.Id, opKey operator.Id, subjectIds []operator.Id) (ComputeScriptOutcome, error) {
	return computeProjectionVoid(env, ctx, settings, networkId, opKey, subjectIds, 0)
}

// Releases the hold of a committed void interval while the caller holds its network's fence.
func ComputeProjectionVoidInterval(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, op *ComputeOp) (ComputeScriptOutcome, error) {
	if op == nil || op.Kind != ComputeChargeKindEnclaveRun || op.State != ComputeOpStateVoid {
		return "", fmt.Errorf("%w: the interval needs its committed void operation", ErrComputeProjectionArgs)
	}
	start, err := computeProjectionIntervalStart(settings, op.StartTime)
	if err != nil {
		return "", err
	}
	return computeProjectionVoid(env, ctx, settings, op.NetworkId, op.OpKey, op.SubjectIds(), start)
}

func computeProjectionVoid(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, networkId operator.Id, opKey operator.Id,
	subjectIds []operator.Id, intervalStartMs int64) (ComputeScriptOutcome, error) {
	redis, err := computeProjectionRedis(env)
	if err != nil {
		return "", err
	}
	projectionKey := ComputeProjectionKey(networkId)
	keys := []string{projectionKey, computeUnconfirmedKey(networkId)}
	for _, subjectId := range computeSubjectsOnce(subjectIds) {
		keys = append(keys, computeBudgetKeyOf(projectionKey, subjectId))
	}
	reply, err := redis.RunScript(ctx, computeProjectionVoidScript, keys, []string{
		hex.EncodeToString(opKey[:]),
		computeMillis(settings.UnconfirmedHoldMaxAge),
		computeMillis(settings.ProjectionMemoTtl),
		strconv.FormatInt(intervalStartMs, 10),
		strconv.Itoa(int(ComputeChargeKindEnclaveRun)),
	})
	if err != nil {
		return "", err
	}
	return computeScriptOutcome(reply, ComputeScriptVoid, ComputeScriptSettled, ComputeScriptDropped, ComputeScriptAbsent, ComputeScriptHeld)
}

// The committed account a booked batch leaves (§9.7): what the drop takes when its version is newer.
type ComputeProjectionAccount struct {
	Version        int64
	SettledNanoUsd int64
	PromoNanoUsd   int64
	FloorNanoUsd   int64
	State          ComputeAccountState
}

// Checks an account's values for a script.
func (self *ComputeProjectionAccount) args() ([]string, error) {
	if self.Version < 0 {
		return nil, fmt.Errorf("%w: a negative version", ErrComputeProjectionArgs)
	}
	if self.SettledNanoUsd < -computeLuaMaxExactInteger || computeLuaMaxExactInteger < self.SettledNanoUsd {
		return nil, fmt.Errorf("%w: settled is out of range", ErrComputeProjectionArgs)
	}
	if err := computeProjectionAmount("promo", self.PromoNanoUsd); err != nil {
		return nil, err
	}
	if err := computeProjectionAmount("the floor", self.FloorNanoUsd); err != nil {
		return nil, err
	}
	if !self.State.Valid() {
		return nil, fmt.Errorf("%w: no account state %d", ErrComputeProjectionArgs, self.State)
	}
	return []string{
		strconv.FormatInt(self.Version, 10),
		strconv.FormatInt(self.SettledNanoUsd, 10),
		strconv.FormatInt(self.PromoNanoUsd, 10),
		strconv.FormatInt(self.FloorNanoUsd, 10),
		strconv.Itoa(int(self.State)),
	}, nil
}

// One booked operation of a batch: its key and the amount booked.
type ComputeDropOp struct {
	OpKey         operator.Id
	AmountNanoUsd int64
	// Grid start of an exact committed enclave interval, supplied under the network fence.
	IntervalStart time.Time
}

// A booked batch's drop for one network.
type ComputeDropRequest struct {
	NetworkId operator.Id
	// The account as the booking committed it.
	Account *ComputeProjectionAccount
	Ops     []*ComputeDropOp
	// Every subject the batch's operations name.
	SubjectIds []operator.Id
}

// What a drop did.
type ComputeDropResult struct {
	// No projection: nothing was written, and a rebuild makes it.
	Absent bool
	// How many unsettled charges it dropped.
	DroppedCount int
	// Whether the account's values were newer than the projection's and taken.
	Applied bool
}

// Drops a booked batch's unsettled charges and sets settled from the committed account when its version is newer
// (§9.7).
func ComputeProjectionDrop(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, request *ComputeDropRequest) (*ComputeDropResult, error) {
	accountArgs, err := request.Account.args()
	if err != nil {
		return nil, err
	}
	redis, err := computeProjectionRedis(env)
	if err != nil {
		return nil, err
	}
	args := append(accountArgs,
		computeMillis(settings.UnconfirmedHoldMaxAge),
		computeMillis(settings.ProjectionMemoTtl),
		computeMillis(settings.BudgetCounterTtl),
		strconv.Itoa(len(request.Ops)),
	)
	for _, op := range request.Ops {
		if err := computeProjectionAmount("a booked amount", op.AmountNanoUsd); err != nil {
			return nil, err
		}
		start := int64(0)
		if !op.IntervalStart.IsZero() {
			start, err = computeProjectionIntervalStart(settings, op.IntervalStart)
			if err != nil {
				return nil, err
			}
		}
		args = append(args, hex.EncodeToString(op.OpKey[:]), strconv.FormatInt(op.AmountNanoUsd, 10), strconv.FormatInt(start, 10))
	}
	args = append(args, strconv.Itoa(int(ComputeChargeKindEnclaveRun)))
	projectionKey := ComputeProjectionKey(request.NetworkId)
	keys := []string{projectionKey, computeUnconfirmedKey(request.NetworkId)}
	for _, subjectId := range computeSubjectsOnce(request.SubjectIds) {
		keys = append(keys, computeBudgetKeyOf(projectionKey, subjectId))
	}
	reply, err := redis.RunScript(ctx, computeProjectionDropScript, keys, args)
	if err != nil {
		return nil, err
	}
	values, err := computeReplyStrings(reply)
	if err != nil {
		return nil, err
	}
	if len(values) == 3 && values[0] == "held" {
		return nil, ErrComputeIntervalTransferHeld
	}
	if len(values) != 3 || (values[0] != "dropped" && values[0] != "absent") {
		return nil, fmt.Errorf("%w: %v", ErrComputeProjectionReply, values)
	}
	droppedCount, err := strconv.Atoi(values[1])
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrComputeProjectionReply, values)
	}
	return &ComputeDropResult{Absent: values[0] == "absent", DroppedCount: droppedCount, Applied: values[2] == "1"}, nil
}

// One open operation's hold in a rebuild's snapshot: its row's key, kind, hold, reservation, start and the lines it
// was reserved under (their caps unread).
type ComputeProjectionHoldRow struct {
	OpKey          operator.Id
	Kind           ComputeChargeKind
	HoldNanoUsd    int64
	ReserveNanoUsd int64
	// A direct call's provider's costliest worst case as its row recorded it, which the exposure rule's sums take
	// back (BAL-M12-21); zero for every other hold.
	CostliestNanoUsd int64
	StartTime        time.Time
	Lines            []*ComputeBudgetLine
}

// One settled, unbooked operation's charge in a rebuild's snapshot.
type ComputeProjectionChargeRow struct {
	OpKey         operator.Id
	Kind          ComputeChargeKind
	AmountNanoUsd int64
}

// One booked counter in a rebuild's snapshot: what a subject's budget was charged in the UTC period of At.
type ComputeProjectionCounter struct {
	SubjectId      operator.Id
	Budget         string
	Period         ComputeBudgetPeriod
	At             time.Time
	ChargedNanoUsd int64
}

// One raise in force in a rebuild's snapshot: the cap a kind-21 raise lifted every budget of its subject to for the
// UTC day or month of At (BAL-M12-16).
type ComputeProjectionRaisedCap struct {
	SubjectId  operator.Id
	Period     ComputeBudgetPeriod
	At         time.Time
	CapNanoUsd int64
}

// What a rebuild writes: the account's settled balance and version, each open row's hold and reservation, each
// settled row's charge, the day's and month's booked charges by subject, and the raises in force, read in one snapshot
// under the network's fence (BAL-M12-04, BAL-M12-16).
type ComputeProjectionSnapshot struct {
	NetworkId operator.Id
	Account   *ComputeProjectionAccount
	// The running enclaves' time accrued in their current interval (BAL-M14-01); zero before.
	AccruedNanoUsd int64
	Holds          []*ComputeProjectionHoldRow
	Charges        []*ComputeProjectionChargeRow
	Counters       []*ComputeProjectionCounter
	Raises         []*ComputeProjectionRaisedCap
	// The compute terms' web search clause's version the network accepted (compute_terms, §21.9), which the broker
	// admits a search under; zero for none (BAL-M13-03).
	SearchClauseVersion int64
	// Ownership and evidence checked under the network fence. Nil initializes an absent hash.
	RebuildGeneration *ComputeProjectionRebuildGeneration
}

// Writes snapshot's projection whole and clears the mark (§9.7): every counter the projection listed is deleted with
// it, so nothing of the lost state stays.
func ComputeProjectionRebuild(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, snapshot *ComputeProjectionSnapshot) error {
	accountArgs, err := snapshot.Account.args()
	if err != nil {
		return err
	}
	if snapshot.AccruedNanoUsd < 0 || computeLuaMaxExactInteger < snapshot.AccruedNanoUsd {
		return fmt.Errorf("%w: accrued is out of range", ErrComputeProjectionArgs)
	}
	redis, err := computeProjectionRedis(env)
	if err != nil {
		return err
	}
	subjectIds := []operator.Id{}
	args := append(accountArgs, strconv.FormatInt(snapshot.AccruedNanoUsd, 10), computeMillis(settings.BudgetCounterTtl), strconv.Itoa(len(snapshot.Holds)))
	for _, hold := range snapshot.Holds {
		if err := computeProjectionAmount("a hold", hold.HoldNanoUsd); err != nil {
			return err
		}
		if err := computeProjectionAmount("a reservation", hold.ReserveNanoUsd); err != nil {
			return err
		}
		if err := computeProjectionAmount("a costliest worst case", hold.CostliestNanoUsd); err != nil {
			return err
		}
		if 0 < hold.CostliestNanoUsd && (hold.CostliestNanoUsd < hold.HoldNanoUsd || hold.CostliestNanoUsd < hold.ReserveNanoUsd) {
			return fmt.Errorf("%w: a direct call's costliest worst case below its hold or reservation", ErrComputeProjectionArgs)
		}
		startMs := hold.StartTime.UnixMilli()
		if err := computeProjectionAmount("a hold's start", startMs); err != nil {
			return err
		}
		args = append(args, hex.EncodeToString(hold.OpKey[:]), strconv.Itoa(int(hold.Kind)), strconv.FormatInt(hold.HoldNanoUsd, 10),
			strconv.FormatInt(hold.ReserveNanoUsd, 10), strconv.FormatInt(hold.CostliestNanoUsd, 10), strconv.FormatInt(startMs, 10),
			strconv.Itoa(len(hold.Lines)))
		for _, line := range hold.Lines {
			lineArgs, err := computeLineArgs(settings, line)
			if err != nil {
				return err
			}
			args = append(args, lineArgs[:3]...)
			subjectIds = append(subjectIds, line.SubjectId)
		}
	}
	args = append(args, strconv.Itoa(len(snapshot.Charges)))
	for _, charge := range snapshot.Charges {
		if err := computeProjectionAmount("a charge", charge.AmountNanoUsd); err != nil {
			return err
		}
		args = append(args, hex.EncodeToString(charge.OpKey[:]), strconv.Itoa(int(charge.Kind)), strconv.FormatInt(charge.AmountNanoUsd, 10))
	}
	args = append(args, strconv.Itoa(len(snapshot.Counters)))
	for _, counter := range snapshot.Counters {
		if !computeBudgetNameValid(settings, counter.Budget) {
			return fmt.Errorf("%w: the budget name %q", ErrComputeProjectionArgs, counter.Budget)
		}
		field, err := ComputeBudgetPeriodField(counter.Period, counter.At)
		if err != nil {
			return err
		}
		if err := computeProjectionAmount("a counter", counter.ChargedNanoUsd); err != nil {
			return err
		}
		args = append(args, hex.EncodeToString(counter.SubjectId[:]), counter.Budget, field, strconv.FormatInt(counter.ChargedNanoUsd, 10))
		subjectIds = append(subjectIds, counter.SubjectId)
	}
	args = append(args, strconv.Itoa(len(snapshot.Raises)))
	for _, raise := range snapshot.Raises {
		field, err := ComputeBudgetPeriodField(raise.Period, raise.At)
		if err != nil {
			return err
		}
		if err := computeProjectionAmount("a raised cap", raise.CapNanoUsd); err != nil {
			return err
		}
		args = append(args, hex.EncodeToString(raise.SubjectId[:]), field, strconv.FormatInt(raise.CapNanoUsd, 10))
		subjectIds = append(subjectIds, raise.SubjectId)
	}
	if err := computeProjectionAmount("the web search clause's version", snapshot.SearchClauseVersion); err != nil {
		return err
	}
	args = append(args, strconv.FormatInt(snapshot.SearchClauseVersion, 10))
	guard, err := computeRebuildGuardArgs(snapshot)
	if err != nil {
		return err
	}
	args = append(args, guard...)
	// the subjects the projection listed, whose counters go with it
	key := ComputeProjectionKey(snapshot.NetworkId)
	fieldValues, err := redis.HashGetAll(ctx, key)
	if err != nil {
		return err
	}
	for field := range fieldValues {
		if len(field) == 2+32 && field[:2] == "s:" {
			subjectBytes, err := hex.DecodeString(field[2:])
			if err == nil && len(subjectBytes) == 16 {
				subjectIds = append(subjectIds, operator.Id(subjectBytes))
			}
		}
	}
	slices.SortFunc(subjectIds, operator.Id.Cmp)
	projectionKey := ComputeProjectionKey(snapshot.NetworkId)
	keys := []string{projectionKey, computeUnconfirmedKey(snapshot.NetworkId)}
	for _, subjectId := range slices.Compact(subjectIds) {
		keys = append(keys, computeBudgetKeyOf(projectionKey, subjectId))
	}
	reply, err := redis.RunScript(ctx, computeProjectionRebuildScript, keys, args)
	if err != nil {
		return err
	}
	values, err := computeReplyStrings(reply)
	if err != nil {
		return err
	}
	if len(values) == 1 && values[0] == "held" {
		return ErrComputeRebuildHeld
	}
	if len(values) != 1 || values[0] != "rebuilt" {
		return fmt.Errorf("%w: %v", ErrComputeProjectionReply, values)
	}
	return nil
}

// Marks networkId's projection as possibly lost, as after its shard's master changed: it admits nothing until a
// rebuild clears the mark (§9.7).
func ComputeProjectionMarkRebuild(env operator.Env, ctx context.Context, networkId operator.Id) error {
	redis, err := computeProjectionRedis(env)
	if err != nil {
		return err
	}
	reply, err := redis.RunScript(ctx, computeProjectionMarkScript, []string{ComputeProjectionKey(networkId)}, nil)
	if err != nil {
		return err
	}
	values, err := computeReplyStrings(reply)
	if err != nil {
		return err
	}
	if len(values) != 1 || values[0] != "marked" {
		return fmt.Errorf("%w: %v", ErrComputeProjectionReply, values)
	}
	return nil
}

// A network's projection as it stands: admission reads AvailableNanoUsd alone, and the states and auto-renew read
// BalanceNanoUsd (§9.7, D-BAL-9).
type ComputeProjection struct {
	// The projection exists: a rebuild wrote it.
	Present bool
	// A rebuild is due: it admits nothing.
	Marked           bool
	IntervalTransfer *ComputeIntervalTransfer
	SettledNanoUsd   int64
	UnsettledNanoUsd int64
	HoldsNanoUsd     int64
	PromoNanoUsd     int64
	FloorNanoUsd     int64
	AccruedNanoUsd   int64
	State            ComputeAccountState
	// The account version, a decimal string.
	Version string
}

// settled - unsettled charges - open holds: what admission reads.
func (self *ComputeProjection) AvailableNanoUsd() int64 {
	return self.SettledNanoUsd - self.UnsettledNanoUsd - self.HoldsNanoUsd
}

// settled - unsettled charges - the running enclaves' accrued time, holds left out: what the states and auto-renew
// read, since a hold is a worst case, not spend.
func (self *ComputeProjection) BalanceNanoUsd() int64 {
	return self.SettledNanoUsd - self.UnsettledNanoUsd - self.AccruedNanoUsd
}

// networkId's projection as it stands. An absent one reads Present false and every figure zero.
func ComputeProjectionRead(env operator.Env, ctx context.Context, networkId operator.Id) (*ComputeProjection, error) {
	redis, err := computeProjectionRedis(env)
	if err != nil {
		return nil, err
	}
	reply, err := redis.RunScript(ctx, computeProjectionReadScript, []string{ComputeProjectionKey(networkId)}, nil)
	if err != nil {
		return nil, err
	}
	values, err := computeReplyStrings(reply)
	if err != nil {
		return nil, err
	}
	if len(values) != 9 {
		return nil, fmt.Errorf("%w: a read answers 9 values", ErrComputeProjectionReply)
	}
	projection := &ComputeProjection{Present: values[0] != "", Marked: values[1] != "", Version: values[0]}
	projection.IntervalTransfer, err = computeIntervalTransferMarker(values[1])
	if err != nil {
		return nil, err
	}
	for i, target := range []*int64{
		&projection.SettledNanoUsd, &projection.UnsettledNanoUsd, &projection.HoldsNanoUsd, &projection.PromoNanoUsd,
		&projection.FloorNanoUsd, &projection.AccruedNanoUsd,
	} {
		value := values[2+i]
		if value == "" {
			continue
		}
		parsed, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%w: %q", ErrComputeProjectionReply, value)
		}
		*target = parsed
	}
	if values[8] != "" {
		state, err := strconv.Atoi(values[8])
		if err != nil {
			return nil, fmt.Errorf("%w: the state %q", ErrComputeProjectionReply, values[8])
		}
		projection.State = ComputeAccountState(state)
	}
	return projection, nil
}

// What several subjects' budgets of one name count in the UTC day and month at falls in, together: their charges and
// their open calls' reservations.
type ComputeBudgetCounted struct {
	DayNanoUsd   int64
	MonthNanoUsd int64
}

// Reads what subjectIds' budgets named budget count together at now, in one step with whether the projection stands:
// found is false where it is absent or marked, whose counters say nothing until a rebuild. What an agents' enclave's own
// budget counts beside the incarnation that calls (§9.4).
func ComputeProjectionBudgetCounted(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, networkId operator.Id, subjectIds []operator.Id, budget string, now time.Time) (counted *ComputeBudgetCounted, found bool, err error) {
	if !computeBudgetNameValid(settings, budget) {
		return nil, false, fmt.Errorf("%w: the budget name %q", ErrComputeProjectionArgs, budget)
	}
	day, err := ComputeBudgetPeriodField(ComputeBudgetPeriodDay, now)
	if err != nil {
		return nil, false, err
	}
	month, err := ComputeBudgetPeriodField(ComputeBudgetPeriodMonth, now)
	if err != nil {
		return nil, false, err
	}
	redis, err := computeProjectionRedis(env)
	if err != nil {
		return nil, false, err
	}
	projectionKey := ComputeProjectionKey(networkId)
	keys := []string{projectionKey}
	for _, subjectId := range computeSubjectsOnce(subjectIds) {
		keys = append(keys, computeBudgetKeyOf(projectionKey, subjectId))
	}
	reply, err := redis.RunScript(ctx, computeProjectionBudgetReadScript, keys, []string{budget, day, month})
	if err != nil {
		return nil, false, err
	}
	values, err := computeReplyStrings(reply)
	if err != nil {
		return nil, false, err
	}
	if len(values) != 2+4*(len(keys)-1) {
		return nil, false, fmt.Errorf("%w: a budget read answers 4 values a subject", ErrComputeProjectionReply)
	}
	if values[0] == "" || values[1] != "" {
		return nil, false, nil
	}
	counted = &ComputeBudgetCounted{}
	for i, value := range values[2:] {
		if value == "" {
			continue
		}
		amount, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return nil, false, fmt.Errorf("%w: %q", ErrComputeProjectionReply, value)
		}
		if i%4 < 2 {
			counted.DayNanoUsd += amount
		} else {
			counted.MonthNanoUsd += amount
		}
	}
	return counted, true, nil
}
