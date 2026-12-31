//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	harnessTurnMeterMember     = "turnMeter"
	harnessResponseUsageMember = "sidecarUsage"
	harnessCompactionUsageKind = "compaction"
	harnessMeterLinePrefix     = "[sidecar] turn "
)

// The counters captured after a tool batch settles. The final result and the
// usage event carry the same snapshot. ContextTokens is nil when the model
// returned no usage. A nil BudgetLeft means no applicable balance was observed.
type HarnessTurnMeter struct {
	Clock        *HarnessDeadlineMeter `json:"clock,omitempty"`
	Parallel     *HarnessParallelMeter `json:"parallel,omitempty"`
	Hedges       uint64                `json:"hedges,omitempty"`
	HedgeNanoUsd uint64                `json:"hedgeNanoUsd,omitempty"`
	Attempts     []HarnessAttempt      `json:"attempts,omitempty"`
	// Measured policy on this turn. Stored so later model changes leave the rendered history intact.
	WorkingShare   bool   `json:"workingShare,omitempty"`
	TimingHint     bool   `json:"timingHint,omitempty"`
	Attempt        int    `json:"attempt,omitempty"`
	MentorConsults int    `json:"mentorConsults,omitempty"`
	MentorNanoUsd  uint64 `json:"mentorNanoUsd,omitempty"`
	// The delivery reviewer's checks and their cost, for the person's meter alone (§49.12): the worker never learns
	// from its own meter that a reviewer is there.
	ReviewerChecks  int    `json:"reviewerChecks,omitempty"`
	ReviewerNanoUsd uint64 `json:"reviewerNanoUsd,omitempty"`
	// Turn remains cumulative for accounting. PromptTurn is the counter that the cap bounds.
	PromptTurn int `json:"promptTurn,omitempty"`
	TurnCap    int `json:"turnCap,omitempty"`
	Stalled    int `json:"stalled,omitempty"`
	StallLimit int `json:"stallLimit,omitempty"`
	// What most calls of the stalled turns came to, of which tool and how often. A tool that the agent hasn't is left out.
	StallKind  string `json:"stallKind,omitempty"`
	StallTool  string `json:"stallTool,omitempty"`
	StallCount int    `json:"stallCount,omitempty"`
	// The files that the session changed so far, on the turn that changed one more: the last of them by name, and how many
	// others. Reopened says that the session goes on from its record, which has none of those before.
	Changed     []string `json:"changed,omitempty"`
	ChangedMore int      `json:"changedMore,omitempty"`
	// How many it moved and how many it deleted, which are none of them.
	MovedCount   int  `json:"movedCount,omitempty"`
	DeletedCount int  `json:"deletedCount,omitempty"`
	Reopened     bool `json:"reopened,omitempty"`
	// What the run did so far, for its views once it is opened again. The model isn't told.
	Counts           *AgentWorkCounts    `json:"counts,omitempty"`
	CostLimitNanoUsd uint64              `json:"costLimitNanoUsd,omitempty"`
	Turn             uint64              `json:"turn"`
	ContextTokens    *uint64             `json:"contextTokens,omitempty"`
	ContextWindow    uint64              `json:"contextWindow"`
	RunInputTokens   uint64              `json:"runInputTokens"`
	RunCachedTokens  uint64              `json:"runCachedTokens"`
	RunOutputTokens  uint64              `json:"runOutputTokens"`
	RunNanoUsd       uint64              `json:"runNanoUsd"`
	Billing          string              `json:"billing"`
	BudgetLeft       *HarnessMeterBudget `json:"budgetLeft,omitempty"`
	ElapsedMs        int64               `json:"elapsedMs"`
}

// The applicable budget with the smallest known balance in nano-USD.
type HarnessMeterBudget struct {
	Period  string `json:"period"`
	NanoUsd uint64 `json:"nanoUsd"`
}

const (
	harnessMeterCompute = "compute"
	harnessMeterLocal   = "local"
	harnessMeterPlan    = "plan"
	// The person's own provider key: the run's own cap counts it, and nothing of the compute balance does
	// (DESIGN-THIRD-PASS §56.6).
	harnessMeterKey = "key"
	// The same, of a model whose price nobody has said.
	harnessMeterKeyUnpriced = "key_unpriced"
)

// The meter is a member of the Harness's tool result envelope. No tool text or
// details can set it. Record exceptions can replace those fields independently.
func (self *HarnessPiMessage) TurnMeter() *HarnessTurnMeter {
	if self.Role() != HarnessPiRoleToolResult {
		return nil
	}
	return harnessReadTurnMeter(self.Field(harnessTurnMeterMember))
}

// Reads a stored meter with a valid turn, elapsed time, billing and budget period.
func harnessReadTurnMeter(raw json.RawMessage) *HarnessTurnMeter {
	meter := &HarnessTurnMeter{}
	if json.Unmarshal(raw, meter) != nil || meter.Turn == 0 || meter.ElapsedMs < 0 || meter.Stalled < 0 || meter.StallLimit < 0 ||
		meter.PromptTurn < 0 || meter.TurnCap < 0 || !meter.Clock.valid() || !meter.Parallel.valid() ||
		meter.StallCount < 0 || meter.StallTool != "" && !harnessPlainName(meter.StallTool) ||
		meter.ChangedMore < 0 || meter.MovedCount < 0 || meter.DeletedCount < 0 || slices.ContainsFunc(meter.Changed, func(name string) bool { return !harnessPlainName(name) }) {
		return nil
	}
	if !meter.Counts.valid() {
		meter.Counts = nil
	}
	switch meter.StallKind {
	case "", harnessStallRefused, harnessStallFailed, harnessStallUnanswered, harnessStallSame:
	default:
		return nil
	}
	switch meter.Billing {
	case harnessMeterCompute, harnessMeterLocal, harnessMeterPlan, harnessMeterKey, harnessMeterKeyUnpriced:
	default:
		return nil
	}
	if meter.BudgetLeft != nil {
		switch meter.BudgetLeft.Period {
		case "run", "day", "month", "cost stop":
		default:
			return nil
		}
	}
	return meter
}

// A tool's card can carry its own payload. Core usage and message accounting
// fields are reserved for the Harness's turn loop.
func harnessToolEventHasAccounting(event *HarnessEvent) bool {
	if event.Type == HarnessEventUsage || event.Type == HarnessEventJobStart || event.Type == HarnessEventJobUpdate || event.Type == HarnessEventJobEnd || event.Field(harnessTurnMeterMember) != nil || event.Field(harnessResponseUsageMember) != nil {
		return true
	}
	hasAccounting := func(message *HarnessPiMessage) bool {
		return message != nil && (message.Field(harnessTurnMeterMember) != nil || message.Field(harnessResponseUsageMember) != nil)
	}
	if hasAccounting(event.Message()) {
		return true
	}
	for _, name := range []string{"toolResults", "messages"} {
		var messages []*HarnessPiMessage
		if event.Decode(name, &messages) && slices.ContainsFunc(messages, hasAccounting) {
			return true
		}
	}
	return false
}

// The line that the model reads after a turn's last result: the turn, and each other thing only where it can change what the
// model does next (§7.4). What a run costs, waits for and reads from the cache is for the person's screen (PersonText). All
// words come from this formatter. The record supplies only the counters, the enum values and plain names.
func (self *HarnessTurnMeter) ModelText() string {
	parts := []string{harnessMeterLinePrefix + self.turnText()}
	if tokens := self.ContextTokens; tokens != nil && self.ContextWindow/2 < *tokens && 0 < self.ContextWindow {
		parts = append(parts, fmt.Sprintf("context %s of %s", harnessMeterTokens(*tokens, harnessMeterTokenUnit(self.ContextWindow)), harnessMeterTokens(self.ContextWindow, 0)))
	}
	if left := self.BudgetLeft; left != nil && self.Billing != harnessMeterLocal && self.Billing != harnessMeterPlan {
		parts = append(parts, fmt.Sprintf("budget left %s (%s)", harnessMeterMoney(left.NanoUsd), left.Period))
	}
	if self.Clock != nil {
		parts = append(parts, self.Clock.modelText())
	} else {
		parts = append(parts, self.elapsedText())
	}
	if self.WorkingShare && self.ContextTokens != nil && self.ContextWindow > 0 {
		parts = append(parts, fmt.Sprintf("working budget %d%%", InferCacheHitPercent(*self.ContextTokens, self.ContextWindow)))
	}
	if self.TimingHint {
		parts = append(parts, harnessMeterTimingHint)
	}
	if changed := self.changedText(); changed != "" {
		parts = append(parts, changed)
	}
	if stall := self.stallText(); stall != "" {
		parts = append(parts, stall)
	}
	return strings.Join(parts, " | ")
}

const harnessMeterTimingHint = "edit your context near 85% of your working budget"

// The turn, of the cap where one applies.
func (self *HarnessTurnMeter) turnText() string {
	turn := strconv.FormatUint(self.Turn, 10)
	if self.TurnCap <= 0 {
		return turn
	}
	if self.PromptTurn > 0 {
		turn = strconv.Itoa(self.PromptTurn)
	}
	return turn + " of " + harnessMeterCap(self.TurnCap)
}

// The time since the run began.
func (self *HarnessTurnMeter) elapsedText() string {
	seconds := self.ElapsedMs / 1000
	if seconds >= 60 {
		return fmt.Sprintf("%d min", seconds/60)
	}
	return fmt.Sprintf("%d s", seconds)
}

// The files changed so far, empty on a turn that changed no other one.
func (self *HarnessTurnMeter) changedText() string {
	gone := []string{}
	if self.MovedCount != 0 {
		gone = append(gone, harnessCounted(self.MovedCount, "file", "files")+" moved")
	}
	if self.DeletedCount != 0 && len(gone) == 0 {
		gone = append(gone, harnessCounted(self.DeletedCount, "file", "files")+" deleted")
	} else if self.DeletedCount != 0 {
		gone = append(gone, fmt.Sprintf("%d deleted", self.DeletedCount))
	}
	if len(self.Changed) == 0 && self.ChangedMore == 0 {
		if len(gone) == 0 {
			return ""
		}
		return "so far: " + strings.Join(gone, ", ")
	}
	since := "changed so far: "
	if self.Reopened {
		since = "changed since this session was opened again: "
	}
	names := slices.Clone(self.Changed)
	switch {
	case self.ChangedMore == 0:
	case len(names) != 0:
		names = append(names, fmt.Sprintf("%d more", self.ChangedMore))
	case self.ChangedMore == 1:
		names = append(names, "1 file")
	default:
		names = append(names, fmt.Sprintf("%d files", self.ChangedMore))
	}
	return strings.Join(append([]string{since + harnessReadbackNames(names)}, gone...), ", ")
}

// Why the run may stop soon, from the second turn in a row that brought nothing, and always on the last before it does.
func (self *HarnessTurnMeter) stallText() string {
	// from half of the way to the stop on: a run that ends well often ends with a look or two at what it has seen
	if self.Stalled <= 0 || self.StallLimit <= 0 || self.Stalled*2 < self.StallLimit && self.Stalled < self.StallLimit-1 {
		return ""
	}
	text := fmt.Sprintf("the last %d turns changed nothing and showed nothing new", self.Stalled)
	if self.Stalled == 1 {
		text = "the last turn changed nothing and showed nothing new"
	}
	if 1 < self.StallCount {
		tool := cmp.Or(self.StallTool, "a call")
		switch self.StallKind {
		case harnessStallRefused:
			text += fmt.Sprintf(": %s was refused %d times for the same reason", tool, self.StallCount)
		case harnessStallFailed:
			text += fmt.Sprintf(": %s failed %d times for the same reason", tool, self.StallCount)
		case harnessStallSame:
			text += fmt.Sprintf(": %s gave the same answer again %d times", tool, self.StallCount)
		case harnessStallUnanswered:
			text += fmt.Sprintf(": %d questions had no answer", self.StallCount)
		}
	}
	return text + fmt.Sprintf(". At %s the run stops", harnessMeterCap(self.StallLimit))
}

// The person's whole meter, as their terminal shows it, with the reviewer's own line under it. A model reads ModelText.
func (self *HarnessTurnMeter) PersonText() string {
	contextText := "?"
	if self.ContextTokens != nil {
		contextText = harnessMeterTokens(*self.ContextTokens, harnessMeterTokenUnit(self.ContextWindow))
	}
	inputUnit := harnessMeterTokenUnit(self.RunInputTokens)
	charge := harnessMeterMoney(self.RunNanoUsd)
	budget := " | budget left unknown"
	switch self.Billing {
	case harnessMeterLocal:
		charge, budget = "local, no charge", ""
	case harnessMeterPlan:
		charge, budget = "on your plan", ""
	case harnessMeterKey:
		// the provider's bill is what counts, so the amount is about
		charge, budget = "about "+charge+", on your key", ""
	case harnessMeterKeyUnpriced:
		charge, budget = "on your key, price unknown", ""
	}
	if left := self.BudgetLeft; left != nil && self.Billing != harnessMeterLocal && self.Billing != harnessMeterPlan {
		budget = fmt.Sprintf(" | budget left %s (%s)", harnessMeterMoney(left.NanoUsd), left.Period)
	}
	elapsed := self.elapsedText()
	// the run's cached input and its share of all input so far, the run's h rounded down (entry 25 §50.5, Q-CACHE-1)
	cached := fmt.Sprintf("%s, %d%%", harnessMeterTokens(self.RunCachedTokens, inputUnit),
		InferCacheHitPercent(self.RunCachedTokens, self.RunInputTokens))
	if self.Clock != nil {
		elapsed = self.Clock.text()
	}
	if self.WorkingShare && self.ContextTokens != nil && self.ContextWindow > 0 {
		elapsed += fmt.Sprintf(" | working budget %d%%", InferCacheHitPercent(*self.ContextTokens, self.ContextWindow))
	}
	if self.TimingHint {
		elapsed += " | " + harnessMeterTimingHint
	}
	if self.CostLimitNanoUsd > 0 {
		elapsed += " | cost stop " + harnessMeterMoney(self.CostLimitNanoUsd)
	}
	for _, attempt := range self.Attempts {
		elapsed += fmt.Sprintf(" | attempt %d %s %s", attempt.Index, attempt.Status, harnessMeterMoney(attempt.NanoUsd))
	}
	if self.Attempt > 1 {
		elapsed += fmt.Sprintf(" | attempt %d", self.Attempt)
	}
	if self.MentorConsults > 0 {
		elapsed += fmt.Sprintf("\nmentor %d consults, %s", self.MentorConsults, harnessMeterMoney(self.MentorNanoUsd))
	}
	if self.Stalled > 0 && self.StallLimit > 0 {
		elapsed += fmt.Sprintf(" | no progress %d of %d", self.Stalled, self.StallLimit)
	}

	if self.Parallel != nil {
		elapsed += self.Parallel.text()
	}
	if 0 < self.Hedges {
		elapsed += fmt.Sprintf(" | hedges %d (%s)", self.Hedges, harnessMeterMoney(self.HedgeNanoUsd))
	}
	text := fmt.Sprintf(harnessMeterLinePrefix+"%s | context %s of %s | in %s (cached %s) out %s | %s%s | %s",
		self.turnText(), contextText, harnessMeterTokens(self.ContextWindow, 0),
		harnessMeterTokens(self.RunInputTokens, inputUnit), cached,
		harnessMeterTokens(self.RunOutputTokens, 0), charge, budget, elapsed)
	if 0 < self.ReviewerChecks {
		text += "\n" + harnessReviewMeterLine(self.ReviewerChecks, self.ReviewerNanoUsd)
	}
	return text
}

var harnessMeterLinePattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?m)(^|[\r\x{2028}\x{2029}])([ \t]*` +
		regexp.QuoteMeta(harnessMeterLinePrefix) + `[0-9]+(?: of [0-9,]+)? \| )`)
})

// Turn limits use grouped digits so the model reads the weak backstop as 1,000.
func harnessMeterCap(cap int) string {
	text := strconv.Itoa(cap)
	for split := len(text) - 3; split > 0; split -= 3 {
		text = text[:split] + "," + text[split:]
	}
	return text
}

// Some providers flatten tool text parts. Quote a reserved meter-looking line
// in trusted tool text before the renderer appends its own meter.
func harnessQuoteMeterLines(text string) string {
	if !strings.Contains(text, harnessMeterLinePrefix) {
		return text
	}
	return harnessMeterLinePattern().ReplaceAllString(text, "${1}> ${2}")
}

// Selects the largest decimal display unit the token count reaches.
func harnessMeterTokenUnit(tokens uint64) uint64 {
	switch {
	case tokens >= 1_000_000_000:
		return 1_000_000_000
	case tokens >= 1_000_000:
		return 1_000_000
	case tokens >= 1_000:
		return 1_000
	default:
		return 1
	}
}

// Formats tokens with a scale that keeps small counts legible.
func harnessMeterTokens(tokens uint64, unit uint64) string {
	if tokens == 0 {
		return "0"
	}
	if unit == 0 || tokens < unit/100 || (unit == 1_000 && tokens < 100) {
		unit = harnessMeterTokenUnit(tokens)
	}
	var suffix string
	precision := 2
	switch unit {
	case 1_000_000_000:
		suffix = "B"
	case 1_000_000:
		suffix = "M"
	case 1_000:
		suffix, precision = "K", 1
	default:
		return strconv.FormatUint(tokens, 10)
	}
	text := strconv.FormatFloat(float64(tokens)/float64(unit), 'f', precision, 64)
	return strings.TrimRight(strings.TrimRight(text, "0"), ".") + suffix
}

// Rounds nano-USD to cents and labels a positive amount that rounds to zero.
func harnessMeterMoney(nanoUsd uint64) string {
	const nanoUsdPerCent = 10_000_000
	cents := nanoUsd / nanoUsdPerCent
	if nanoUsd%nanoUsdPerCent >= nanoUsdPerCent/2 {
		cents += 1
	}
	if cents == 0 && nanoUsd != 0 {
		return "<$0.01"
	}
	return fmt.Sprintf("$%d.%02d", cents/100, cents%100)
}

// Device budget balances in nano-USD. A nil amount leaves that period unknown.
type harnessMeterBudgetBalances struct {
	runNanoUsd   *int64
	dayNanoUsd   *int64
	monthNanoUsd *int64
}

// Selects the smallest observed balance. A tie prefers the narrower period.
// Nil device amounts, including server-only counters, contribute no balance.
func harnessMeterBudget(run *HarnessBudget, spent uint64, left *harnessMeterBudgetBalances) *HarnessMeterBudget {
	var smallest *HarnessMeterBudget
	take := func(period string, room uint64) {
		if smallest == nil || room < smallest.NanoUsd {
			smallest = &HarnessMeterBudget{Period: period, NanoUsd: room}
		}
	}
	takeObserved := func(period string, observed *int64) {
		if observed != nil && 0 <= *observed {
			take(period, uint64(*observed))
		}
	}
	if run != nil && run.RunNanoUsd != 0 {
		take("run", run.RunNanoUsd-min(run.RunNanoUsd, spent))
	}
	if left != nil {
		takeObserved("run", left.runNanoUsd)
		takeObserved("day", left.dayNanoUsd)
		takeObserved("month", left.monthNanoUsd)
	}
	return smallest
}

// The selected catalog record establishes the billing path. The plan router
// supplies kind plan (§30.7), and the person's own store kind key; a zero charge establishes neither.
func harnessMeterBilling(entry *InferCatalogEntry) string {
	switch entry.Kind {
	case InferCatalogKindLocal:
		return harnessMeterLocal
	case InferCatalogKindPlan:
		return harnessMeterPlan
	case InferCatalogKindKey:
		if entry.Key == nil || entry.Key.Price == nil {
			return harnessMeterKeyUnpriced
		}
		return harnessMeterKey
	default:
		return harnessMeterCompute
	}
}

// A finished response's exact call usage and model properties. The assistant
// message keeps them before tools start, independently of the batch's outcome.
type harnessResponseUsage struct {
	Plan          string      `json:"plan,omitempty"`
	Hedges        uint64      `json:"hedges,omitempty"`
	HedgeNanoUsd  uint64      `json:"hedgeNanoUsd,omitempty"`
	ProviderMove  string      `json:"providerMove,omitempty"`
	Call          *InferUsage `json:"call,omitempty"`
	ContextWindow uint64      `json:"contextWindow"`
	Billing       string      `json:"billing"`
	RunNanoUsd    uint64      `json:"runNanoUsd"`
	// The run's counters as a response that called no tool ended. Any other's are on its tool results.
	Parallel *HarnessParallelMeter `json:"parallel,omitempty"`
}

// Reads the native usage snapshot stored on a message.
func harnessResponseUsageOf(message *HarnessPiMessage) *harnessResponseUsage {
	usage := &harnessResponseUsage{}
	if !message.object.decode(harnessResponseUsageMember, usage) {
		return nil
	}
	return usage
}

// Converts native inference usage to Pi counters and cost in dollars.
func harnessPiUsageOf(usage *InferUsage) *HarnessPiUsage {
	pi := &HarnessPiUsage{Input: int64(usage.InputTokens), Output: int64(usage.OutputTokens),
		CacheRead: int64(usage.CachedTokens), CacheWrite: int64(usage.CacheWriteTokens),
		TotalTokens: int64(usage.InputTokens + usage.OutputTokens)}
	if 0 < usage.ReasoningTokens {
		reasoning := int64(usage.ReasoningTokens)
		pi.Reasoning = &reasoning
	}
	pi.Cost.Total = float64(usage.ChargeNanoUsd) / 1e9
	return pi
}

// What has been observed over the run, including compaction and failed calls.
// An agent holds this under stateLock and restores it before opening the run.
type harnessMeterAccounting struct {
	// Set only when this agent observes the run from its start. A reopened journal
	// without the original entry model must not become an assumed plain baseline.
	entryModel   string
	completed    time.Time
	refined      bool
	charged      bool
	incomplete   bool
	previous     *HarnessParallelMeter
	hedges       uint64
	hedgeNanoUsd uint64
	started      time.Time
	// What the run did up to its last settled turn, nil where its journal says nothing of it.
	counts *AgentWorkCounts
	turns  uint64
	usage  InferUsage
}

// Adds available token counts and charge, saturating at their maximum.
func (self *harnessMeterAccounting) add(usage *InferUsage) {
	if usage == nil {
		return
	}
	self.usage.InputTokens += min(usage.InputTokens, math.MaxUint64-self.usage.InputTokens)
	self.usage.CachedTokens += min(usage.CachedTokens, math.MaxUint64-self.usage.CachedTokens)
	self.usage.CacheWriteTokens += min(usage.CacheWriteTokens, math.MaxUint64-self.usage.CacheWriteTokens)
	self.usage.CacheWriteLongTokens += min(usage.CacheWriteLongTokens, math.MaxUint64-self.usage.CacheWriteLongTokens)
	self.usage.OutputTokens += min(usage.OutputTokens, math.MaxUint64-self.usage.OutputTokens)
	self.usage.ChargeNanoUsd += min(usage.ChargeNanoUsd, math.MaxUint64-self.usage.ChargeNanoUsd)
}

// Counts a call's usage and any answered turn, returning the cumulative charge. A call whose charge has not come leaves
// the total unavailable rather than lower (QD-2032).
func (self *harnessAgent) countUsage(usage *InferUsage, answered bool) uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if usage == nil || usage.ChargeUnknown() {
		self.meter.incomplete = true
	} else {
		self.meter.charged = true
	}
	self.meter.add(usage)
	if answered {
		self.meter.turns += 1
	}
	return self.meter.usage.ChargeNanoUsd
}

// Reads the cumulative run charge in nano-USD.
func (self *harnessAgent) runCharge() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.meter.usage.ChargeNanoUsd
}

// Keeps the first start time as the origin for elapsed run time.
func (self *harnessAgent) startMeter(at time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.meter.started.IsZero() {
		self.meter.entryModel = self.model
		self.meter.started = at
	}
}

// When the run took its first prompt, zero before it did.
func (self *harnessAgent) meterStarted() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.meter.started
}

// Older messages held Pi's usage. Convert their cost back to the native unit
// once on reopen. New messages carry the integer usage directly.
func harnessLegacyUsage(usage *HarnessPiUsage) *InferUsage {
	if usage == nil {
		return nil
	}
	amount := math.Round(usage.Cost.Total * 1e9)
	infer := &InferUsage{InputTokens: uint64(max(usage.Input, 0)), CachedTokens: uint64(max(usage.CacheRead, 0)),
		CacheWriteTokens: uint64(max(usage.CacheWrite, 0)), OutputTokens: uint64(max(usage.Output, 0))}
	if 0 < amount && amount < float64(math.MaxUint64) {
		infer.ChargeNanoUsd = uint64(amount)
	}
	if usage.Reasoning != nil {
		infer.ReasoningTokens = uint64(max(*usage.Reasoning, 0))
	}
	return infer
}

// How many consults of its mentor the run's journal holds, and what they cost: the run's cap counts them over a restart.
func harnessRestoreConsults(nodes []*HarnessJournalNode) (count int, nanoUsd uint64) {
	for _, node := range nodes {
		if node == nil || node.Entry == nil || node.untrustedAccounting || node.Entry.Type() != HarnessPiEntryUsage || node.Entry.object.str("kind") != "mentor" {
			continue
		}
		count++
		usage := &InferUsage{}
		if node.Entry.object.decode(harnessResponseUsageMember, usage) {
			nanoUsd += min(usage.ChargeNanoUsd, math.MaxUint64-nanoUsd)
		}
	}
	return count, nanoUsd
}

// Restores totals from trusted journal entries in writer order, using settled results as checkpoints.
func harnessRestoreMeter(nodes []*HarnessJournalNode) harnessMeterAccounting {
	meter := harnessMeterAccounting{}
	nodes = slices.DeleteFunc(slices.Clone(nodes), func(node *HarnessJournalNode) bool {
		return node == nil || node.Entry == nil || node.untrustedAccounting
	})
	slices.SortStableFunc(nodes, func(a, b *HarnessJournalNode) int {
		return cmp.Compare(a.recordSequence, b.recordSequence)
	})
	for _, node := range nodes {
		entry := node.Entry
		if entry.Type() == HarnessPiEntryUsage {
			switch entry.object.str("kind") {
			case harnessCompactionUsageKind, "mentor", "judge", "protocol", "probe":
			default:
				continue
			}
			usage := &InferUsage{}
			if entry.object.decode(harnessResponseUsageMember, usage) {
				meter.add(usage)
			}
			continue
		}
		message := entry.Message()
		if message == nil {
			continue
		}
		switch message.Role() {
		case HarnessPiRoleUser:
			if meter.started.IsZero() {
				meter.started = entry.Timestamp()
			}
		case HarnessPiRoleAssistant:
			if response := harnessResponseUsageOf(message); response != nil {
				meter.add(response.Call)
				meter.hedges = max(meter.hedges, response.Hedges)
				meter.hedgeNanoUsd = max(meter.hedgeNanoUsd, response.HedgeNanoUsd)
				meter.usage.ChargeNanoUsd = max(meter.usage.ChargeNanoUsd, response.RunNanoUsd)
			} else {
				meter.add(harnessLegacyUsage(message.Usage()))
			}
			if parallel := message.ParallelMeter(); parallel != nil {
				meter.previous = parallel
			}
			switch message.StopReason() {
			case HarnessPiStopStop, HarnessPiStopLength, HarnessPiStopToolUse:
				meter.turns += 1
			}
		case HarnessPiRoleToolResult:
			// A settled result is also a durable checkpoint. It can carry
			// paid usage whose separate retry or compaction node was lost.
			if settled := message.TurnMeter(); settled != nil {
				if settled.Parallel != nil && meter.turns <= settled.Turn {
					meter.previous = settled.Parallel
				}
				if settled.Counts != nil {
					meter.counts = settled.Counts
				}
				meter.turns = max(meter.turns, settled.Turn)
				meter.hedges = max(meter.hedges, settled.Hedges)
				meter.hedgeNanoUsd = max(meter.hedgeNanoUsd, settled.HedgeNanoUsd)
				meter.usage.InputTokens = max(meter.usage.InputTokens, settled.RunInputTokens)
				meter.usage.CachedTokens = max(meter.usage.CachedTokens, settled.RunCachedTokens)
				meter.usage.OutputTokens = max(meter.usage.OutputTokens, settled.RunOutputTokens)
				meter.usage.ChargeNanoUsd = max(meter.usage.ChargeNanoUsd, settled.RunNanoUsd)
			}
		}
	}
	return meter
}

// Reads the budget observation after tool execution and captures the same
// counters that the usage event will publish once the result is journaled.
func (self *harnessAgent) settleMeter(ctx context.Context, response *harnessResponseUsage, promptTurn int) *HarnessTurnMeter {
	if response == nil {
		return nil
	}
	var left *harnessMeterBudgetBalances
	if response.Billing == harnessMeterCompute {
		left = self.observedMeterBudget(ctx)
	}
	at := self.harness.clock.Now()
	self.stateLock.Lock()
	meter := self.meter
	mentor := self.mentor
	self.stateLock.Unlock()
	settled := &HarnessTurnMeter{
		Turn: meter.turns, PromptTurn: promptTurn, TurnCap: max(0, self.turnCap()), ContextWindow: response.ContextWindow, Billing: response.Billing,
		Clock:    self.deadlineMeter(at),
		Parallel: self.parallelMeter(at),
		Hedges:   meter.hedges, HedgeNanoUsd: meter.hedgeNanoUsd,
		RunInputTokens: meter.usage.InputTokens, RunCachedTokens: meter.usage.CachedTokens,
		RunOutputTokens: meter.usage.OutputTokens, RunNanoUsd: meter.usage.ChargeNanoUsd,
		Counts: self.run.runCounts().settled(),
	}
	policy := self.amplifier.policy
	settled.WorkingShare = policy.MeterShare
	settled.Attempts = self.amplifier.parallel
	settled.TimingHint = policy.TimingHint && self.weakHarness()
	settled.MentorConsults = mentor.consults
	settled.MentorNanoUsd = mentor.chargeNanoUsd
	if self.reviewer != nil && self.reviewer.budget != nil {
		settled.ReviewerChecks, settled.ReviewerNanoUsd = self.reviewer.spent()
	}
	if self.amplifier.attempts > 1 {
		settled.Attempt = self.amplifier.attempts
	}
	if response.Call != nil {
		contextTokens := response.Call.InputTokens
		settled.ContextTokens = &contextTokens
	}
	if !meter.started.IsZero() {
		settled.ElapsedMs = max(0, at.Sub(meter.started).Milliseconds())
	}
	if response.Billing == harnessMeterKey {
		// the run's cap alone: no budget of the compute balance counts a key
		settled.BudgetLeft = harnessMeterBudget(self.spec.Budget, settled.RunNanoUsd, nil)
	}
	if response.Billing == harnessMeterCompute {
		settled.BudgetLeft = harnessMeterBudget(self.currentBudget(), settled.RunNanoUsd, left)
		settled.CostLimitNanoUsd = self.costStop(response.Billing)
		if cap := settled.CostLimitNanoUsd; cap > 0 {
			room := cap - min(cap, settled.RunNanoUsd)
			if settled.BudgetLeft == nil || room < settled.BudgetLeft.NanoUsd {
				settled.BudgetLeft = &HarnessMeterBudget{Period: "cost stop", NanoUsd: room}
			}
		}
	}
	if limit := self.noProgressLimit(); self.progress.stalled > 0 && limit > 0 {
		settled.Stalled = self.progress.stalled
		settled.StallLimit = limit
		if cause := self.progress.stallCause(); cause != nil {
			settled.StallKind, settled.StallCount = cause.kind, cause.count
			if _, _, ok := self.harness.tools.Tool(cause.tool, self.profile); ok && harnessPlainName(cause.tool) {
				settled.StallTool = cause.tool
			}
		}
	}
	return settled
}

// Has meter name the files that the session changed, where there are more of them than the model was told of. For a meter
// that the model reads: one made for the count alone would use them up.
func (self *harnessAgent) tellChanged(ctx context.Context, meter *HarnessTurnMeter) {
	if meter != nil {
		soFar := self.changedSoFar(ctx)
		meter.Changed, meter.ChangedMore, meter.Reopened = soFar.names, soFar.more, soFar.reopened
		meter.MovedCount, meter.DeletedCount = soFar.movedCount, soFar.deletedCount
	}
}

// Publishes available call usage with the settled meter when one exists.
func (self *harnessAgent) emitResponseUsage(model string, response *harnessResponseUsage, meter *HarnessTurnMeter) {
	if response == nil || response.Call == nil && meter == nil && response.ProviderMove == "" && response.Hedges == 0 {
		return
	}
	usage := &HarnessUsage{Model: model, RunNanoUsd: response.RunNanoUsd, TurnMeter: meter}
	if meter != nil {
		usage.RunNanoUsd = meter.RunNanoUsd
		usage.Parallel = meter.Parallel
	} else {
		usage.Parallel = self.parallelMeter(self.harness.clock.Now())
	}
	if call := response.Call; call != nil {
		usage.InputTokens, usage.OutputTokens = call.InputTokens, call.OutputTokens
		usage.CachedTokens, usage.ReasoningTokens = call.CachedTokens, call.ReasoningTokens
		usage.CacheWriteTokens, usage.CacheWriteLongTokens = call.CacheWriteTokens, call.CacheWriteLongTokens
		usage.ChargeNanoUsd = call.ChargeNanoUsd
		usage.CacheMiss = call.CacheMiss
		usage.DirectCharge = newInferDirectChargeNote(model, self.cardName(), call)
	}
	event := NewHarnessUsageEvent(usage)
	if response.ProviderMove != "" {
		event.SetField("providerMove", response.ProviderMove)
	}
	if 0 < response.Hedges {
		event.SetField("hedges", response.Hedges)
		event.SetField("hedgeNanoUsd", response.HedgeNanoUsd)
	}
	self.emit(event)
}
