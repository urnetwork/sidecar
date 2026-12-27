// {cmpo}, this hour's search outcome counts by class across all networks (DESIGN-COMPUTE §21.8, §14.4, compute-11;
// SRCH-M13-07): a device's unreported outcomes ride its next search authorization, or its daily report
// (SRCH-M13-09's POST compute/v1/search/outcomes), and the broker adds them at once to the hour's count of each class,
// the network seen in transit alone and kept nowhere: no field names a network, a sidecar or an agent. The hash's
// fields are <hour>:<class>, the hour its start in Unix seconds and the class §21.8's word, each outliving its last
// count by OutcomesKeyTtl, so compute_search_outcomes (SRCH-M13-09) moves a closed hour into
// compute_search_outcome_hour before its fields go. Each count is also urnetwork_compute_search_outcomes_total{class},
// which the monitor's failure rate reads (§14.7).
//
// The same counts by engine, and how often devices passed an engine over before paying it and why, are
// urnetwork_compute_search_engine_outcomes_total{engine, class} alone, the class an outcome's word or passed_ and the
// reason's: enough to see which engine fails, and kept in no store. An engine's outcomes past the report's totals are
// dropped, and a passed_ count past PassedReportMaxCount is taken as that many, so one device moves neither far. An
// engine that asks to be paid at an address the signed policy doesn't name alarms at once (search_payee_changed): every
// search passes it over until a new policy names the address.
//
// The script names KEYS[1] in every command, which sidecartest/crossslot reads. Safe for concurrent use.

package computeservice

import (
	"context"
	"strconv"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// The outcome counts' script. KEYS[1] {cmpo}. ARGV: the hour, the fields' ttl in ms, then the counts of ok,
// provider_error, timeout and refused. Answers ok.
var computeSearchOutcomesScript = &sidecar.RedisScript{
	Name: "compute_search_outcomes",
	Source: `
local function cs_int(value, what)
	if type(value) ~= 'string' or 16 < #value or not string.match(value, '^%d+$') then
		return error('compute search: ' .. what .. ' is no count')
	end
	return tonumber(value)
end
local hour = cs_int(ARGV[1], 'hour')
local ttl = cs_int(ARGV[2], 'ttl')
local classes = {'ok', 'provider_error', 'timeout', 'refused'}
for i = 1, 4 do
	local count = cs_int(ARGV[2 + i], classes[i])
	if 0 < count then
		local field = string.format('%.0f', hour) .. ':' .. classes[i]
		redis.call('HINCRBY', KEYS[1], field, count)
		redis.call('HPEXPIRE', KEYS[1], ttl, 'FIELDS', 1, field)
	end
end
return 'ok'
`,
}

// The field of an hour's class in {cmpo}: <hour>:<class>.
func computeSearchOutcomeField(hour time.Time, outcome model.ComputeSearchOutcome) string {
	return strconv.FormatInt(hour.Unix(), 10) + ":" + outcome.String()
}

// The counts of outcomes by class.
func computeSearchOutcomeClassCounts(outcomes *protocol.SearchOutcomes) map[model.ComputeSearchOutcome]int64 {
	return map[model.ComputeSearchOutcome]int64{
		model.ComputeSearchOutcomeOk:            int64(outcomes.GetOk()),
		model.ComputeSearchOutcomeProviderError: int64(outcomes.GetProviderError()),
		model.ComputeSearchOutcomeTimeout:       int64(outcomes.GetTimeout()),
		model.ComputeSearchOutcomeRefused:       int64(outcomes.GetRefused()),
	}
}

// Their total.
func computeSearchOutcomesTotal(outcomes *protocol.SearchOutcomes) int64 {
	total := int64(0)
	for _, count := range computeSearchOutcomeClassCounts(outcomes) {
		total += count
	}
	return total
}

// The hour now falls in, its start.
func (self *ComputeSearchSettings) outcomeHourAt(now time.Time) time.Time {
	return now.UTC().Truncate(self.OutcomeHour)
}

// {cmpo} and the outcomes' counter for one engine. Safe for concurrent use.
type computeSearchOutcomeCounts struct {
	engine   *ComputeEngine
	settings *ComputeSearchSettings
	counter  sidecar.MetricsCounter
	// by engine
	engineCounter sidecar.MetricsCounter
}

// The counts for engine, declaring the counter on its host's metrics.
func newComputeSearchOutcomeCounts(engine *ComputeEngine, settings *ComputeSearchSettings) *computeSearchOutcomeCounts {
	return &computeSearchOutcomeCounts{
		engine:   engine,
		settings: settings,
		counter:  engine.host.Metrics.Counter("urnetwork_compute_search_outcomes_total", "search outcome classes across all networks", "class"),
		engineCounter: engine.host.Metrics.Counter("urnetwork_compute_search_engine_outcomes_total",
			"search outcome classes by engine, and why devices passed one over before paying, across all networks", "engine", "class"),
	}
}

// The alarm of an engine whose payee the signed policy doesn't name.
const computeAlarmSearchPayeeChanged = "search_payee_changed"

// One count of an engine's.
type computeSearchEngineCount struct {
	engine string
	class  string
	count  int64
}

// The engines' counts of outcomes: of the engines this build knows, each once, none whose outcomes pass the totals (see
// the file header).
func (self *ComputeSearchSettings) engineCounts(outcomes *protocol.SearchOutcomes) []*computeSearchEngineCount {
	counts := []*computeSearchEngineCount{}
	left := computeSearchOutcomeClassCounts(outcomes)
	seen := map[string]bool{}
	for _, entry := range outcomes.GetEngines() {
		engine := entry.GetEngine()
		if _, _, known := computeSearchProviderOf(engine); !known || seen[engine] {
			continue
		}
		seen[engine] = true
		classes := map[model.ComputeSearchOutcome]int64{
			model.ComputeSearchOutcomeOk:            int64(entry.GetOk()),
			model.ComputeSearchOutcomeProviderError: int64(entry.GetProviderError()),
			model.ComputeSearchOutcomeTimeout:       int64(entry.GetTimeout()),
			model.ComputeSearchOutcomeRefused:       int64(entry.GetRefused()),
		}
		for _, outcome := range model.ComputeSearchOutcomes {
			count := min(classes[outcome], left[outcome])
			left[outcome] -= count
			if 0 < count {
				counts = append(counts, &computeSearchEngineCount{engine: engine, class: outcome.String(), count: count})
			}
		}
		for _, passed := range []*struct {
			reason string
			count  uint32
		}{
			{reason: sidecar.WebSearchPassedUnavailable, count: entry.GetPassedUnavailable()},
			{reason: sidecar.WebSearchPassedRefused, count: entry.GetPassedRefused()},
			{reason: sidecar.WebSearchPassedRateLimited, count: entry.GetPassedRateLimited()},
			{reason: sidecar.WebSearchPassedPrice, count: entry.GetPassedPrice()},
			{reason: sidecar.WebSearchPassedPayee, count: entry.GetPassedPayee()},
			{reason: sidecar.WebSearchPassedOffer, count: entry.GetPassedOffer()},
			{reason: sidecar.WebSearchPassedClosed, count: entry.GetPassedClosed()},
		} {
			if count := min(int64(passed.count), int64(self.PassedReportMaxCount)); 0 < count {
				counts = append(counts, &computeSearchEngineCount{engine: engine, class: "passed_" + passed.reason, count: count})
			}
		}
	}
	return counts
}

// Counts outcomes' engines, alarming where one asks to be paid at an address the policy doesn't name.
func (self *computeSearchOutcomeCounts) addEngines(outcomes *protocol.SearchOutcomes) {
	for _, count := range self.settings.engineCounts(outcomes) {
		self.engineCounter.Add(float64(count.count), count.engine, count.class)
		if count.class == "passed_"+sidecar.WebSearchPassedPayee {
			self.engine.alarm(computeAlarmSearchPayeeChanged, "a device passed web search's %s over %d times: it asks to be paid at an address the signed policy doesn't name", count.engine, count.count)
		}
	}
}

// Adds outcomes to the hour of now, across all networks, and to the engines' counters. Nothing to add writes nothing.
func (self *computeSearchOutcomeCounts) add(ctx context.Context, outcomes *protocol.SearchOutcomes, now time.Time) error {
	if outcomes == nil {
		return nil
	}
	if computeSearchOutcomesTotal(outcomes) == 0 {
		self.addEngines(outcomes)
		return nil
	}
	key := ComputeSearchOutcomesRedisKey()
	redis, err := self.engine.MainRedis(key)
	if err != nil {
		return err
	}
	counts := computeSearchOutcomeClassCounts(outcomes)
	args := []string{
		strconv.FormatInt(self.settings.outcomeHourAt(now).Unix(), 10),
		strconv.FormatInt(max(1, self.settings.OutcomesKeyTtl.Milliseconds()), 10),
	}
	for _, outcome := range model.ComputeSearchOutcomes {
		args = append(args, strconv.FormatInt(counts[outcome], 10))
	}
	if _, err := redis.RunScript(ctx, computeSearchOutcomesScript, []string{key}, args); err != nil {
		return err
	}
	for _, outcome := range model.ComputeSearchOutcomes {
		if count := counts[outcome]; 0 < count {
			self.counter.Add(float64(count), outcome.String())
		}
	}
	self.addEngines(outcomes)
	return nil
}
