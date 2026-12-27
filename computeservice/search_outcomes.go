// Web search's outcomes (DESIGN-COMPUTE §21.8's Outcomes and the engines' failure rate, §14.3, §14.5, §14.7, D-SRCH-9,
// compute-11; SRCH-M13-09): what a device says of each search it paid for, by class alone, and what the broker makes
// of them, never kept by network, sidecar or agent.
//
//	route   POST compute/v1/search/outcomes: a device's unreported counts, sent once a day when it searches no more
//	        (its next authorization carries them otherwise, search_admit.go). At most one report a device each
//	        OutcomesReportInterval, the rest rate_limited until the next UTC day: held by each broker instance in
//	        memory alone, by a hash of the sidecar and the day, never in a store. A report whose total passes the
//	        network's searches over the last OutcomesReportReach is dropped whole and alarms, as a modified client's
//	        would be; the rest are added at once to {cmpo}'s hour across all networks. The network is seen in transit
//	        alone. The device's answer is an empty 200 either way, so an honest device clears its counts
//	job     compute_search_outcomes, hourly: each closed hour of {cmpo}, once it closed OutcomesMoveAfter ago, is taken
//	        out of {cmpo} by one script and added to compute_search_outcome_hour, and its failure rate computed:
//	        provider_error, timeout and refused over all of the hour's searches. An hour above FailurePageBasisPoints
//	        of at least FailurePageMinCount searches pages through the monitor's compute-search-failure-rate rule over
//	        urnetwork_compute_search_outcomes_total, which the counts already feed (search_outcome_counts.go); the job
//	        keeps the durable rows the owner's monthly report reads
//	review  ComputeSearchFailureReview: from the hourly rows, each UTC day's rate for the owner's monthly report, the
//	        month's, and whether the owner's review of alternatives opens: a month above FailureReviewBasisPoints, or
//	        FailureReviewPageHours paging hours within FailureReviewWeek
//
// A take whose add fails is put back into {cmpo} for the next run; a process that stops between the two loses that
// hour's counts, the one way this undercounts, which the review phase may close with a two-phase move. Nothing here
// logs a network, a sidecar or a count by either. Safe for concurrent use.

package computeservice

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

func init() {
	registerComputeRoutes(map[string]ComputeHandler{
		ComputeRouteSearchOutcomes: computeSearchOutcomesHandler,
	})
}

// The route's refusal reasons, and the alarms the outcomes raise.
const (
	ComputeSearchRateLimitedReasonOutcomes = "outcomes_daily"
	computeAlarmSearchOutcomesDropped      = "search_outcomes_dropped"
	computeAlarmSearchOutcomesLost         = "search_outcomes_lost"
)

// The script that takes one hour's counts out of {cmpo}. KEYS[1] {cmpo}. ARGV[1] the hour, its start in Unix seconds.
// Answers the counts of ok, provider_error, timeout and refused, each field deleted as it is read.
var computeSearchOutcomesTakeScript = &sidecar.RedisScript{
	Name: "compute_search_outcomes_take",
	Source: `
local function cs_int(value, what)
	if type(value) ~= 'string' or 16 < #value or not string.match(value, '^%d+$') then
		return error('compute search: ' .. what .. ' is no count')
	end
	return tonumber(value)
end
local hour = string.format('%.0f', cs_int(ARGV[1], 'hour'))
local classes = {'ok', 'provider_error', 'timeout', 'refused'}
local counts = {}
for i = 1, 4 do
	local field = hour .. ':' .. classes[i]
	local value = redis.call('HGET', KEYS[1], field)
	if value then
		counts[i] = string.format('%.0f', cs_int(value, classes[i]))
		redis.call('HDEL', KEYS[1], field)
	else
		counts[i] = '0'
	end
end
return counts
`,
}

// The devices that reported today, by a hash of the sidecar and the day: one broker instance's, in memory alone.
type computeSearchOutcomeReports struct {
	settings  *ComputeSearchSettings
	stateLock sync.Mutex
	day       time.Time
	reported  map[[sha256.Size]byte]bool
}

// The key a device's day is held under: no sidecar id is kept, only this hash, gone at the day's end.
func computeSearchOutcomeReportKey(sidecarId sidecar.Id, day time.Time) [sha256.Size]byte {
	return sha256.Sum256(append(append([]byte("compute search outcomes "), sidecarId[:]...), strconv.FormatInt(day.Unix(), 10)...))
}

// Takes sidecarId's report for the interval now falls in: false where it reported already, or where the instance
// holds as many devices as it may, which refuses rather than forgets.
func (self *computeSearchOutcomeReports) take(sidecarId sidecar.Id, now time.Time) bool {
	day := now.UTC().Truncate(self.settings.OutcomesReportInterval)
	key := computeSearchOutcomeReportKey(sidecarId, day)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.day.Equal(day) || self.reported == nil {
		self.day, self.reported = day, map[[sha256.Size]byte]bool{}
	}
	if self.reported[key] || self.settings.CacheMaxCount <= len(self.reported) {
		return false
	}
	self.reported[key] = true
	return true
}

// Gives a report back, after a step that could not tell, so the device may report again.
func (self *computeSearchOutcomeReports) giveBack(sidecarId sidecar.Id, now time.Time) {
	day := now.UTC().Truncate(self.settings.OutcomesReportInterval)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.day.Equal(day) {
		delete(self.reported, computeSearchOutcomeReportKey(sidecarId, day))
	}
}

// The route's handler (see the file header).
func computeSearchOutcomesHandler(request *ComputeRequest) {
	admission := request.engine.search
	if admission == nil {
		request.Unavailable()
		return
	}
	body := &protocol.ComputeSearchOutcomesRequest{}
	if !request.ReadMessage(body) {
		return
	}
	if refusal := admission.reportOutcomes(request.Ctx, request.Caller, body.GetOutcomes()); refusal != nil {
		request.Refuse(refusal)
		return
	}
	request.Reply(nil)
}

// One device's report (see the file header): nil once taken or dropped whole, the refusal otherwise.
func (self *ComputeSearchAdmission) reportOutcomes(ctx context.Context, caller *ComputeCaller, outcomes *protocol.SearchOutcomes) *ComputeRefusal {
	if caller == nil {
		return NewComputeRefusal(ComputeRefusalUnavailable)
	}
	total := computeSearchOutcomesTotal(outcomes)
	if total == 0 && len(outcomes.GetEngines()) == 0 {
		return nil
	}
	now := self.engine.clock.Now()
	if !self.outcomeReports.take(caller.SidecarId, now) {
		next := now.UTC().Truncate(self.settings.OutcomesReportInterval).Add(self.settings.OutcomesReportInterval)
		return &ComputeRefusal{Code: ComputeRefusalRateLimited, Reason: ComputeSearchRateLimitedReasonOutcomes, RetryAfter: next.Sub(now)}
	}
	searches, err := self.ledger().SearchCount(ctx, caller.NetworkId, now.Add(-self.settings.OutcomesReportReach))
	if err != nil {
		self.outcomeReports.giveBack(caller.SidecarId, now)
		return NewComputeRefusal(ComputeRefusalUnavailable)
	}
	if searches < total {
		// more outcomes than the network searched: a modified client's counts, dropped whole
		self.engine.alarm(computeAlarmSearchOutcomesDropped, "a device's daily search outcomes passed the network's searches")
		return nil
	}
	if err := self.outcomes.add(ctx, outcomes, now); err != nil {
		self.outcomeReports.giveBack(caller.SidecarId, now)
		return NewComputeRefusal(ComputeRefusalUnavailable)
	}
	return nil
}

// compute_search_outcome_hour, over the Env or a test's.
type computeSearchOutcomeHourStore interface {
	// Adds counts to hour's rows.
	Add(ctx context.Context, hour time.Time, counts map[model.ComputeSearchOutcome]int64) error
	// Every row from from to before to, by hour.
	Range(ctx context.Context, from time.Time, to time.Time) (map[time.Time]map[model.ComputeSearchOutcome]int64, error)
}

// The real store.
type envComputeSearchOutcomeHourStore struct {
	env operator.Env
}

// See computeSearchOutcomeHourStore.
func (self *envComputeSearchOutcomeHourStore) Add(ctx context.Context, hour time.Time, counts map[model.ComputeSearchOutcome]int64) error {
	return model.ComputeSearchOutcomeHourAdd(self.env, ctx, hour, counts)
}

// See computeSearchOutcomeHourStore.
func (self *envComputeSearchOutcomeHourStore) Range(ctx context.Context, from time.Time, to time.Time) (map[time.Time]map[model.ComputeSearchOutcome]int64, error) {
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	hours := map[time.Time]map[model.ComputeSearchOutcome]int64{}
	err = db.Db(ctx, func(conn operator.DbConn) error {
		clear(hours)
		rows, err := conn.Query(ctx, `
			SELECT hour_time, outcome, count FROM compute_search_outcome_hour
			WHERE $1 <= hour_time AND hour_time < $2
		`, from.UTC(), to.UTC())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var hour time.Time
			var outcome int16
			var count int64
			if err := rows.Scan(&hour, &outcome, &count); err != nil {
				return err
			}
			hour = hour.UTC()
			if hours[hour] == nil {
				hours[hour] = map[model.ComputeSearchOutcome]int64{}
			}
			hours[hour][model.ComputeSearchOutcome(outcome)] += count
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return hours, nil
}

// An hour's failure rate: provider_error, timeout and refused over all, in basis points; zero for an hour of none.
func ComputeSearchFailureBasisPoints(counts map[model.ComputeSearchOutcome]int64) (failed int64, total int64, basisPoints int64) {
	for _, outcome := range model.ComputeSearchOutcomes {
		total += counts[outcome]
		if outcome != model.ComputeSearchOutcomeOk {
			failed += counts[outcome]
		}
	}
	if total == 0 {
		return failed, total, 0
	}
	return failed, total, failed * 10_000 / total
}

// Whether an hour of counts pages under settings: above FailurePageBasisPoints of at least FailurePageMinCount
// searches.
func (self *ComputeSearchSettings) failurePages(counts map[model.ComputeSearchOutcome]int64) bool {
	failed, total, _ := ComputeSearchFailureBasisPoints(counts)
	return int64(self.FailurePageMinCount) <= total && int64(self.FailurePageBasisPoints)*total < failed*10_000
}

// What the outcomes job runs on: the search jobs' args, and the Redis {cmpo} lives on.
type ComputeSearchOutcomesJobArgs struct {
	ComputeSearchJobArgs
	// The main Redis {cmpo} lives on; nil: the Env's.
	Redis sidecar.Redis

	// A test's hourly rows, in place of the Env's.
	testHours computeSearchOutcomeHourStore
}

// compute_search_outcomes' run. See the file header.
type ComputeSearchOutcomesJob struct {
	computeSearchJob
	redis sidecar.Redis
	hours computeSearchOutcomeHourStore
}

// compute_search_outcomes over args: settings that do not validate, or no Redis, refuse it.
func NewComputeSearchOutcomesJob(args *ComputeSearchOutcomesJobArgs) (*ComputeSearchOutcomesJob, error) {
	if args == nil {
		args = &ComputeSearchOutcomesJobArgs{}
	}
	job, err := newComputeSearchJob(&args.ComputeSearchJobArgs)
	if err != nil {
		return nil, err
	}
	redis := args.Redis
	if redis == nil {
		if redis, err = job.env.Redis(); err != nil {
			return nil, err
		}
	}
	var hours computeSearchOutcomeHourStore = &envComputeSearchOutcomeHourStore{env: job.env}
	if args.testHours != nil {
		hours = args.testHours
	}
	return &ComputeSearchOutcomesJob{computeSearchJob: *job, redis: redis, hours: hours}, nil
}

// One hour the job moved.
type ComputeSearchOutcomeHour struct {
	Hour   time.Time
	Counts map[model.ComputeSearchOutcome]int64
	// Its failure rate, in basis points, and whether it pages.
	FailureBasisPoints int64
	Pages              bool
}

// What one run did.
type ComputeSearchOutcomesResult struct {
	Hours []*ComputeSearchOutcomeHour
	// Hours whose counts could not be added this run, put back for the next.
	FailedCount int
}

// The hours {cmpo} holds, from its fields' names.
func computeSearchOutcomeFieldHours(fields map[string][]byte) []time.Time {
	hours := []time.Time{}
	seen := map[int64]bool{}
	for field := range fields {
		for _, outcome := range model.ComputeSearchOutcomes {
			text, found := strings.CutSuffix(field, ":"+outcome.String())
			if !found {
				continue
			}
			hourS, err := strconv.ParseInt(text, 10, 64)
			if err != nil || seen[hourS] {
				continue
			}
			seen[hourS] = true
			hours = append(hours, time.Unix(hourS, 0).UTC())
		}
	}
	slices.SortFunc(hours, func(a time.Time, b time.Time) int { return a.Compare(b) })
	return hours
}

// One run (see the file header): every hour of {cmpo} that closed OutcomesMoveAfter ago, oldest first.
func (self *ComputeSearchOutcomesJob) Run(ctx context.Context) (*ComputeSearchOutcomesResult, error) {
	now := self.clock.Now()
	key := ComputeSearchOutcomesRedisKey()
	fields, err := self.redis.HashGetAll(ctx, key)
	if err != nil {
		return nil, err
	}
	result := &ComputeSearchOutcomesResult{}
	var firstErr error
	for _, hour := range computeSearchOutcomeFieldHours(fields) {
		if now.Before(hour.Add(self.settings.OutcomeHour + self.settings.OutcomesMoveAfter)) {
			continue
		}
		reply, err := self.redis.RunScript(ctx, computeSearchOutcomesTakeScript, []string{key}, []string{strconv.FormatInt(hour.Unix(), 10)})
		if err != nil {
			return result, err
		}
		counts, err := computeSearchOutcomeTakeCounts(reply)
		if err != nil {
			return result, err
		}
		if err := self.hours.Add(ctx, hour, counts); err != nil {
			result.FailedCount += 1
			if firstErr == nil {
				firstErr = err
			}
			if err := self.putBack(ctx, hour, counts); err != nil {
				self.alarm(computeAlarmSearchOutcomesLost, "an hour's search outcome counts were neither kept nor put back")
			}
			continue
		}
		_, _, basisPoints := ComputeSearchFailureBasisPoints(counts)
		moved := &ComputeSearchOutcomeHour{Hour: hour, Counts: counts, FailureBasisPoints: basisPoints, Pages: self.settings.failurePages(counts)}
		result.Hours = append(result.Hours, moved)
	}
	return result, firstErr
}

// The take script's answer as counts by class.
func computeSearchOutcomeTakeCounts(reply *sidecar.RedisReply) (map[model.ComputeSearchOutcome]int64, error) {
	if reply == nil || reply.Kind != sidecar.RedisReplyArray || len(reply.Replies) != len(model.ComputeSearchOutcomes) {
		return nil, errors.New("compute search: the outcomes' take answered no counts")
	}
	counts := map[model.ComputeSearchOutcome]int64{}
	for i, outcome := range model.ComputeSearchOutcomes {
		count, err := strconv.ParseInt(string(reply.Replies[i].Bulk), 10, 64)
		if err != nil || count < 0 {
			return nil, errors.New("compute search: the outcomes' take answered no counts")
		}
		counts[outcome] = count
	}
	return counts, nil
}

// Puts an hour's counts back into {cmpo}, for the next run.
func (self *ComputeSearchOutcomesJob) putBack(ctx context.Context, hour time.Time, counts map[model.ComputeSearchOutcome]int64) error {
	args := []string{strconv.FormatInt(hour.Unix(), 10), strconv.FormatInt(max(1, self.settings.OutcomesKeyTtl.Milliseconds()), 10)}
	for _, outcome := range model.ComputeSearchOutcomes {
		args = append(args, strconv.FormatInt(counts[outcome], 10))
	}
	_, err := self.redis.RunScript(ctx, computeSearchOutcomesScript, []string{ComputeSearchOutcomesRedisKey()}, args)
	return err
}

// One UTC day's failure rate, for the owner's monthly report.
type ComputeSearchFailureDay struct {
	Day                time.Time
	Searches           int64
	Failed             int64
	FailureBasisPoints int64
	// Hours of the day that paged.
	PagingHours int
}

// The owner's monthly view of Parallel's failure rate (§21.8, CO-30).
type ComputeSearchFailureReviewResult struct {
	Days               []*ComputeSearchFailureDay
	Searches           int64
	Failed             int64
	FailureBasisPoints int64
	// The most paging hours in any FailureReviewWeek of the month, and whether the review of alternatives opens.
	WeekPagingHours int
	ReviewDue       bool
}

// The month from monthStart's (a UTC month's first midnight) failure rates (see the file header).
func (self *ComputeSearchOutcomesJob) FailureReview(ctx context.Context, monthStart time.Time) (*ComputeSearchFailureReviewResult, error) {
	monthStart = monthStart.UTC()
	if !monthStart.Equal(time.Date(monthStart.Year(), monthStart.Month(), 1, 0, 0, 0, 0, time.UTC)) {
		return nil, fmt.Errorf("compute search: a failure review starts at a UTC month's start")
	}
	monthEnd := monthStart.AddDate(0, 1, 0)
	hours, err := self.hours.Range(ctx, monthStart, monthEnd)
	if err != nil {
		return nil, err
	}
	return ComputeSearchFailureReview(self.settings, monthStart, hours), nil
}

// The review over a month's hourly rows (see the file header): a pure function of the rows.
func ComputeSearchFailureReview(settings *ComputeSearchSettings, monthStart time.Time, hours map[time.Time]map[model.ComputeSearchOutcome]int64) *ComputeSearchFailureReviewResult {
	result := &ComputeSearchFailureReviewResult{}
	monthEnd := monthStart.AddDate(0, 1, 0)
	pagingHours := []time.Time{}
	for day := monthStart; day.Before(monthEnd); day = day.AddDate(0, 0, 1) {
		summary := &ComputeSearchFailureDay{Day: day}
		for hour := day; hour.Before(day.AddDate(0, 0, 1)); hour = hour.Add(settings.OutcomeHour) {
			counts := hours[hour]
			failed, total, _ := ComputeSearchFailureBasisPoints(counts)
			summary.Searches += total
			summary.Failed += failed
			if settings.failurePages(counts) {
				summary.PagingHours += 1
				pagingHours = append(pagingHours, hour)
			}
		}
		if 0 < summary.Searches {
			summary.FailureBasisPoints = summary.Failed * 10_000 / summary.Searches
		}
		result.Days = append(result.Days, summary)
		result.Searches += summary.Searches
		result.Failed += summary.Failed
	}
	if 0 < result.Searches {
		result.FailureBasisPoints = result.Failed * 10_000 / result.Searches
	}
	for i, start := range pagingHours {
		count := 0
		for _, hour := range pagingHours[i:] {
			if hour.Before(start.Add(settings.FailureReviewWeek)) {
				count += 1
			}
		}
		result.WeekPagingHours = max(result.WeekPagingHours, count)
	}
	result.ReviewDue = int64(settings.FailureReviewBasisPoints)*result.Searches < result.Failed*10_000 ||
		settings.FailureReviewPageHours <= result.WeekPagingHours
	return result
}
