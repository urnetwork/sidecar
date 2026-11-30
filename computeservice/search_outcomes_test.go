package computeservice

// Web search's outcomes (SRCH-M13-09; DESIGN-COMPUTE §21.8, §14.3, §14.5, compute-11): the daily report's route on the
// broker's search fixture, the hourly job that moves {cmpo} into its rows, and Parallel's failure rate.

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// compute_search_outcomes_take, as its Lua does: each of the hour's four fields read and deleted.
func twinComputeSearchOutcomesTake(call *sidecartest.FakeRedisScriptCall) (*sidecar.RedisReply, error) {
	key := call.Keys[0]
	hour, err := twinComputeSearchCount(call.Args[0], "hour")
	if err != nil {
		return nil, err
	}
	counts := []string{}
	for _, class := range []string{"ok", "provider_error", "timeout", "refused"} {
		field := strconv.FormatInt(hour, 10) + ":" + class
		value, found, err := twinComputeSearchField(call, key, field)
		if err != nil {
			return nil, err
		}
		if !found {
			counts = append(counts, "0")
			continue
		}
		count, err := twinComputeSearchCount(value, class)
		if err != nil {
			return nil, err
		}
		counts = append(counts, strconv.FormatInt(count, 10))
		if err := call.HashDelete(key, []string{field}); err != nil {
			return nil, err
		}
	}
	return twinComputeSearchBulks(counts...), nil
}

// compute_search_outcome_hour in memory: what the job adds, by hour, and a fault it answers while set.
type fakeComputeSearchOutcomeHours struct {
	stateLock sync.Mutex
	hours     map[time.Time]map[model.ComputeSearchOutcome]int64
	failing   error
}

func newFakeComputeSearchOutcomeHours() *fakeComputeSearchOutcomeHours {
	return &fakeComputeSearchOutcomeHours{hours: map[time.Time]map[model.ComputeSearchOutcome]int64{}}
}

func (self *fakeComputeSearchOutcomeHours) Add(ctx context.Context, hour time.Time, counts map[model.ComputeSearchOutcome]int64) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failing != nil {
		return self.failing
	}
	if self.hours[hour] == nil {
		self.hours[hour] = map[model.ComputeSearchOutcome]int64{}
	}
	for outcome, count := range counts {
		self.hours[hour][outcome] += count
	}
	return nil
}

func (self *fakeComputeSearchOutcomeHours) Range(ctx context.Context, from time.Time, to time.Time) (map[time.Time]map[model.ComputeSearchOutcome]int64, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	hours := map[time.Time]map[model.ComputeSearchOutcome]int64{}
	for hour, counts := range self.hours {
		if !hour.Before(from) && hour.Before(to) {
			hours[hour] = counts
		}
	}
	return hours, nil
}

// A daily report as the device sends it, as token's sidecar.
func (self *computeSearchFixture) reportOutcomes(token string, outcomes *protocol.SearchOutcomes) int {
	self.t.Helper()
	body, err := proto.Marshal(&protocol.ComputeSearchOutcomesRequest{Outcomes: outcomes})
	if err != nil {
		self.t.Fatal(err)
	}
	if token == "" {
		token = self.token()
	}
	return self.serve(http.MethodPost, "/v1/search/outcomes", token, string(body), nil).Code
}

// {cmpo}'s fields.
func (self *computeSearchFixture) outcomeFields() map[string]int64 {
	self.t.Helper()
	fields, err := self.redis.HashGetAll(context.Background(), ComputeSearchOutcomesRedisKey())
	if err != nil {
		self.t.Fatal(err)
	}
	counts := map[string]int64{}
	for field, value := range fields {
		count, err := strconv.ParseInt(string(value), 10, 64)
		if err != nil {
			self.t.Fatal(err)
		}
		counts[field] = count
	}
	return counts
}

// The outcomes job over the fixture's Redis and clock, its rows hours.
func (self *computeSearchFixture) outcomesJob(hours computeSearchOutcomeHourStore) *ComputeSearchOutcomesJob {
	self.t.Helper()
	self.redis.RegisterScript(computeSearchOutcomesTakeScript.Name, twinComputeSearchOutcomesTake)
	job, err := NewComputeSearchOutcomesJob(&ComputeSearchOutcomesJobArgs{
		ComputeSearchJobArgs: ComputeSearchJobArgs{Clock: self.clock, Metrics: self.metrics},
		Redis:                self.redis,
		testHours:            hours,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return job
}

// Two networks' reports add to one hour's counts by class, across all networks, with no network in {cmpo}; the job
// moves the closed hour into its rows and out of {cmpo}.
func TestSearchOutcomesHourlyAcrossNetworks(t *testing.T) {
	fixture := newComputeSearchFixture(t, nil)
	secondNetwork, secondToken := fixture.addNetwork("second")
	for i := 0; i < 5; i++ {
		fixture.ledger.plant(fixture.networkId, fixture.clock.Now())
		fixture.ledger.plant(secondNetwork, fixture.clock.Now())
	}
	if code := fixture.reportOutcomes("", &protocol.SearchOutcomes{Ok: 3, Timeout: 1}); code != http.StatusOK {
		t.Fatalf("the first report answered %d", code)
	}
	if code := fixture.reportOutcomes(secondToken, &protocol.SearchOutcomes{Ok: 2, ProviderError: 1}); code != http.StatusOK {
		t.Fatalf("the second report answered %d", code)
	}
	hour := fixture.clock.Now().UTC().Truncate(time.Hour)
	hourText := strconv.FormatInt(hour.Unix(), 10)
	fields := fixture.outcomeFields()
	if fields[hourText+":ok"] != 5 || fields[hourText+":timeout"] != 1 || fields[hourText+":provider_error"] != 1 || len(fields) != 3 {
		t.Fatalf("{cmpo} holds %v", fields)
	}
	for _, networkId := range []sidecar.Id{fixture.networkId, secondNetwork} {
		for key, value := range fixture.dumpRedis() {
			if strings.Contains(key, networkId.String()) && strings.Contains(key, "cmpo") || strings.Contains(string(value), networkId.String()) && strings.Contains(key, "cmpo") {
				t.Fatalf("{cmpo} names a network: %s", key)
			}
		}
	}

	hours := newFakeComputeSearchOutcomeHours()
	job := fixture.outcomesJob(hours)
	// the hour still open, and closed less than OutcomesMoveAfter ago: nothing moves
	for _, advance := range []time.Duration{0, time.Hour} {
		fixture.clock.Advance(advance)
		result, err := job.Run(context.Background())
		if err != nil || len(result.Hours) != 0 {
			t.Fatalf("an hour moved early: %+v %v", result, err)
		}
	}
	fixture.clock.Advance(time.Hour)
	result, err := job.Run(context.Background())
	if err != nil || len(result.Hours) != 1 || !result.Hours[0].Hour.Equal(hour) {
		t.Fatalf("the job moved %+v (%v)", result, err)
	}
	moved := hours.hours[hour]
	if moved[model.ComputeSearchOutcomeOk] != 5 || moved[model.ComputeSearchOutcomeTimeout] != 1 || moved[model.ComputeSearchOutcomeProviderError] != 1 {
		t.Fatalf("the hour's rows are %v", moved)
	}
	if fields := fixture.outcomeFields(); len(fields) != 0 {
		t.Fatalf("{cmpo} kept %v after the move", fields)
	}
	if again, err := job.Run(context.Background()); err != nil || len(again.Hours) != 0 {
		t.Fatalf("a second run moved %+v", again)
	}
}

// At most one report a device a day, the rest rate_limited until the next UTC day; another device of the network still
// reports; a report the store could not take is given back.
func TestSearchOutcomesOncePerDay(t *testing.T) {
	fixture := newComputeSearchFixture(t, nil)
	for i := 0; i < 10; i++ {
		fixture.ledger.plant(fixture.networkId, fixture.clock.Now())
	}
	if code := fixture.reportOutcomes("", &protocol.SearchOutcomes{Ok: 1}); code != http.StatusOK {
		t.Fatalf("a first report answered %d", code)
	}
	body, err := proto.Marshal(&protocol.ComputeSearchOutcomesRequest{Outcomes: &protocol.SearchOutcomes{Ok: 1}})
	if err != nil {
		t.Fatal(err)
	}
	recorder := fixture.serve(http.MethodPost, "/v1/search/outcomes", fixture.token(), string(body), nil)
	requireComputeSearchRefusal(t, recorder, ComputeRefusalRateLimited, ComputeSearchRateLimitedReasonOutcomes)
	nextDay := fixture.clock.Now().UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
	if retry := recorder.Header().Get("Retry-After"); retry != strconv.Itoa(int(nextDay.Sub(fixture.clock.Now()).Seconds())) {
		t.Fatalf("Retry-After %q, want the seconds to the next UTC day", retry)
	}
	_, otherToken := fixture.addDevice(fixture.networkId, "other device")
	if code := fixture.reportOutcomes(otherToken, &protocol.SearchOutcomes{Refused: 1}); code != http.StatusOK {
		t.Fatalf("another device's report answered %d", code)
	}
	// an empty report takes nothing and is never refused
	if code := fixture.reportOutcomes("", &protocol.SearchOutcomes{}); code != http.StatusOK {
		t.Fatalf("an empty report answered %d", code)
	}
	fixture.clock.Advance(nextDay.Sub(fixture.clock.Now()))
	fixture.ledger.plant(fixture.networkId, fixture.clock.Now())
	if code := fixture.reportOutcomes("", &protocol.SearchOutcomes{Ok: 1}); code != http.StatusOK {
		t.Fatalf("the next day's report answered %d", code)
	}
}

// A report whose total passes the network's searches over the last two days is dropped whole, counted nowhere and
// alarmed, the device still answered 200 so it clears its counts.
func TestSearchOutcomesCapped(t *testing.T) {
	fixture := newComputeSearchFixture(t, nil)
	fixture.ledger.plant(fixture.networkId, fixture.clock.Now().Add(-49*time.Hour))
	fixture.ledger.plant(fixture.networkId, fixture.clock.Now().Add(-47*time.Hour))
	fixture.ledger.plant(fixture.networkId, fixture.clock.Now().Add(-time.Hour))
	// two searches within the last two days, the one 49 hours ago outside them
	if code := fixture.reportOutcomes("", &protocol.SearchOutcomes{Ok: 1, Timeout: 1}); code != http.StatusOK {
		t.Fatalf("a report within the cap answered %d", code)
	}
	_, otherToken := fixture.addDevice(fixture.networkId, "other device")
	if code := fixture.reportOutcomes(otherToken, &protocol.SearchOutcomes{Ok: 2, Refused: 1}); code != http.StatusOK {
		t.Fatalf("a dropped report answered %d", code)
	}
	fields := fixture.outcomeFields()
	total := int64(0)
	for _, count := range fields {
		total += count
	}
	if total != 2 {
		t.Fatalf("{cmpo} counts %d, want the first report's 2 alone", total)
	}
	if fixture.metrics.Value("urnetwork_compute_alarms_total", computeAlarmSearchOutcomesDropped) != 1 {
		t.Fatal("a dropped report did not alarm")
	}
}

// Parallel's failure rate: above 5% of at least 100 searches pages; 5% of 100 does not, nor 6 of 99; and a month's
// review opens above 2%, or at three paging hours in a week.
func TestSearchFailureRatePage(t *testing.T) {
	settings := DefaultComputeSearchSettings()
	counts := func(ok int64, failed int64) map[model.ComputeSearchOutcome]int64 {
		return map[model.ComputeSearchOutcome]int64{model.ComputeSearchOutcomeOk: ok, model.ComputeSearchOutcomeTimeout: failed}
	}
	for _, c := range []struct {
		ok     int64
		failed int64
		pages  bool
	}{
		{ok: 94, failed: 6, pages: true},
		{ok: 95, failed: 5, pages: false},
		{ok: 93, failed: 6, pages: false},
		{ok: 0, failed: 0, pages: false},
	} {
		if pages := settings.failurePages(counts(c.ok, c.failed)); pages != c.pages {
			t.Errorf("%d failed of %d pages %v, want %v", c.failed, c.ok+c.failed, pages, c.pages)
		}
	}

	monthStart := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	hours := map[time.Time]map[model.ComputeSearchOutcome]int64{}
	for day := 0; day < 30; day++ {
		hours[monthStart.AddDate(0, 0, day)] = counts(990, 10)
	}
	review := ComputeSearchFailureReview(settings, monthStart, hours)
	if review.ReviewDue || review.FailureBasisPoints != 100 || len(review.Days) != 30 || review.Days[0].FailureBasisPoints != 100 {
		t.Fatalf("a 1%% month: %+v", review)
	}
	// three paging hours within a week open the review, a 1% month or not
	for _, offset := range []time.Duration{2 * time.Hour, 50 * time.Hour, 140 * time.Hour} {
		hours[monthStart.Add(offset)] = counts(90, 10)
	}
	review = ComputeSearchFailureReview(settings, monthStart, hours)
	if !review.ReviewDue || review.WeekPagingHours != 3 {
		t.Fatalf("three paging hours in a week: %+v", review)
	}
	// a month above 2% opens it
	high := map[time.Time]map[model.ComputeSearchOutcome]int64{monthStart: counts(970, 30)}
	if review := ComputeSearchFailureReview(settings, monthStart, high); !review.ReviewDue {
		t.Fatalf("a 3%% month: %+v", review)
	}
}

// A take whose add fails is put back for the next run, which moves it.
func TestSearchOutcomesJobPutsBack(t *testing.T) {
	fixture := newComputeSearchFixture(t, nil)
	fixture.ledger.plant(fixture.networkId, fixture.clock.Now())
	if code := fixture.reportOutcomes("", &protocol.SearchOutcomes{Ok: 1}); code != http.StatusOK {
		t.Fatalf("the report answered %d", code)
	}
	hours := newFakeComputeSearchOutcomeHours()
	hours.failing = errors.New("the database does not answer")
	job := fixture.outcomesJob(hours)
	fixture.clock.Advance(2 * time.Hour)
	if result, err := job.Run(context.Background()); err == nil || result.FailedCount != 1 {
		t.Fatalf("a failed add answered %+v %v", result, err)
	}
	if fields := fixture.outcomeFields(); len(fields) != 1 {
		t.Fatalf("the failed take was not put back: %v", fields)
	}
	hours.failing = nil
	if result, err := job.Run(context.Background()); err != nil || len(result.Hours) != 1 {
		t.Fatalf("the next run moved %+v %v", result, err)
	}
}
