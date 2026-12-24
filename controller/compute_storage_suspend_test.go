// A suspended network's hosted storage as far as the sidecar repo sees it (DESIGN-SECOND-PASS.md §48.11's "When the
// balance runs out", Q-TIER-22; tier-storage-suspend-warnings): the deletion's day is 30 days after the suspension and
// never before the 1-day warning has had its day; the warnings go out at 14, 7 and 1 days, each once, the shortest
// whose time has come, so a lead a stopped job passed over is never sent late; and a run warns only the suspended
// networks of the hour's sample, a page at a time. The warning's transaction, its notice and the balance route's day
// on PostgreSQL run in server/computet3/compute_storage_suspend_t3_test.go.
package controller

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

const testStorageDay = 24 * time.Hour

// The default settings once a person can bring a hosted store home, since long before the tests' suspensions, so that
// theirs count from themselves.
func testStorageMovableSettings() *model.ComputeLedgerSettings {
	settings := model.DefaultComputeLedgerSettings()
	settings.StorageMoveHomeTime = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	return settings
}

// A suspension at stateTime with the shortest lead sent so far, nil for none, and when.
func testStorageSuspended(stateTime time.Time, warnedLeadDays *int, warnedTime *time.Time) *model.ComputeStorageSuspended {
	return &model.ComputeStorageSuspended{NetworkId: testOpKeyId(0x40), StateTime: stateTime, WarnedLeadDays: warnedLeadDays, WarnedTime: warnedTime}
}

// The day is the suspension plus 30 days while the 1-day warning can still have its day before it; once it cannot,
// the day is a day past that warning, sent or still owed.
func TestComputeStorageDeleteTimeWaitsForTheLastWarningsDay(t *testing.T) {
	settings := testStorageMovableSettings()
	suspendedAt := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	day := suspendedAt.Add(30 * testStorageDay)
	if got := ComputeStorageDeleteTime(settings, testStorageSuspended(suspendedAt, nil, nil), suspendedAt.Add(time.Hour)); !got.Equal(day) {
		t.Errorf("at suspension the day is %v, want %v", got, day)
	}
	// the 1-day warning still owed 12 hours before the day: no deletion before a day from now
	late := day.Add(-12 * time.Hour)
	if got := ComputeStorageDeleteTime(settings, testStorageSuspended(suspendedAt, nil, nil), late); !got.Equal(late.Add(testStorageDay)) {
		t.Errorf("with the last warning owed the day is %v", got)
	}
	one := 1
	sentOnTime := day.Add(-testStorageDay)
	if got := ComputeStorageDeleteTime(settings, testStorageSuspended(suspendedAt, &one, &sentOnTime), day.Add(time.Hour)); !got.Equal(day) {
		t.Errorf("with the last warning on time the day is %v", got)
	}
	sentLate := day.Add(-2 * time.Hour)
	if got := ComputeStorageDeleteTime(settings, testStorageSuspended(suspendedAt, &one, &sentLate), day.Add(time.Hour)); !got.Equal(sentLate.Add(testStorageDay)) {
		t.Errorf("with the last warning late the day is %v", got)
	}
	// a 7-day warning alone does not stand for the last
	seven := 7
	if got := ComputeStorageDeleteTime(settings, testStorageSuspended(suspendedAt, &seven, &sentOnTime), late); !got.Equal(late.Add(testStorageDay)) {
		t.Errorf("with only the 7-day warning the day is %v", got)
	}
	none := testStorageMovableSettings()
	none.StorageSuspendWarningLeadDays = nil
	if got := ComputeStorageDeleteTime(none, testStorageSuspended(suspendedAt, nil, nil), late); !got.Equal(day) {
		t.Errorf("with no warnings the day is %v", got)
	}
}

// The leads go out at 14, 7 and 1 days before the day, each once; a run that missed the 14-day lead's time sends the
// 7-day lead once its time has come and never the 14-day one; nothing is owed before the first lead or after the last.
func TestComputeStorageDueLeadSendsEachLeadOnce(t *testing.T) {
	settings := testStorageMovableSettings()
	suspendedAt := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	day := suspendedAt.Add(30 * testStorageDay)
	lead := func(days int) *int {
		return &days
	}
	sent := day.Add(-20 * testStorageDay)
	for _, c := range []struct {
		name   string
		warned *int
		now    time.Time
		want   int
		due    bool
	}{
		{name: "at suspension", warned: nil, now: suspendedAt, want: 0, due: false},
		{name: "a minute before 14 days", warned: nil, now: day.Add(-14*testStorageDay - time.Minute), want: 0, due: false},
		{name: "at 14 days", warned: nil, now: day.Add(-14 * testStorageDay), want: 14, due: true},
		{name: "14 sent, at 10 days", warned: lead(14), now: day.Add(-10 * testStorageDay), want: 0, due: false},
		{name: "14 sent, at 7 days", warned: lead(14), now: day.Add(-7 * testStorageDay), want: 7, due: true},
		{name: "none sent, at 5 days", warned: nil, now: day.Add(-5 * testStorageDay), want: 7, due: true},
		{name: "7 sent, at 2 days", warned: lead(7), now: day.Add(-2 * testStorageDay), want: 0, due: false},
		{name: "7 sent, at 1 day", warned: lead(7), now: day.Add(-testStorageDay), want: 1, due: true},
		{name: "none sent, past the day", warned: nil, now: day.Add(time.Hour), want: 1, due: true},
		{name: "1 sent, past the day", warned: lead(1), now: day.Add(time.Hour), want: 0, due: false},
	} {
		got, due := computeStorageDueLead(settings, testStorageSuspended(suspendedAt, c.warned, &sent), c.now)
		if got != c.want || due != c.due {
			t.Errorf("%s: lead %d %v, want %d %v", c.name, got, due, c.want, c.due)
		}
	}
	// a repeated or negative lead is one lead, or none
	odd := testStorageMovableSettings()
	odd.StorageSuspendWarningLeadDays = []int{1, 7, -3, 7, 14}
	if leads := computeStorageWarningLeads(odd); !slices.Equal(leads, []int{14, 7, 1}) {
		t.Errorf("leads %v", leads)
	}
}

// The days a warning names are whole days to the day, rounded up and at least one; the key is the suspension's and
// the lead's.
func TestComputeStorageWarningDaysAndKey(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		left time.Duration
		want int
	}{
		{left: 14 * testStorageDay, want: 14},
		{left: 14*testStorageDay - time.Hour, want: 14},
		{left: 7*testStorageDay + time.Minute, want: 8},
		{left: time.Hour, want: 1},
		{left: -time.Hour, want: 1},
	} {
		if got := computeStorageDaysLeft(now.Add(c.left), now); got != c.want {
			t.Errorf("%v left reads %d days, want %d", c.left, got, c.want)
		}
	}
	networkId := testOpKeyId(0x41)
	key := computeStorageWarningKey(networkId, now, 7)
	if key != "storage_delete/"+networkId.String()+"/1797411600000/7" {
		t.Errorf("key %s", key)
	}
	if computeStorageWarningKey(networkId, now.Add(time.Millisecond), 7) == key || computeStorageWarningKey(networkId, now, 1) == key ||
		computeStorageWarningKey(testOpKeyId(0x42), now, 7) == key {
		t.Error("a later suspension, another lead or another network keys apart")
	}
}

// One run reads the suspended among each page of the hour's sample and warns those with a lead due, in sample order;
// a network whose warning fails is reported and the rest still warned; a canceled run stops.
func TestComputeStorageSuspendWarnRunWarnsTheSuspendedOfTheSample(t *testing.T) {
	settings := testStorageMovableSettings()
	settings.StorageSamplePageSize = 2
	suspendedAt := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	now := suspendedAt.Add(16 * testStorageDay)
	samples := []*ComputeStorageSample{}
	for i := range 5 {
		samples = append(samples, &ComputeStorageSample{NetworkId: testOpKeyId(byte(0x50 + i)), StoredByteCount: int64(i+1) * 10_000_000_000})
	}
	fourteen := 14
	// 0x51 is due, 0x52 was warned at 14 days already, 0x53 is due and fails, 0x54 is due; 0x50 is not suspended
	suspended := map[operator.Id]*model.ComputeStorageSuspended{
		testOpKeyId(0x51): {NetworkId: testOpKeyId(0x51), StateTime: suspendedAt},
		testOpKeyId(0x52): {NetworkId: testOpKeyId(0x52), StateTime: suspendedAt, WarnedLeadDays: &fourteen, WarnedTime: &now},
		testOpKeyId(0x53): {NetworkId: testOpKeyId(0x53), StateTime: suspendedAt},
		testOpKeyId(0x54): {NetworkId: testOpKeyId(0x54), StateTime: suspendedAt},
	}
	reads := [][]operator.Id{}
	read := func(networkIds []operator.Id) ([]*model.ComputeStorageSuspended, error) {
		reads = append(reads, slices.Clone(networkIds))
		rows := []*model.ComputeStorageSuspended{}
		for _, networkId := range networkIds {
			if row := suspended[networkId]; row != nil {
				rows = append(rows, row)
			}
		}
		return rows, nil
	}
	warned := []*ComputeStorageSample{}
	failing := testOpKeyId(0x53)
	warn := func(sample *ComputeStorageSample) (*ComputeStorageWarning, error) {
		warned = append(warned, sample)
		if sample.NetworkId == failing {
			return nil, errors.New("a warning that did not commit")
		}
		return &ComputeStorageWarning{NetworkId: sample.NetworkId, LeadDays: 14}, nil
	}
	result, err := computeStorageSuspendWarnRun(context.Background(), settings, samples, now, read, warn)
	if err == nil {
		t.Error("a failed warning is reported")
	}
	if result.SuspendedCount != 4 || result.WarnedCount != 2 {
		t.Errorf("result %+v", result)
	}
	if len(reads) != 3 || len(reads[0]) != 2 || len(reads[2]) != 1 || reads[2][0] != testOpKeyId(0x54) {
		t.Errorf("the suspended were read as %v", reads)
	}
	if len(warned) != 3 || warned[0].NetworkId != testOpKeyId(0x51) || warned[1].NetworkId != failing || warned[2].NetworkId != testOpKeyId(0x54) ||
		warned[2].StoredByteCount != 50_000_000_000 {
		t.Errorf("warned %v", warned)
	}

	failed := errors.New("the accounts did not read")
	if _, err := computeStorageSuspendWarnRun(context.Background(), settings, samples, now, func([]operator.Id) ([]*model.ComputeStorageSuspended, error) {
		return nil, failed
	}, warn); !errors.Is(err, failed) {
		t.Errorf("a failed read: %v", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := computeStorageSuspendWarnRun(canceled, settings, samples, now, read, warn); !errors.Is(err, context.Canceled) {
		t.Errorf("a canceled run: %v", err)
	}
	unset := testStorageMovableSettings()
	unset.StorageSuspendDeleteAfter = 0
	if _, err := ComputeStorageSuspendWarnRun(nil, context.Background(), unset, samples); !errors.Is(err, ErrComputeLedgerArgs) {
		t.Errorf("no deletion time: %v", err)
	}
	if _, err := ComputeStorageSuspendWarn(nil, context.Background(), settings, operator.Id{}, 1); !errors.Is(err, ErrComputeLedgerArgs) {
		t.Errorf("no network: %v", err)
	}
}

// While nobody can bring a hosted store home, a suspension of any age, warned or not, has no day, owes no warning and
// makes no deletion due (owner decision 1203), and the defaults say so.
func TestComputeStorageStaysWhileItCannotMoveHome(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	if !settings.StorageMoveHomeTime.IsZero() {
		t.Fatalf("by default a hosted store can be brought home since %v", settings.StorageMoveHomeTime)
	}
	suspendedAt := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	one := 1
	for days := range 800 {
		now := suspendedAt.Add(time.Duration(days) * testStorageDay)
		warnedAt := suspendedAt.Add(29 * testStorageDay)
		for _, suspended := range []*model.ComputeStorageSuspended{
			testStorageSuspended(suspendedAt, nil, nil),
			testStorageSuspended(suspendedAt, &one, &warnedAt),
		} {
			if day := ComputeStorageDeleteTime(settings, suspended, now); !day.IsZero() {
				t.Fatalf("day %d: a deletion on %v", days, day)
			}
			if ComputeStorageDeleteDue(settings, suspended, now) {
				t.Fatalf("day %d: a deletion is due", days)
			}
			if lead, due := computeStorageDueLead(settings, suspended, now); due {
				t.Fatalf("day %d: the %d-day warning is owed", days, lead)
			}
		}
	}
	result, err := computeStorageSuspendWarnRun(context.Background(), settings, []*ComputeStorageSample{{NetworkId: testOpKeyId(0x40), StoredByteCount: 1}},
		suspendedAt.Add(60*testStorageDay), func([]operator.Id) ([]*model.ComputeStorageSuspended, error) {
			return []*model.ComputeStorageSuspended{testStorageSuspended(suspendedAt, nil, nil)}, nil
		}, func(*ComputeStorageSample) (*ComputeStorageWarning, error) {
			t.Error("a store that stays was warned of")
			return nil, nil
		})
	if err != nil || result.SuspendedCount != 1 || result.WarnedCount != 0 {
		t.Errorf("result %+v, %v", result, err)
	}
}

// A suspension from before the move home was there has its whole 30 days and all three warnings from that day on, and a
// warning sent before it counts for nothing.
func TestComputeStorageDaysBeginOnceItCanMoveHome(t *testing.T) {
	suspendedAt := time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)
	settings := model.DefaultComputeLedgerSettings()
	settings.StorageMoveHomeTime = suspendedAt.Add(200 * testStorageDay)
	day := settings.StorageMoveHomeTime.Add(30 * testStorageDay)
	one := 1
	early := suspendedAt.Add(29 * testStorageDay)
	suspended := testStorageSuspended(suspendedAt, &one, &early)
	if got := ComputeStorageDeleteTime(settings, suspended, settings.StorageMoveHomeTime); !got.Equal(day) {
		t.Errorf("the day is %v, want %v", got, day)
	}
	sent := []int{}
	for now := settings.StorageMoveHomeTime; now.Before(day); now = now.Add(time.Hour) {
		if ComputeStorageDeleteDue(settings, suspended, now) {
			t.Fatalf("due at %v, %v before its day", now, day.Sub(now))
		}
		if lead, due := computeStorageDueLead(settings, suspended, now); due {
			sent = append(sent, lead)
			suspended = testStorageSuspended(suspendedAt, &lead, &now)
		}
	}
	if !slices.Equal(sent, []int{14, 7, 1}) {
		t.Errorf("warnings sent at %v days", sent)
	}
	if !ComputeStorageDeleteDue(settings, suspended, day) {
		t.Error("not due on its day")
	}
}
