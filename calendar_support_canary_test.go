//go:build !ios_extension && !sidecar_http

// The calendar component's support-log canary driver (DESIGN-COMPUTE §28.7, §18's Support row; QD-1644;
// support/registry/calendar.yml; MAILCAL-M13-10): the corpus's strings ride an event's title, description and place, and
// a canary attendee, through each of the four codes, write_done, write_not_done (a provider's refusal), write_conflict
// (a 412) and write_uncertain (a lost answer the read could not settle), into the ring the corpus test then scans
// (support_log_canary_test.go), registered through the support log's test bridge (program_standing_export_test.go's
// RegisterSupportLogCanaryDriverForTest) since its fixture is computetest's FakeCalendarServer. Synthetic values only.

package sidecar_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

func init() {
	sidecar.RegisterSupportLogCanaryDriverForTest("calendar", testCalendarSupportLogCanary)
}

// Writes the calendar's four outcome codes into log, the corpus's strings in each event's content.
func testCalendarSupportLogCanary(t *testing.T, log *sidecar.SupportLog) {
	t.Helper()
	world := newTestCalendarDispatch(t)
	world.supportLog = log
	world.open(nil)
	canaries := sidecar.SupportLogCanaryStringsForTest()
	ctx := context.Background()
	next := 0
	newUse := func(suffix string) *testCalendarUse {
		t.Helper()
		// a canary the action takes in each field, the next one along where it refuses one
		for range canaries {
			title, description := canaries[next%len(canaries)], canaries[(next+1)%len(canaries)]
			location := canaries[(next+2)%len(canaries)]
			next += 1
			addition := testCalendarAddition(world.stand, "cccccccccccccccc"+suffix+"@uid.calendar.example", title, 9,
				"canary-person+CANARY@example.com")
			addition.Event.Description, addition.Event.Location = description, location
			stored, err := sidecar.CalendarWriteAction(&sidecar.CalendarWriteActionArgs{Link: world.entry.Link, RepoId: world.entry.RepoId,
				Calendar: "Personal", Audience: world.audience(), Events: []*sidecar.CalendarActionEvent{addition}})
			if err == nil {
				return world.use(stored, []uint32{0}, world.stand.clock.Now().Add(time.Hour))
			}
		}
		t.Fatal("the action took no canary")
		return nil
	}
	states := []sidecar.CalendarReceiptState{}
	for _, c := range []struct {
		suffix string
		status int
	}{
		{suffix: "1111111111111111"},
		{suffix: "2222222222222222", status: 423},
		{suffix: "3333333333333333", status: 412},
	} {
		use := newUse(c.suffix)
		if c.status != 0 {
			world.stand.fake.FailNext(&computetest.FakeCalendarFailure{Method: "PUT", Status: c.status})
		}
		world.run(ctx, use)
		if receipt := world.receipts(use)[0]; receipt != nil {
			states = append(states, receipt.State)
		}
	}
	use := newUse("4444444444444444")
	world.stand.fake.FailNext(&computetest.FakeCalendarFailure{Method: "PUT", Status: 503})
	world.dispatch(ctx, use)
	world.stand.clock.Advance(sidecar.DefaultCalendarSettings().SendingReceiptReadAfter)
	world.dispatch(ctx, use)
	if receipt := world.receipts(use)[0]; receipt != nil {
		states = append(states, receipt.State)
	}
	want := []sidecar.CalendarReceiptState{sidecar.CalendarReceiptDone, sidecar.CalendarReceiptNotDone, sidecar.CalendarReceiptConflict,
		sidecar.CalendarReceiptUncertain}
	if !slices.Equal(states, want) {
		t.Errorf("the canary writes came to %v, want %v", states, want)
	}
}
