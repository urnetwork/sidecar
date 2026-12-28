package sidecartest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newBarrierFixture(t *testing.T, settings *BarrierDriverSettings) (*BarrierDriver, *ActorTable) {
	driver := NewBarrierDriver(settings)
	t.Cleanup(driver.Close)
	return driver, NewActorTable(NewFakeClock(DefaultClockStart()), driver)
}

func awaitEnded(t *testing.T, run *ActorRun) {
	t.Helper()
	select {
	case <-run.Ended():
	case <-time.After(Scaled(10 * time.Second)):
		t.Fatal("the run did not end")
	}
}

func TestBarrierPassesWhatNoArmNames(t *testing.T) {
	driver, _ := newBarrierFixture(t, nil)
	driver.Hit("evs.head_cas.before", "01JTESTREPO")
	trace := driver.Trace()
	if len(trace) != 1 || trace[0].Kind != BarrierPassed || trace[0].Name != "evs.head_cas.before" {
		t.Errorf("trace %v", trace)
	}
}

func TestBarrierHoldsAnArmedSiteUntilReleased(t *testing.T) {
	driver, table := newBarrierFixture(t, nil)
	if err := driver.Arm("evs.head_cas.before", "", 0); err != nil {
		t.Fatal(err)
	}
	stepsDone := 0
	run := driver.Start(table.Actor(t.Context(), "writerA"), func() error {
		driver.Hit("evs.head_cas.before", "")
		stepsDone += 1
		return nil
	})

	if err := driver.AwaitHeld(t.Context(), "evs.head_cas.before", ""); err != nil {
		t.Fatal(err)
	}
	select {
	case <-run.Ended():
		t.Fatal("ended while held")
	default:
	}
	if err := driver.Release("evs.head_cas.before"); err != nil {
		t.Fatal(err)
	}
	awaitEnded(t, run)
	if stepsDone != 1 {
		t.Errorf("%d steps after the barrier", stepsDone)
	}
}

func TestBarrierKeyHoldsOneInstanceAndNotAnother(t *testing.T) {
	driver, table := newBarrierFixture(t, nil)
	site := BarrierSite("evs.head_cas", "repoA")
	if err := driver.Arm(site, "", 0); err != nil {
		t.Fatal(err)
	}
	other := driver.Start(table.Actor(t.Context(), "writerB"), func() error {
		driver.Hit("evs.head_cas", "repoB")
		return nil
	})
	awaitEnded(t, other)

	held := driver.Start(table.Actor(t.Context(), "writerA"), func() error {
		driver.Hit("evs.head_cas", "repoA")
		return nil
	})
	if err := driver.AwaitHeld(t.Context(), site, ""); err != nil {
		t.Fatal(err)
	}
	if err := driver.Release(site); err != nil {
		t.Fatal(err)
	}
	awaitEnded(t, held)
}

func TestBarrierNameAloneMatchesEveryKey(t *testing.T) {
	driver, table := newBarrierFixture(t, nil)
	if err := driver.Arm("evs.head_cas", "", 0); err != nil {
		t.Fatal(err)
	}
	run := driver.Start(table.Actor(t.Context(), "writerA"), func() error {
		driver.Hit("evs.head_cas", "repoA")
		return nil
	})
	if err := driver.AwaitHeld(t.Context(), "evs.head_cas", ""); err != nil {
		t.Fatal(err)
	}
	if err := driver.Release("evs.head_cas"); err != nil {
		t.Fatal(err)
	}
	awaitEnded(t, run)
}

func TestBarrierReleaseOfNothingFails(t *testing.T) {
	driver, _ := newBarrierFixture(t, nil)
	if err := driver.Release("evs.head_cas"); err == nil {
		t.Error("released a site nobody is held at")
	}
}

// §22.8's determinism row: a barrier wait is bounded at 60 s of real time (QD-1101), and the stall
// check's readings end well inside it, so a blocked holder fails a run long before the bound does.
func TestBarrierAwaitDefaultIsTheDeterminismRowsBound(t *testing.T) {
	settings := DefaultBarrierDriverSettings()
	if settings.AwaitTimeout != Scaled(60*time.Second) {
		t.Errorf("a barrier wait of %s", settings.AwaitTimeout)
	}
	stall := settings.StallTimeout + time.Duration(settings.StallSampleCount)*settings.StallSampleInterval
	if stall <= 0 || settings.AwaitTimeout < 10*stall {
		t.Errorf("the stall check takes %s of a barrier wait of %s", stall, settings.AwaitTimeout)
	}
}

func TestBarrierAwaitFailsNamingItsSite(t *testing.T) {
	settings := DefaultBarrierDriverSettings()
	settings.AwaitTimeout = 1 * time.Millisecond
	driver, _ := newBarrierFixture(t, settings)
	err := driver.AwaitHeld(t.Context(), "evs.head_cas", "")
	if err == nil || !strings.Contains(err.Error(), "evs.head_cas") {
		t.Errorf("err %v", err)
	}
}

func TestBarrierNamingRule(t *testing.T) {
	cases := []struct {
		name string
		key  string
		bad  bool
	}{
		{name: "evs.head_cas"},
		{name: "evs.head_cas.before"},
		{name: "evs.head_cas.after", key: "01JTESTREPO"},
		{name: "evs.step7.put", key: "018f3a2c-0000-7000-8000-000000000000"},
		{name: "gkm.generation", key: "a1b2:c3d4"},
		{name: "head_cas", bad: true},
		{name: "Evs.HeadCas", bad: true},
		{name: "evs head cas", bad: true},
		{name: "evs.", bad: true},
		{name: "", bad: true},
		{name: "evs.head_cas", key: "a/b/c", bad: true},
		{name: "evs.head_cas", key: "my file.txt", bad: true},
		{name: "evs.head_cas", key: "person@example.org", bad: true},
		{name: "evs.head_cas", key: strings.Repeat("x", 129), bad: true},
	}
	for _, c := range cases {
		if violation := barrierViolation(c.name, c.key); (violation != "") != c.bad {
			t.Errorf("name %q key %q: violation %q, want bad %v", c.name, c.key, violation, c.bad)
		}
	}
}

func TestBarrierReportsABrokenNameOnce(t *testing.T) {
	driver, _ := newBarrierFixture(t, nil)
	driver.Hit("not-a-barrier", "")
	driver.Hit("not-a-barrier", "")
	driver.Hit("evs.head_cas", "some/path")
	if violations := driver.Violations(); len(violations) != 2 {
		t.Errorf("violations %v", violations)
	}
}

func TestBarrierArmRefusesABrokenSite(t *testing.T) {
	driver, _ := newBarrierFixture(t, nil)
	if err := driver.Arm("not-a-barrier", "", 0); err == nil {
		t.Error("armed a broken name")
	}
	if err := driver.Arm("evs.head_cas@a/b", "", 0); err == nil {
		t.Error("armed a broken key")
	}
}

func TestBarrierSkipLetsEarlierArrivalsPass(t *testing.T) {
	driver, table := newBarrierFixture(t, nil)
	if err := driver.Arm("evs.retry", "", 2); err != nil {
		t.Fatal(err)
	}
	passed := 0
	run := driver.Start(table.Actor(t.Context(), "writerA"), func() error {
		for range 3 {
			driver.Hit("evs.retry", "")
			passed += 1
		}
		return nil
	})
	if err := driver.AwaitHeld(t.Context(), "evs.retry", ""); err != nil {
		t.Fatal(err)
	}
	if err := driver.Release("evs.retry"); err != nil {
		t.Fatal(err)
	}
	awaitEnded(t, run)
	if passed != 3 {
		t.Errorf("passed %d", passed)
	}
	held := 0
	for _, event := range driver.Trace() {
		if event.Kind == BarrierHeld {
			held += 1
		}
	}
	if held != 1 {
		t.Errorf("%d holds", held)
	}
}

func TestBarrierArmForOneActorLetsAnotherPass(t *testing.T) {
	driver, table := newBarrierFixture(t, nil)
	if err := driver.Arm("evs.head_cas", "writerB", 0); err != nil {
		t.Fatal(err)
	}
	writerA := driver.Start(table.Actor(t.Context(), "writerA"), func() error {
		driver.Hit("evs.head_cas", "")
		return nil
	})
	awaitEnded(t, writerA)

	writerB := driver.Start(table.Actor(t.Context(), "writerB"), func() error {
		driver.Hit("evs.head_cas", "")
		return nil
	})
	if err := driver.AwaitHeld(t.Context(), "evs.head_cas", "writerB"); err != nil {
		t.Fatal(err)
	}
	if err := driver.Release(ActorBarrierSite("writerB", "evs.head_cas")); err != nil {
		t.Fatal(err)
	}
	awaitEnded(t, writerB)
}

func TestBarrierReleaseChoosesAmongActorsHeldAtOneSite(t *testing.T) {
	driver, table := newBarrierFixture(t, nil)
	for range 2 {
		if err := driver.Arm("evs.head_cas", "", 0); err != nil {
			t.Fatal(err)
		}
	}
	finished := []string{}
	start := func(name string) *ActorRun {
		return driver.Start(table.Actor(t.Context(), name), func() error {
			driver.Hit("evs.head_cas", "")
			finished = append(finished, name)
			return nil
		})
	}
	writerA := start("writerA")
	if err := driver.AwaitHeld(t.Context(), "evs.head_cas", "writerA"); err != nil {
		t.Fatal(err)
	}
	writerB := start("writerB")
	if err := driver.AwaitHeld(t.Context(), "evs.head_cas", "writerB"); err != nil {
		t.Fatal(err)
	}

	// the later arrival goes first, because the schedule says so
	if err := driver.Release(ActorBarrierSite("writerB", "evs.head_cas")); err != nil {
		t.Fatal(err)
	}
	awaitEnded(t, writerB)
	if err := driver.Release("evs.head_cas"); err != nil {
		t.Fatal(err)
	}
	awaitEnded(t, writerA)
	if !slices.Equal(finished, []string{"writerB", "writerA"}) {
		t.Errorf("finished %v", finished)
	}
}

// With no seed the baton moves only at a hold, a block or an end, so each actor's writes here are
// unsynchronized on purpose: the race detector would report any overlap.
func TestBatonRunsActorsOneAtATimeInArrivalOrder(t *testing.T) {
	driver, table := newBarrierFixture(t, nil)
	order := []string{}
	runs := []*ActorRun{}
	for _, name := range []string{"writerA", "writerB", "writerC"} {
		runs = append(runs, driver.Start(table.Actor(t.Context(), name), func() error {
			for step := range 3 {
				order = append(order, fmt.Sprintf("%s%d", name, step))
				driver.Hit("evs.step", "")
			}
			return nil
		}))
	}
	for _, run := range runs {
		awaitEnded(t, run)
	}
	want := []string{"writerA0", "writerA1", "writerA2", "writerB0", "writerB1", "writerB2", "writerC0", "writerC1", "writerC2"}
	if !slices.Equal(order, want) {
		t.Errorf("order %v", order)
	}
}

func exploreOrder(t *testing.T, seed int64) []string {
	driver, table := newBarrierFixture(t, nil)
	driver.SetSeed(seed)
	order := []string{}
	// queues every actor before any of them runs, as a schedule's step does
	driver.Pause()
	runs := []*ActorRun{}
	for _, name := range []string{"writerA", "writerB", "writerC"} {
		runs = append(runs, driver.Start(table.Actor(t.Context(), name), func() error {
			for step := range 4 {
				order = append(order, fmt.Sprintf("%s%d", name, step))
				driver.Hit("evs.step", "")
			}
			return nil
		}))
	}
	driver.Resume()
	for _, run := range runs {
		awaitEnded(t, run)
	}
	return order
}

func TestSeedGivesOneOrderAndAnotherSeedAnother(t *testing.T) {
	first := exploreOrder(t, 7)
	if again := exploreOrder(t, 7); !slices.Equal(first, again) {
		t.Errorf("one seed gave two orders:\n%v\n%v", first, again)
	}
	orders := map[string]bool{}
	for seed := range int64(20) {
		orders[strings.Join(exploreOrder(t, seed), " ")] = true
	}
	if len(orders) < 2 {
		t.Errorf("20 seeds gave %d orders", len(orders))
	}
}

func TestPauseKeepsActorsFromStartingUntilResume(t *testing.T) {
	driver, table := newBarrierFixture(t, nil)
	driver.Pause()
	run := driver.Start(table.Actor(t.Context(), "writerA"), func() error {
		return nil
	})
	func() {
		driver.stateLock.Lock()
		defer driver.stateLock.Unlock()
		if driver.batonHolder != nil || len(driver.batonWaiters) != 1 {
			t.Errorf("holder %v waiters %d", driver.batonHolder, len(driver.batonWaiters))
		}
	}()
	driver.Resume()
	awaitEnded(t, run)
}

func TestBlockingLetsAnotherActorRun(t *testing.T) {
	driver, table := newBarrierFixture(t, nil)
	unblock := make(chan struct{})
	order := []string{}
	writerA := driver.Start(table.Actor(t.Context(), "writerA"), func() error {
		order = append(order, "a-before")
		driver.Blocking(func() { <-unblock })
		order = append(order, "a-after")
		return nil
	})
	writerB := driver.Start(table.Actor(t.Context(), "writerB"), func() error {
		order = append(order, "b")
		close(unblock)
		return nil
	})
	awaitEnded(t, writerA)
	awaitEnded(t, writerB)
	if !slices.Equal(order, []string{"a-before", "b", "a-after"}) {
		t.Errorf("order %v", order)
	}
}

// A goroutine an Action starts and waits for goes on as the Action: a barrier it passes is the actor's, and as it gives
// the baton up another actor runs and hands it back. One of another actor's, or one beside the first, goes on for
// nobody.
func TestContinueGoesOnAsTheActionThatWaits(t *testing.T) {
	driver, table := newBarrierFixture(t, nil)
	other := table.Actor(t.Context(), "writerB")
	writerA := driver.Start(table.Actor(t.Context(), "writerA"), func() error {
		ctx := table.Lookup("writerA").Context()
		done := make(chan error, 1)
		go func() {
			if driver.Continue(other.Context(), func() {}) || driver.Continue(t.Context(), func() {}) {
				done <- errors.New("went on for an actor whose Action does not hold the baton")
				return
			}
			served := ""
			ran := driver.Continue(ctx, func() {
				beside := make(chan bool)
				go func() { beside <- driver.Continue(ctx, func() {}) }()
				if <-beside {
					done <- errors.New("two goroutines went on for one Action")
				}
				driver.Hit("evs.step", "asks")
				run := driver.Start(other, func() error {
					driver.Hit("evs.step", "serves")
					served = driver.CurrentActor()
					return nil
				})
				driver.Blocking(func() { <-run.Ended() })
				driver.Hit("evs.step", "answered")
			})
			if !ran || served != "writerB" || driver.CurrentActor() != "" {
				done <- fmt.Errorf("went on %t, served by %q, then as %q", ran, served, driver.CurrentActor())
				return
			}
			done <- nil
		}()
		err := <-done
		driver.Hit("evs.step", "goes_on")
		return err
	})
	awaitEnded(t, writerA)
	if err := writerA.Err(); err != nil {
		t.Error(err)
	}
	want := []string{
		"ran writerA",
		"passed writerA evs.step@asks",
		"ran writerB",
		"passed writerB evs.step@serves",
		"ran writerA",
		"passed writerA evs.step@answered",
		"passed writerA evs.step@goes_on",
	}
	if lines := traceLines(driver.Trace()); !slices.Equal(lines, want) {
		t.Errorf("trace %q", lines)
	}
}

func TestSettleWaitsForEveryActorToStop(t *testing.T) {
	driver, table := newBarrierFixture(t, nil)
	if err := driver.Arm("evs.head_cas", "", 0); err != nil {
		t.Fatal(err)
	}
	steps := 0
	writerA := driver.Start(table.Actor(t.Context(), "writerA"), func() error {
		steps += 1
		driver.Hit("evs.head_cas", "")
		return nil
	})
	if err := driver.Settle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if steps != 1 {
		t.Errorf("settled at step %d", steps)
	}
	if held := driver.HeldSites(); len(held) != 1 {
		t.Errorf("held %v", held)
	}
	if err := driver.Release("evs.head_cas"); err != nil {
		t.Fatal(err)
	}
	if err := driver.Settle(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitEnded(t, writerA)
}

func TestAnActorBlockedOutOfSightLosesTheBaton(t *testing.T) {
	settings := DefaultBarrierDriverSettings()
	settings.StallTimeout = 1 * time.Millisecond
	settings.StallSampleInterval = 1 * time.Millisecond
	driver, table := newBarrierFixture(t, settings)
	blocked := make(chan struct{})
	defer close(blocked)
	driver.Start(table.Actor(t.Context(), "writerA"), func() error {
		// a wait no fake reports
		<-blocked
		return nil
	})
	writerB := driver.Start(table.Actor(t.Context(), "writerB"), func() error {
		return nil
	})
	if err := driver.Settle(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitEnded(t, writerB)
	if !slices.ContainsFunc(driver.Trace(), func(event *BarrierEvent) bool {
		return event.Kind == BarrierStalled && event.Actor == "writerA"
	}) {
		t.Errorf("no stall in the trace: %v", driver.Trace())
	}
}

func stallTestSettings() *BarrierDriverSettings {
	settings := DefaultBarrierDriverSettings()
	settings.StallTimeout = 1 * time.Millisecond
	settings.StallSampleInterval = 1 * time.Millisecond
	return settings
}

// One turn of a loop that stands for work. js/wasm has one thread and no preemption, so a loop there that never gives
// way keeps the driver, its clock and go test's own time limit from ever running: the test hangs until its process is
// killed. Given way there the goroutine reads as runnable, which is work as running is. Elsewhere it stays busy.
func workOn() {
	if runtime.GOOS == "js" {
		runtime.Gosched()
	}
}

// Works, on the calling goroutine and with no barrier, until the driver has read actorName's goroutines
// past the stall bound and found it working, or stop is set.
func workUntilFoundSlow(driver *BarrierDriver, actorName string, stop *atomic.Bool) {
	for !stop.Load() && !slices.Contains(driver.SlowActors(), actorName) {
		workOn()
	}
}

func hasStall(trace []*BarrierEvent) bool {
	return slices.ContainsFunc(trace, func(event *BarrierEvent) bool {
		return event.Kind == BarrierStalled
	})
}

func traceLines(trace []*BarrierEvent) []string {
	lines := []string{}
	for _, event := range trace {
		lines = append(lines, strings.Join(strings.Fields(event.String()), " "))
	}
	return lines
}

// An actor busy between two barriers for longer than the stall bound is slow, not blocked: it keeps the
// baton, and the actor behind it runs only after it, as the schedule has it.
func TestAnActorWorkingPastTheStallBoundKeepsTheBaton(t *testing.T) {
	settings := stallTestSettings()
	// long enough that the actor behind, which only hits its barrier, isn't slow too on a loaded machine
	settings.StallTimeout = Scaled(1 * time.Second)
	driver, table := newBarrierFixture(t, settings)
	stop := &atomic.Bool{}
	defer stop.Store(true)
	writerA := driver.Start(table.Actor(t.Context(), "writerA"), func() error {
		workUntilFoundSlow(driver, "writerA", stop)
		driver.Hit("evs.head_cas.before", "")
		return nil
	})
	writerB := driver.Start(table.Actor(t.Context(), "writerB"), func() error {
		driver.Hit("evs.head_cas.before", "")
		return nil
	})
	if err := driver.Settle(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitEnded(t, writerA)
	awaitEnded(t, writerB)
	want := []string{
		"ran writerA",
		"passed writerA evs.head_cas.before",
		"ran writerB",
		"passed writerB evs.head_cas.before",
	}
	if lines := traceLines(driver.Trace()); !slices.Equal(lines, want) {
		t.Errorf("trace %q", lines)
	}
	if slow := driver.SlowActors(); !slices.Equal(slow, []string{"writerA"}) {
		t.Errorf("slow %v", slow)
	}
}

// The same for an actor that waits, where no barrier sees, on a goroutine of its own that is still
// working, as a push in parts waits for its parts.
func TestAnActorWaitingOnItsOwnWorkingGoroutineKeepsTheBaton(t *testing.T) {
	driver, table := newBarrierFixture(t, stallTestSettings())
	stop := &atomic.Bool{}
	defer stop.Store(true)
	writerA := driver.Start(table.Actor(t.Context(), "writerA"), func() error {
		outer := make(chan struct{})
		go func() {
			defer close(outer)
			inner := make(chan struct{})
			go func() {
				defer close(inner)
				workUntilFoundSlow(driver, "writerA", stop)
			}()
			<-inner
		}()
		<-outer
		driver.Hit("evs.head_cas.before", "")
		return nil
	})
	writerB := driver.Start(table.Actor(t.Context(), "writerB"), func() error {
		return nil
	})
	if err := driver.Settle(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitEnded(t, writerA)
	awaitEnded(t, writerB)
	want := []string{
		"ran writerA",
		"passed writerA evs.head_cas.before",
		"ran writerB",
	}
	if lines := traceLines(driver.Trace()); !slices.Equal(lines, want) {
		t.Errorf("trace %q", lines)
	}
}

// And for one that waits on a goroutine it did not start, which is still working: a goroutine no actor
// owns runs free, and what it does may be what the holder waits for.
func TestAnActorWaitingOnAFreeWorkingGoroutineKeepsTheBaton(t *testing.T) {
	driver, table := newBarrierFixture(t, stallTestSettings())
	stop := &atomic.Bool{}
	defer stop.Store(true)
	work := make(chan struct{})
	worked := make(chan struct{})
	go func() {
		defer close(worked)
		<-work
		workUntilFoundSlow(driver, "writerA", stop)
	}()
	writerA := driver.Start(table.Actor(t.Context(), "writerA"), func() error {
		close(work)
		<-worked
		return nil
	})
	writerB := driver.Start(table.Actor(t.Context(), "writerB"), func() error {
		return nil
	})
	if err := driver.Settle(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitEnded(t, writerA)
	awaitEnded(t, writerB)
	if lines := traceLines(driver.Trace()); !slices.Equal(lines, []string{"ran writerA", "ran writerB"}) {
		t.Errorf("trace %q", lines)
	}
}

// An actor that waits out of sight on a run it started itself is blocked: that run is under the baton,
// which its starter holds. It loses the baton as any blocked actor does.
func TestAnActorWaitingOnARunItStartedLosesTheBaton(t *testing.T) {
	driver, table := newBarrierFixture(t, stallTestSettings())
	writerA := driver.Start(table.Actor(t.Context(), "writerA"), func() error {
		evs1 := driver.Start(table.Actor(t.Context(), "evs1"), func() error {
			return nil
		})
		// no Blocking around it
		<-evs1.Ended()
		return nil
	})
	if err := driver.Settle(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitEnded(t, writerA)
	want := []string{"ran writerA", "stalled writerA", "ran evs1"}
	if lines := traceLines(driver.Trace()); !slices.Equal(lines, want) {
		t.Errorf("trace %q", lines)
	}
}

// A working actor keeps the baton only until §22.8's wait, which fails with what the actor was seen
// doing and takes nothing from it.
func TestAnActorWorkingPastTheAwaitTimeoutFailsTheWait(t *testing.T) {
	settings := stallTestSettings()
	settings.AwaitTimeout = 200 * time.Millisecond
	driver, table := newBarrierFixture(t, settings)
	stop := &atomic.Bool{}
	writerA := driver.Start(table.Actor(t.Context(), "writerA"), func() error {
		for !stop.Load() {
			workOn()
		}
		return nil
	})
	writerB := driver.Start(table.Actor(t.Context(), "writerB"), func() error {
		return nil
	})
	err := driver.Settle(t.Context())
	if err == nil || !strings.Contains(err.Error(), "waited 200ms for the actors to settle, with writerA holding the baton") {
		t.Errorf("err %v", err)
	}
	trace := driver.Trace()
	if lines := traceLines(trace); !slices.Equal(lines, []string{"ran writerA"}) {
		t.Errorf("trace %q", lines)
	}
	stop.Store(true)
	awaitEnded(t, writerA)
	awaitEnded(t, writerB)
}

// What stands between a hold and its stall is settings.StallSampleCount readings in a row that find it
// blocked: short of that many the actor keeps the baton, and the wait's error says what the last saw.
func TestABlockedActorKeepsTheBatonShortOfTheReadingsItTakes(t *testing.T) {
	settings := stallTestSettings()
	settings.StallSampleCount = 1 << 30
	settings.AwaitTimeout = 100 * time.Millisecond
	driver, table := newBarrierFixture(t, settings)
	blocked := make(chan struct{})
	writerA := driver.Start(table.Actor(t.Context(), "writerA"), func() error {
		<-blocked
		return nil
	})
	err := driver.Settle(t.Context())
	if err == nil || !strings.Contains(err.Error(), "with writerA holding the baton") || !strings.Contains(err.Error(), "chan receive") {
		t.Errorf("err %v", err)
	}
	if trace := driver.Trace(); hasStall(trace) {
		t.Errorf("trace %q", traceLines(trace))
	}
	close(blocked)
	awaitEnded(t, writerA)
}

// Every checkStall is a reading: the bounds are over as soon as a hold begins, and as soon as a reading ends.
func readingStallTestSettings() *BarrierDriverSettings {
	settings := DefaultBarrierDriverSettings()
	settings.StallTimeout = 1 * time.Nanosecond
	settings.StallSampleInterval = 1 * time.Nanosecond
	return settings
}

// Reads the holder until a baton's worth of readings and one more saw want, and fails if they took the baton.
func readHolderUntilSeen(t *testing.T, driver *BarrierDriver, want string) {
	t.Helper()
	for seenCount := 0; seenCount <= driver.settings.StallSampleCount; {
		driver.checkStall()
		if trace := driver.Trace(); hasStall(trace) {
			t.Fatalf("a waiting actor lost the baton: %q", traceLines(trace))
		}
		driver.stateLock.Lock()
		if strings.Contains(driver.stallSeen, want) {
			seenCount += 1
		}
		driver.stateLock.Unlock()
	}
}

// A server that answers /ready at once and holds every other request until answer, on a connection the calling
// goroutine dialed and the client's pool keeps, so its reader is no goroutine of an actor that uses it later.
func newHeldAnswerServer(t *testing.T) (get func(path string) error, answer func()) {
	t.Helper()
	held := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ready" {
			<-held
		}
	}))
	t.Cleanup(server.Close)
	answer = sync.OnceFunc(func() { close(held) })
	// before the server's close, which waits for its handlers
	t.Cleanup(answer)
	get = func(path string) error {
		response, err := server.Client().Get(server.URL + path)
		if err != nil {
			return err
		}
		defer response.Body.Close()
		_, err = io.Copy(io.Discard, response.Body)
		return err
	}
	if err := get("/ready"); err != nil {
		t.Fatal(err)
	}
	return get, answer
}

// An actor whose request a store has not answered yet is slow, not blocked, however long the answer takes: its
// goroutine is parked on a channel, and the connection's reader is one it did not start. It keeps the baton, and the
// actor behind it runs only after it, as the schedule has it (FS-150's config statements on a loaded machine).
func TestAnActorWaitingForAStoresAnswerKeepsTheBaton(t *testing.T) {
	get, answer := newHeldAnswerServer(t)
	driver, table := newBarrierFixture(t, readingStallTestSettings())
	writerA := driver.Start(table.Actor(t.Context(), "writerA"), func() error {
		return get("/object")
	})
	writerB := driver.Start(table.Actor(t.Context(), "writerB"), func() error {
		return nil
	})
	readHolderUntilSeen(t, driver, "waiting for an HTTP answer")
	answer()
	if err := driver.Settle(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitEnded(t, writerA)
	awaitEnded(t, writerB)
	if err := writerA.Err(); err != nil {
		t.Error(err)
	}
	if lines := traceLines(driver.Trace()); !slices.Equal(lines, []string{"ran writerA", "ran writerB"}) {
		t.Errorf("trace %q", lines)
	}
}

// The same for an actor that waits on a goroutine it did not start, as a writer waits for its log's follower, while
// that one waits for the store's answer.
func TestAnActorWaitingOnAFreeGoroutinesAnswerKeepsTheBaton(t *testing.T) {
	get, answer := newHeldAnswerServer(t)
	driver, table := newBarrierFixture(t, readingStallTestSettings())
	followed := make(chan error, 1)
	follow := make(chan struct{})
	go func() {
		<-follow
		followed <- get("/log")
	}()
	writerA := driver.Start(table.Actor(t.Context(), "writerA"), func() error {
		close(follow)
		return <-followed
	})
	writerB := driver.Start(table.Actor(t.Context(), "writerB"), func() error {
		return nil
	})
	readHolderUntilSeen(t, driver, "waits for an HTTP answer")
	answer()
	if err := driver.Settle(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitEnded(t, writerA)
	awaitEnded(t, writerB)
	if err := writerA.Err(); err != nil {
		t.Error(err)
	}
	if lines := traceLines(driver.Trace()); !slices.Equal(lines, []string{"ran writerA", "ran writerB"}) {
		t.Errorf("trace %q", lines)
	}
}

// A connection to a store that answered hides no blocked actor: its reader and its server's wait on the network, and
// nobody waits for an answer.
func TestAnActorBlockedBesideAnIdleConnectionLosesTheBaton(t *testing.T) {
	newHeldAnswerServer(t)
	driver, table := newBarrierFixture(t, readingStallTestSettings())
	blocked := make(chan struct{})
	defer close(blocked)
	driver.Start(table.Actor(t.Context(), "writerA"), func() error {
		<-blocked
		return nil
	})
	writerB := driver.Start(table.Actor(t.Context(), "writerB"), func() error {
		return nil
	})
	if err := driver.Settle(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitEnded(t, writerB)
	if lines := traceLines(driver.Trace()); !slices.Equal(lines, []string{"ran writerA", "stalled writerA", "ran writerB"}) {
		t.Errorf("trace %q", lines)
	}
}

// Readings that find an actor in one wait and then in the next do not add up: it got on between them. Once it stays
// in a wait, it loses the baton as any blocked actor does.
func TestAnActorThatWentOnToAnotherWaitIsReadAnew(t *testing.T) {
	settings := readingStallTestSettings()
	driver, table := newBarrierFixture(t, settings)
	first := make(chan struct{})
	second := make(chan struct{})
	defer close(second)
	started := make(chan uint64, 1)
	driver.Start(table.Actor(t.Context(), "writerA"), func() error {
		started <- currentGoroutineId()
		<-first
		<-second
		return nil
	})
	holderId := <-started
	// the wait it is in, once it is parked there and not in the one before
	parkedAfter := func(before string) string {
		for {
			for _, state := range dumpGoroutines(settings.StallDumpByteCount) {
				if state.id == holderId && state.state == "chan receive" && string(state.frames) != before {
					return string(state.frames)
				}
			}
		}
	}
	firstWait := parkedAfter("")
	blockedCount := func() int {
		driver.stateLock.Lock()
		defer driver.stateLock.Unlock()
		return driver.stallBlockedCount
	}
	// one short of the readings that take the baton
	for blockedCount() < settings.StallSampleCount-1 {
		driver.checkStall()
	}
	close(first)
	parkedAfter(firstWait)
	for blockedCount() != 1 {
		driver.checkStall()
		if trace := driver.Trace(); hasStall(trace) {
			t.Fatalf("readings of two waits took the baton: %q", traceLines(trace))
		}
	}
	for !hasStall(driver.Trace()) {
		driver.checkStall()
	}
	if lines := traceLines(driver.Trace()); !slices.Equal(lines, []string{"ran writerA", "stalled writerA"}) {
		t.Errorf("trace %q", lines)
	}
}

// A dump reads back to each goroutine's id, state, top function, creator, the store's answer it waits for and its
// frames. Its frames and the wanted functions name this package from one value, since the release's rewrite of quoted
// paths (§4.9) reaches a path that opens a string and not one inside it, and versions both or neither so (QD-1003); and
// the dump reads alike under the release's spelling of the path.
func TestParseGoroutineDump(t *testing.T) {
	packagePath := "github.com/urnetwork/sidecar/sidecartest"
	releasePackagePath := "github.com/urnetwork/sidecar/v2026/sidecartest"
	for _, framePath := range []string{packagePath, releasePackagePath} {
		dump := strings.Join([]string{
			"goroutine 41 [running]:",
			framePath + ".dumpGoroutines(0x100000)",
			"\t/src/sidecartest/barrier_stall.go:68 +0x34",
			"created by testing.(*T).Run in goroutine 1",
			"\t/go/src/testing/testing.go:2101 +0x3a8",
			"",
			"goroutine 1 [chan receive, 3 minutes]:",
			"testing.(*T).Run(0x14000102a80, {0x1029d2f4b, 0x2a}, 0x102b5d2c0)",
			"\t/go/src/testing/testing.go:2102 +0x3c4",
			"",
			"goroutine 57 gp=0x14000503dc0 m=nil [select, locked to thread] {actor: writerA, \"a key\": \"[x]:\"}:",
			framePath + ".(*BarrierDriver).awaitBaton(0x140001a2000, 0x14000196000)",
			"\t/src/sidecartest/barrier.go:590 +0x1a0",
			"created by " + framePath + ".(*BarrierDriver).Start in goroutine 41",
			"\t/src/sidecartest/barrier.go:652 +0x2c0",
			"",
			"goroutine 58 [IO wait]:",
			"internal/poll.runtime_pollWait(0x1034c8a00, 0x72)",
			"\t/go/src/runtime/netpoll.go:351 +0xa0",
			"created by net/http.(*Server).Serve in goroutine 57",
			"\t/go/src/net/http/server.go:3454 +0x3d8",
			"",
			"goroutine 60 [select]:",
			"net/http.(*persistConn).roundTrip(0x140002c6000, 0x14000306140)",
			"\t/go/src/net/http/transport.go:3105 +0x7a4",
			"net/http.(*Transport).roundTrip(0x14000100000, 0x14000304000)",
			"\t/go/src/net/http/transport.go:688 +0x4e0",
			"net/http.(*Transport).RoundTrip(...)",
			"\t/go/src/net/http/roundtrip.go:33",
			"created by " + framePath + ".(*BarrierDriver).Start in goroutine 41",
			"\t/src/sidecartest/barrier.go:652 +0x2c0",
			"",
			"goroutine 61 [sync.Cond.Wait, 2 minutes]:",
			"sync.(*Cond).Wait(0x1400012e010)",
			"\t/go/src/sync/cond.go:71 +0x8c",
			"github.com/jackc/pgx/v5/pgconn.(*PgConn).peekMessage(0x14000404000)",
			"\t/pgx/pgconn/pgconn.go:632 +0x5c",
			"",
			"goroutine 62 [IO wait]:",
			"internal/poll.runtime_pollWait(0x1034c8a00, 0x72)",
			"\t/go/src/runtime/netpoll.go:351 +0xa0",
			"github.com/redis/go-redis/v9.(*baseClient).withConn(0x14000208000, {0x1031c0, 0x140}, 0x140000a1)",
			"\t/go-redis/redis.go:1340 +0x120",
			"",
			"goroutine 59 [sync.Mutex.Lock (scan)]:",
			"sync.(*Mutex).Lock(...)",
			"",
		}, "\n")
		states := parseGoroutineDump([]byte(dump))
		got := []string{}
		for _, state := range states {
			got = append(got, fmt.Sprintf("%d|%s|%s|%d|%s", state.id, state.state, state.function, state.creatorId, state.answer))
		}
		want := []string{
			"41|running|" + framePath + ".dumpGoroutines|1|",
			"1|chan receive|testing.(*T).Run|0|",
			"57|select|" + framePath + ".(*BarrierDriver).awaitBaton|41|",
			"58|IO wait|internal/poll.runtime_pollWait|57|",
			"60|select|net/http.(*persistConn).roundTrip|41|an HTTP answer",
			"61|sync.Cond.Wait|sync.(*Cond).Wait|0|an answer from Postgres",
			"62|IO wait|internal/poll.runtime_pollWait|0|an answer from Redis",
			"59|sync.Mutex.Lock (scan)|sync.(*Mutex).Lock|0|",
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: states %q", framePath, got)
		}
		// a goroutine's frames are its block without the header, and read the same as the dump's last block
		wantFrames := "testing.(*T).Run(0x14000102a80, {0x1029d2f4b, 0x2a}, 0x102b5d2c0)\n\t/go/src/testing/testing.go:2102 +0x3c4"
		if index := slices.IndexFunc(states, func(state *goroutineState) bool { return state.id == 1 }); index < 0 || string(states[index].frames) != wantFrames {
			t.Errorf("%s: goroutine 1's frames in %q", framePath, got)
		}
		if last := parseGoroutineDump([]byte("goroutine 1 [chan receive, 4 minutes]:\n" + wantFrames)); len(last) != 1 || string(last[0].frames) != wantFrames {
			t.Errorf("%s: the last block's frames differ", framePath)
		}
	}
}

// The runtime's own dump reads back: this goroutine first and running, and one it started parked on a
// channel under its id.
func TestDumpGoroutinesReadsTheRuntimesDump(t *testing.T) {
	parked := make(chan struct{})
	defer close(parked)
	arrived := make(chan uint64)
	go func() {
		arrived <- currentGoroutineId()
		<-parked
	}()
	startedId := <-arrived
	// a buffer too small to hold it, so it grows
	states := dumpGoroutines(1)
	if len(states) == 0 || states[0].id != currentGoroutineId() || states[0].state != "running" {
		t.Fatalf("first %+v", states[0])
	}
	index := slices.IndexFunc(states, func(state *goroutineState) bool { return state.id == startedId })
	if index < 0 {
		t.Fatalf("goroutine %d is not in the dump", startedId)
	}
	// between its send and its receive it may still be on its way to park
	if started := states[index]; started.creatorId != currentGoroutineId() || (started.state != "chan receive" && started.state != "runnable") {
		t.Errorf("started %+v", started)
	}
}

func TestGoroutinesBlocked(t *testing.T) {
	sampler := &goroutineState{id: 1, state: "running"}
	cases := []struct {
		name            string
		states          []*goroutineState
		runGoroutineIds map[uint64]bool
		blocked         bool
	}{
		{"parked alone", []*goroutineState{sampler, {id: 7, state: "chan receive"}}, nil, true},
		{"not started", []*goroutineState{sampler}, nil, false},
		{"runnable", []*goroutineState{sampler, {id: 7, state: "runnable"}}, nil, false},
		{"in a system call", []*goroutineState{sampler, {id: 7, state: "syscall"}}, nil, false},
		{"on the network", []*goroutineState{sampler, {id: 7, state: "IO wait"}}, nil, false},
		{"a state not known", []*goroutineState{sampler, {id: 7, state: "chan receive (scan)"}}, nil, false},
		{"sleeping", []*goroutineState{sampler, {id: 7, state: "sleep"}}, nil, true},
		{"its own parked", []*goroutineState{sampler, {id: 7, state: "select"}, {id: 8, state: "sync.Mutex.Lock", creatorId: 7}}, nil, true},
		{"its own's own on the network", []*goroutineState{
			sampler, {id: 7, state: "select"}, {id: 8, state: "sync.WaitGroup.Wait", creatorId: 7}, {id: 9, state: "IO wait", creatorId: 8},
		}, nil, false},
		{"another's on the network", []*goroutineState{sampler, {id: 7, state: "select"}, {id: 9, state: "IO wait", creatorId: 3}}, nil, true},
		{"another's in a system call", []*goroutineState{sampler, {id: 7, state: "select"}, {id: 9, state: "syscall", creatorId: 3}}, nil, true},
		{"another's runnable", []*goroutineState{sampler, {id: 7, state: "select"}, {id: 9, state: "runnable", creatorId: 3}}, nil, false},
		{"for a store's answer", []*goroutineState{sampler, {id: 7, state: "select", answer: "an HTTP answer"}, {id: 9, state: "IO wait", creatorId: 3}}, nil, false},
		{"its own's for a store's answer", []*goroutineState{
			sampler, {id: 7, state: "chan receive"}, {id: 8, state: "select", creatorId: 7, answer: "an HTTP answer"},
		}, nil, false},
		{"another's for a store's answer", []*goroutineState{
			sampler, {id: 7, state: "chan receive"}, {id: 9, state: "IO wait", creatorId: 3, answer: "an answer from Postgres"},
		}, nil, false},
		{"a run it started on the network", []*goroutineState{
			sampler, {id: 7, state: "select"}, {id: 8, state: "IO wait", creatorId: 7}, {id: 9, state: "IO wait", creatorId: 8},
		}, map[uint64]bool{7: true, 8: true}, true},
	}
	for _, each := range cases {
		for _, state := range each.states {
			state.frames = []byte(fmt.Sprintf("the frames of %d", state.id))
		}
		blocked, seen, frames := goroutinesBlocked(each.states, 7, each.runGoroutineIds)
		if blocked != each.blocked || seen == "" {
			t.Errorf("%s: blocked %t, seen %q", each.name, blocked, seen)
		}
		wantFrames := ""
		if each.blocked {
			wantFrames = "the frames of 7"
		}
		if frames != wantFrames {
			t.Errorf("%s: frames %q", each.name, frames)
		}
	}
}

func TestAKilledActorHeldAtABarrierRunsNothingMore(t *testing.T) {
	driver, table := newBarrierFixture(t, nil)
	if err := driver.Arm("evs.head_cas", "", 0); err != nil {
		t.Fatal(err)
	}
	actor := table.Actor(t.Context(), "evs1")
	ranAfter := false
	deferredRan := make(chan struct{})
	run := driver.Start(actor, func() error {
		defer close(deferredRan)
		driver.Hit("evs.head_cas", "")
		ranAfter = true
		return nil
	})
	if err := driver.AwaitHeld(t.Context(), "evs.head_cas", ""); err != nil {
		t.Fatal(err)
	}

	actor.Kill()
	driver.AbandonHeld("evs1")

	awaitEnded(t, run)
	if err := actor.Context().Err(); err != context.Canceled {
		t.Errorf("context %v", err)
	}
	if run.Err() != nil {
		t.Errorf("err %v", run.Err())
	}
	select {
	case <-deferredRan:
		t.Fatal("a deferred call ran in a dead process")
	default:
	}

	driver.Reap()
	select {
	case <-deferredRan:
	case <-time.After(Scaled(10 * time.Second)):
		t.Fatal("the goroutine never left")
	}
	if ranAfter {
		t.Error("code after the barrier ran")
	}
}

func TestARunningActorStopsAtItsNextBarrierOnceKilled(t *testing.T) {
	driver, table := newBarrierFixture(t, nil)
	actor := table.Actor(t.Context(), "evs1")
	killed := make(chan struct{})
	reached := make(chan struct{})
	ranAfter := false
	run := driver.Start(actor, func() error {
		close(reached)
		<-killed
		driver.Hit("evs.head_cas", "")
		ranAfter = true
		return nil
	})
	<-reached
	actor.Kill()
	close(killed)
	awaitEnded(t, run)
	driver.Reap()
	if ranAfter {
		t.Error("code after the barrier ran")
	}
}

func TestARestartedActorIsANewIncarnation(t *testing.T) {
	_, table := newBarrierFixture(t, nil)
	first := table.Actor(t.Context(), "evs1")
	if table.Actor(t.Context(), "evs1") != first {
		t.Error("a running actor got a second incarnation")
	}
	first.Kill()
	second := table.Actor(t.Context(), "evs1")
	if second == first {
		t.Fatal("a killed actor was reused")
	}
	if second.Context().Err() != nil {
		t.Errorf("the new incarnation's context: %v", second.Context().Err())
	}
}

func TestActorContextCarriesItsNameAndClock(t *testing.T) {
	clock := NewFakeClock(DefaultClockStart())
	driver := NewBarrierDriver(nil)
	t.Cleanup(driver.Close)
	table := NewActorTable(clock, driver)
	actor := table.Actor(t.Context(), "evs2")
	actor.SetClockOffset(clock, 150*time.Millisecond)

	if name := ActorName(actor.Context()); name != "evs2" {
		t.Errorf("name %q", name)
	}
	if ActorName(t.Context()) != "" {
		t.Error("a plain context named an actor")
	}
	if got := clockOf(actor.Context(), clock).Now().Sub(clock.Now()); got != 150*time.Millisecond {
		t.Errorf("offset %v", got)
	}
	if clockOf(t.Context(), clock) != Clock(clock) {
		t.Error("a plain context did not fall back")
	}
}

func TestBarrierEventReadsInATrace(t *testing.T) {
	event := &BarrierEvent{Kind: BarrierHeld, Name: "evs.head_cas", Key: "repoA", Actor: "writerA"}
	if text := event.String(); !strings.Contains(text, "evs.head_cas@repoA") || !strings.Contains(text, "writerA") {
		t.Errorf("text %q", text)
	}
}
