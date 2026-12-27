package searchsigner

// The signer's jobs (CSRV-M13-01; DESIGN-COMPUTE §14.5's four searchsigner rows): each design job registered or listed
// unbuilt, an unbuilt one failing every pass closed, and the passes run only on the host that holds the jobs' lock, a
// lead's end waiting for its passes before the lock is released. Two engines share one lock as the signer's hosts
// share one database; the clock is the world's fake one, moved one interval at a time once every loop waits on it.
// The lock on the private stack's PostgreSQL is searchsignerhost's TestSearchSignerJobsRunOnceAcrossTwoHosts.

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/sidecartest"
)

// Every design job is registered or listed unbuilt, never both, and the unbuilt list names only design jobs: none
// since SRCH-M13-05's compute_sanctions_list and SRCH-M13-06's compute_search_float landed.
func TestSearchSignerJobsAreRegisteredOrUnbuilt(t *testing.T) {
	for _, design := range searchSignerJobDesigns {
		registered := searchSignerJobRuns[design.name] != nil
		unbuilt := slices.Contains(searchSignerJobUnbuilt, design.name)
		if registered == unbuilt {
			t.Errorf("%s (%s): registered %t, listed unbuilt %t", design.name, design.owner, registered, unbuilt)
		}
	}
	for _, name := range searchSignerJobUnbuilt {
		if !slices.ContainsFunc(searchSignerJobDesigns, func(design *searchSignerJobDesign) bool { return design.name == name }) {
			t.Errorf("the unbuilt list names %s, no design job", name)
		}
	}
	// a name that is no design job, a nil pass and a second registration each panic
	for _, register := range []func(){
		func() {
			registerSearchSignerJob("compute_search_elsewhere", func(ctx context.Context, signer *SearchSigner) error { return nil })
		},
		func() { registerSearchSignerJob(SearchSignerJobFloat, nil) },
		func() {
			registerSearchSignerJob(SearchSignerJobSettle, func(ctx context.Context, signer *SearchSigner) error { return nil })
		},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Error("a registration that loses or shadows a pass did not panic")
				}
			}()
			register()
		}()
	}
}

// Engine settings whose four jobs and lock retry share one interval, so one move of the clock fires every loop.
func testSearchSignerAlignedSettings(world *testSearchSignerWorld, interval time.Duration) *SearchSignerEngineSettings {
	signer := *world.settings
	signer.SettleInterval, signer.WatchInterval, signer.ListsFetchInterval, signer.FloatInterval = interval, interval, interval, interval
	settings := DefaultSearchSignerEngineSettings()
	settings.Signer = &signer
	settings.JobLeaderRetryInterval = interval
	return settings
}

// Passes that say host and the job on ran and succeed.
func testSearchSignerRecordingRuns(host string, ran chan string) map[string]SearchSignerJobRun {
	runs := map[string]SearchSignerJobRun{}
	for _, design := range searchSignerJobDesigns {
		name := design.name
		runs[name] = func(ctx context.Context, signer *SearchSigner) error {
			ran <- host + " " + name
			return nil
		}
	}
	return runs
}

// Takes one pass of each job from ran, every one host's; fails on another host's or a job twice.
func takeSearchSignerPasses(t testing.TB, ran chan string, host string) {
	t.Helper()
	seen := map[string]bool{}
	for range searchSignerJobDesigns {
		select {
		case entry := <-ran:
			passHost, job, _ := strings.Cut(entry, " ")
			if passHost != host || seen[job] {
				t.Fatalf("%s ran while %s leads (seen %v)", entry, host, seen)
			}
			seen[job] = true
		case <-time.After(sidecartest.Scaled(30 * time.Second)):
			t.Fatalf("%s's passes did not run: %v", host, seen)
		}
	}
}

// Waits until at least count timers are pending on the world's clock: every loop waiting on it.
func awaitSearchSignerTimers(t testing.TB, world *testSearchSignerWorld, count int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(world.ctx, sidecartest.Scaled(30*time.Second))
	defer cancel()
	if err := world.clock.AwaitTimers(ctx, count); err != nil {
		t.Fatalf("%d timers did not come: %v", count, world.clock.PendingTimers())
	}
}

// Two engines on one lock: the first takes the lead and runs each job at once and every interval, the second's tries
// each find it held and none of its passes runs; once the first's process ends, its lead ends and the lock is
// released, and the second's next try takes it and runs every job at once.
func TestSearchSignerJobsRunOnTheLeaderAlone(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	pki := newTestSearchSignerPki(t, world.clock.Now())
	lock := newTestSearchSignerJobLock()
	ran := make(chan string, 256)
	settings := testSearchSignerAlignedSettings(world, time.Minute)
	first := newTestSearchSignerEngine(t, world, pki, &testSearchSignerEngineOptions{lock: lock, jobRuns: testSearchSignerRecordingRuns("first", ran), settings: settings, metrics: sidecartest.NewFakeMetrics(nil)})
	if !first.engine.Ready() {
		t.Fatalf("not ready: %s", first.engine.Waiting())
	}
	if taken := <-lock.attempts; !taken {
		t.Fatal("the first host did not take the free lock")
	}
	takeSearchSignerPasses(t, ran, "first")
	second := newTestSearchSignerEngine(t, world, pki, &testSearchSignerEngineOptions{lock: lock, jobRuns: testSearchSignerRecordingRuns("second", ran), settings: settings, metrics: sidecartest.NewFakeMetrics(nil)})
	if !second.engine.Ready() {
		t.Fatalf("not ready: %s", second.engine.Waiting())
	}
	if taken := <-lock.attempts; taken {
		t.Fatal("the second host took a held lock")
	}
	// the first's four jobs and the second's lock retry wait on the clock
	awaitSearchSignerTimers(t, world, len(searchSignerJobDesigns)+1)
	for step := 0; step < 3; step++ {
		world.clock.Advance(time.Minute)
		takeSearchSignerPasses(t, ran, "first")
		if taken := <-lock.attempts; taken {
			t.Fatal("the second host took a held lock")
		}
		awaitSearchSignerTimers(t, world, len(searchSignerJobDesigns)+1)
	}
	select {
	case entry := <-ran:
		t.Fatalf("%s ran beside the leader's passes", entry)
	default:
	}
	if first.metrics.Value("urnetwork_compute_signer_job_leader") != 1 || second.metrics.Value("urnetwork_compute_signer_job_leader") != 0 {
		t.Fatal("the leader gauges do not say the first leads")
	}
	if count := first.metrics.Value("urnetwork_compute_signer_job_passes_total", SearchSignerJobSettle, searchSignerJobOutcomeOk); count != 4 {
		t.Fatalf("the first host counted %v settle passes, want 4", count)
	}
	// the first's process ends: its lead ends and the lock is released before its close returns
	first.engine.Close()
	if lock.Held() {
		t.Fatal("the first host's close left the lock held")
	}
	world.clock.Advance(time.Minute)
	if taken := <-lock.attempts; !taken {
		t.Fatal("the second host did not take the released lock")
	}
	takeSearchSignerPasses(t, ran, "second")
	if second.metrics.Value("urnetwork_compute_signer_job_leader") != 1 {
		t.Fatal("the second host's gauge does not say it leads")
	}
}

// A lead that ends mid-pass, as a lost session ends it: the pass's context ends, and the lock is released only once
// the pass has returned, so the next holder never overlaps it.
func TestSearchSignerLostLeadEndsPassesBeforeTheLockIsReleased(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	pki := newTestSearchSignerPki(t, world.clock.Now())
	lock := newTestSearchSignerJobLock()
	entered := make(chan struct{}, 8)
	release := make(chan struct{})
	ended := make(chan error, 8)
	runs := map[string]SearchSignerJobRun{}
	for _, design := range searchSignerJobDesigns {
		runs[design.name] = func(ctx context.Context, signer *SearchSigner) error { return nil }
	}
	runs[SearchSignerJobSettle] = func(ctx context.Context, signer *SearchSigner) error {
		entered <- struct{}{}
		<-ctx.Done()
		<-release
		ended <- ctx.Err()
		return ctx.Err()
	}
	served := newTestSearchSignerEngine(t, world, pki, &testSearchSignerEngineOptions{lock: lock, jobRuns: runs, metrics: sidecartest.NewFakeMetrics(nil)})
	if !served.engine.Ready() {
		t.Fatalf("not ready: %s", served.engine.Waiting())
	}
	<-lock.attempts
	<-entered
	// the other three jobs have run their first passes and wait on their intervals
	awaitSearchSignerTimers(t, world, len(searchSignerJobDesigns)-1)
	// the session is lost: the lead's context ends, and the pass sees it, but holds the lock until it returns
	func() {
		lock.stateLock.Lock()
		defer lock.stateLock.Unlock()
		lock.loseLead()
	}()
	if !lock.Held() {
		t.Fatal("the lock was released while a pass of the lead still ran")
	}
	close(release)
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("the pass's context ended with %v", err)
	}
	// the leader waits its retry on the clock only once its Hold has returned, which releases the lock first: the
	// other three jobs' interval timers stand, settle's loop sets its own as it leaves the cut pass, and the fifth is
	// the leader's
	awaitSearchSignerTimers(t, world, len(searchSignerJobDesigns)+1)
	if lock.Held() {
		t.Fatal("the lock is held after the lead ended")
	}
	if count := served.metrics.Value("urnetwork_compute_signer_job_passes_total", SearchSignerJobSettle, searchSignerJobOutcomeFailed); count != 1 {
		t.Fatalf("the cut pass counted %v failures, want 1", count)
	}
}

// With the registry's passes, any job no area has built fails every pass not_built (none since SRCH-M13-05 and -06
// registered theirs), counted and said once each, while settle and watch run SRCH-M13-04's passes, which fail closed
// with no Base source.
func TestSearchSignerUnbuiltJobFailsClosed(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	pki := newTestSearchSignerPki(t, world.clock.Now())
	lock := newTestSearchSignerJobLock()
	metrics := sidecartest.NewFakeMetrics(nil)
	served := newTestSearchSignerEngine(t, world, pki, &testSearchSignerEngineOptions{lock: lock, metrics: metrics})
	// the registry's own passes, not the test's stubs
	served.engine.deps.testJobRuns = nil
	if !served.engine.Ready() {
		t.Fatalf("not ready: %s", served.engine.Waiting())
	}
	<-lock.attempts
	// each loop has run its first pass and waits on the clock; the close waits for the lines the passes write
	awaitSearchSignerTimers(t, world, len(searchSignerJobDesigns))
	served.engine.Close()
	for _, name := range searchSignerJobUnbuilt {
		if count := metrics.Value("urnetwork_compute_signer_job_passes_total", name, searchSignerJobOutcomeNotBuilt); count != 1 {
			t.Fatalf("%s counted %v not_built passes, want 1: %q", name, count, metrics.Dump())
		}
	}
	for _, name := range []string{SearchSignerJobSettle, SearchSignerJobWatch} {
		if count := metrics.Value("urnetwork_compute_signer_job_passes_total", name, searchSignerJobOutcomeBase); count != 1 {
			t.Fatalf("%s counted %v base failures, want 1: %q", name, count, metrics.Dump())
		}
	}
	notBuilt := 0
	for _, line := range world.log.Lines() {
		if strings.Contains(line, "not_built") {
			notBuilt += 1
		}
	}
	if notBuilt != len(searchSignerJobUnbuilt) {
		t.Fatalf("%d lines said not_built, want one a job: %q", notBuilt, world.log.Lines())
	}
}

// The drain gives the jobs' passes their bound and ends them: a pass blocked on its context returns, the lead ends
// and the lock is released, and the engine is not ready from the drain on.
func TestSearchSignerDrainEndsThePasses(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	pki := newTestSearchSignerPki(t, world.clock.Now())
	lock := newTestSearchSignerJobLock()
	entered := make(chan struct{}, 8)
	runs := map[string]SearchSignerJobRun{}
	for _, design := range searchSignerJobDesigns {
		runs[design.name] = func(ctx context.Context, signer *SearchSigner) error {
			entered <- struct{}{}
			<-ctx.Done()
			return ctx.Err()
		}
	}
	served := newTestSearchSignerEngine(t, world, pki, &testSearchSignerEngineOptions{lock: lock, jobRuns: runs, metrics: sidecartest.NewFakeMetrics(nil)})
	if !served.engine.Ready() {
		t.Fatalf("not ready: %s", served.engine.Waiting())
	}
	for range searchSignerJobDesigns {
		<-entered
	}
	served.engine.Drain()
	if lock.Held() || served.engine.Ready() {
		t.Fatalf("after the drain: lock held %t, ready %t", lock.Held(), served.engine.Ready())
	}
	if served.engine.Waiting() != "draining" {
		t.Fatalf("waiting %q", served.engine.Waiting())
	}
	// a stop is no failure of the passes it cuts (TOOL-1)
	if lines := world.log.Lines(); slices.ContainsFunc(lines, func(line string) bool { return strings.Contains(line, "pass failed") }) {
		t.Fatalf("the drain is logged as the jobs' failure: %q", lines)
	}
}
