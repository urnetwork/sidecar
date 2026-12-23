//go:build !sidecar_http && !sidecar_page && !ios_extension

// StorageTasks (§11.13.1's work row): a held store's jobs in memory on the injected clock, coalesced by once key with
// a successor for a request during a run, rerun after a doubling backoff, P0 ahead of P2, ended and held while an app
// is not in use, cut off at MaxTime, and ended by the close; a RunAt kept through a sleep, a clock set back and a clock
// moved as its wake is set; a panic one run's failure; and the queue bounded by what it holds. Every run is started by
// the call that made it due, so a test reads Running and PendingRequests right after that call; a job's own channels
// say when its function runs.

package sidecar_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

// How long a test waits for what must arrive before it fails: a broken test's bound, never a proof.
var storageTestGuard = sidecar.ScaledForTest(30 * time.Second)

// A value from channel, or the test fails once the guard passes.
func storageTestReceive[T any](t *testing.T, channel chan T) T {
	t.Helper()
	select {
	case value := <-channel:
		return value
	case <-time.After(storageTestGuard):
		t.Fatal("nothing arrived")
	}
	var zero T
	return zero
}

// A job a test holds: each run sends its args on started, then returns what release sends, or its ctx's error.
type storageTasksJob struct {
	started chan []byte
	release chan error
	ended   chan error
}

func newStorageTasksJob() *storageTasksJob {
	return &storageTasksJob{started: make(chan []byte, 16), release: make(chan error, 16), ended: make(chan error, 16)}
}

func (self *storageTasksJob) function(ctx context.Context, args []byte) error {
	self.started <- args
	var err error
	select {
	case err = <-self.release:
	case <-ctx.Done():
		err = ctx.Err()
	}
	self.ended <- err
	return err
}

// Waits until count runs have ended, each with its end in the tasks' state.
func storageTasksAwaitEnded(t *testing.T, tasks *sidecar.StorageTasks, count uint64) {
	t.Helper()
	for {
		ended, changed := tasks.EndedRunCount()
		if count <= ended {
			return
		}
		select {
		case <-changed:
		case <-time.After(storageTestGuard):
			t.Fatalf("%d runs ended, want %d", ended, count)
		}
	}
}

// Tasks on a fake clock, closed and waited for at the test's end.
func newStorageTestTasks(t *testing.T, settings *sidecar.StorageTasksSettings) (*sidecar.StorageTasks, *sidecartest.FakeClock) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	tasks := sidecar.NewStorageTasks(context.Background(), clock, settings)
	t.Cleanup(tasks.CloseAndWait)
	return tasks, clock
}

func TestStorageTasksRunAtTheirRunAtOnTheClock(t *testing.T) {
	tasks, clock := newStorageTestTasks(t, nil)
	job := newStorageTasksJob()
	tasks.Register("job", job.function)
	err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: "job", OnceKey: "k", Args: []byte("a"), RunAt: clock.Now().Add(5 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if running := tasks.Running(); len(running) != 0 {
		t.Fatalf("running %v before its RunAt", running)
	}
	clock.Advance(5*time.Minute - time.Millisecond)
	if running := tasks.Running(); len(running) != 0 {
		t.Fatalf("running %v a millisecond before its RunAt", running)
	}
	clock.Advance(time.Millisecond)
	if running := tasks.Running(); !slices.Equal(running, []string{"job"}) {
		t.Fatalf("running %v at its RunAt", running)
	}
	if args := storageTestReceive(t, job.started); string(args) != "a" {
		t.Fatalf("ran with %q", args)
	}
	job.release <- nil
	storageTestReceive(t, job.ended)
}

func TestStorageTasksCoalesceByJobAndOnceKey(t *testing.T) {
	tasks, clock := newStorageTestTasks(t, nil)
	job := newStorageTasksJob()
	tasks.Register("job", job.function)
	other := newStorageTasksJob()
	tasks.Register("other", other.function)
	tasks.SetInUse(false)
	now := clock.Now()
	for _, request := range []*sidecar.TaskRequest{
		{Name: "job", OnceKey: "k", Args: []byte("first"), RunAt: now.Add(10 * time.Minute)},
		{Name: "job", OnceKey: "k", Args: []byte("second"), RunAt: now.Add(5 * time.Minute), MaxTime: 2 * time.Hour},
		{Name: "job", OnceKey: "k", Args: []byte("third"), RunAt: now.Add(7 * time.Minute)},
		// one once key in another job is another request, as server's RunOnce keys it
		{Name: "other", OnceKey: "k", Args: []byte("other"), RunAt: now.Add(5 * time.Minute)},
	} {
		if err := tasks.Schedule(context.Background(), request); err != nil {
			t.Fatal(err)
		}
	}
	pending := tasks.PendingRequests()
	if len(pending) != 2 {
		t.Fatalf("%d pending, want 2", len(pending))
	}
	coalesced := pending[0]
	if coalesced.Name != "job" || string(coalesced.Args) != "first" || !coalesced.RunAt.Equal(now.Add(5*time.Minute)) || coalesced.MaxTime != 2*time.Hour {
		t.Fatalf("coalesced to %+v, want the first args at the sooner RunAt and the longer MaxTime", coalesced)
	}
	tasks.SetInUse(true)
	clock.Advance(5 * time.Minute)
	// both P2, one at a time, in the order they were asked
	if args := storageTestReceive(t, job.started); string(args) != "first" {
		t.Fatalf("job ran with %q", args)
	}
	job.release <- nil
	storageTestReceive(t, job.ended)
	if args := storageTestReceive(t, other.started); string(args) != "other" {
		t.Fatalf("other ran with %q", args)
	}
	other.release <- nil
	storageTestReceive(t, other.ended)
	storageTasksAwaitEnded(t, tasks, 2)
	// three requests of one key ran once
	if pending := tasks.PendingRequests(); len(pending) != 0 {
		t.Fatalf("%d still pending", len(pending))
	}
}

func TestStorageTasksARequestDuringARunOwnsOneSuccessor(t *testing.T) {
	tasks, clock := newStorageTestTasks(t, nil)
	job := newStorageTasksJob()
	tasks.Register("job", job.function)
	if err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: "job", OnceKey: "k", Args: []byte("running")}); err != nil {
		t.Fatal(err)
	}
	if args := storageTestReceive(t, job.started); string(args) != "running" {
		t.Fatalf("ran with %q", args)
	}
	// two requests while it runs: one successor, its args the first's, its RunAt now
	for _, args := range []string{"successor", "later"} {
		if err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: "job", OnceKey: "k", Args: []byte(args), RunAt: clock.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	if running := tasks.Running(); !slices.Equal(running, []string{"job"}) {
		t.Fatalf("running %v: the successor must wait for the run", running)
	}
	if pending := tasks.PendingRequests(); len(pending) != 1 || string(pending[0].Args) != "successor" {
		t.Fatalf("pending %v, want the one successor", pending)
	}
	job.release <- nil
	storageTestReceive(t, job.ended)
	if args := storageTestReceive(t, job.started); string(args) != "successor" {
		t.Fatalf("the successor ran with %q", args)
	}
	job.release <- nil
	storageTestReceive(t, job.ended)
}

func TestStorageTasksRetryAFailedRunAfterADoublingBackoff(t *testing.T) {
	settings := sidecar.DefaultStorageTasksSettings()
	settings.RetryMinTimeout = 1 * time.Minute
	settings.RetryMaxTimeout = 3 * time.Minute
	tasks, clock := newStorageTestTasks(t, settings)
	job := newStorageTasksJob()
	tasks.Register("job", job.function)
	if err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: "job", OnceKey: "k", Args: []byte("a")}); err != nil {
		t.Fatal(err)
	}
	failed := errors.New("a failed run")
	for i, backoff := range []time.Duration{1 * time.Minute, 2 * time.Minute, 3 * time.Minute, 3 * time.Minute} {
		storageTestReceive(t, job.started)
		job.release <- failed
		storageTestReceive(t, job.ended)
		storageTasksAwaitEnded(t, tasks, uint64(i+1))
		pending := tasks.PendingRequests()
		if len(pending) != 1 {
			t.Fatalf("%d pending after a failed run, want its rerun", len(pending))
		}
		if want := clock.Now().Add(backoff); !pending[0].RunAt.Equal(want) || string(pending[0].Args) != "a" {
			t.Fatalf("rerun at %v with %q, want %v after the backoff", pending[0].RunAt, pending[0].Args, want)
		}
		clock.Advance(backoff - time.Millisecond)
		if running := tasks.Running(); len(running) != 0 {
			t.Fatalf("rerun before its backoff passed")
		}
		clock.Advance(time.Millisecond)
	}
	storageTestReceive(t, job.started)
	job.release <- nil
	storageTestReceive(t, job.ended)
}

func TestStorageTasksRunP0AheadOfP2(t *testing.T) {
	settings := sidecar.DefaultStorageTasksSettings()
	settings.P0TaskNames = []string{"shred"}
	settings.P0RunConcurrency = 1
	settings.P2RunConcurrency = 1
	tasks, _ := newStorageTestTasks(t, settings)
	shred := newStorageTasksJob()
	tasks.Register("shred", shred.function)
	evacuate := newStorageTasksJob()
	tasks.Register("evacuate", evacuate.function)
	tasks.SetInUse(false)
	// the P2 request first, so only its class puts the P0 one ahead
	for _, name := range []string{"evacuate", "shred"} {
		if err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: name, OnceKey: name}); err != nil {
			t.Fatal(err)
		}
	}
	tasks.SetInUse(true)
	if running := tasks.Running(); !slices.Equal(running, []string{"shred"}) {
		t.Fatalf("running %v: P0 goes first and P2 waits while it runs", running)
	}
	storageTestReceive(t, shred.started)
	shred.release <- nil
	storageTestReceive(t, shred.ended)
	storageTestReceive(t, evacuate.started)
	evacuate.release <- nil
	storageTestReceive(t, evacuate.ended)
}

func TestStorageTasksAP0RunStartsWhileP2Runs(t *testing.T) {
	settings := sidecar.DefaultStorageTasksSettings()
	settings.P0TaskNames = []string{"shred"}
	tasks, _ := newStorageTestTasks(t, settings)
	shred := newStorageTasksJob()
	tasks.Register("shred", shred.function)
	evacuate := newStorageTasksJob()
	tasks.Register("evacuate", evacuate.function)
	if err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: "evacuate", OnceKey: "evacuate"}); err != nil {
		t.Fatal(err)
	}
	storageTestReceive(t, evacuate.started)
	// P0 never waits behind P2
	if err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: "shred", OnceKey: "shred"}); err != nil {
		t.Fatal(err)
	}
	if running := tasks.Running(); !slices.Equal(running, []string{"evacuate", "shred"}) {
		t.Fatalf("running %v", running)
	}
	storageTestReceive(t, shred.started)
	shred.release <- nil
	evacuate.release <- nil
	storageTestReceive(t, shred.ended)
	storageTestReceive(t, evacuate.ended)
}

func TestStorageTasksHoldEveryRunWhileTheAppIsNotInUse(t *testing.T) {
	tasks, clock := newStorageTestTasks(t, nil)
	job := newStorageTasksJob()
	tasks.Register("job", job.function)
	tasks.SetInUse(false)
	runAt := clock.Now()
	if err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: "job", OnceKey: "k", Args: []byte("a"), RunAt: runAt}); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Hour)
	if running := tasks.Running(); len(running) != 0 {
		t.Fatalf("running %v while not in use", running)
	}
	tasks.SetInUse(true)
	storageTestReceive(t, job.started)
	// going out of use ends the run through its ctx, and it waits, unchanged, with no backoff
	tasks.SetInUse(false)
	if err := storageTestReceive(t, job.ended); !errors.Is(err, context.Canceled) {
		t.Fatalf("the run ended with %v", err)
	}
	storageTasksAwaitEnded(t, tasks, 1)
	pending := tasks.PendingRequests()
	if len(pending) != 1 || !pending[0].RunAt.Equal(runAt) || string(pending[0].Args) != "a" {
		t.Fatalf("waits as %v, want its own RunAt and args", pending)
	}
	if running := tasks.Running(); len(running) != 0 {
		t.Fatalf("running %v while not in use", running)
	}
	tasks.SetInUse(true)
	if args := storageTestReceive(t, job.started); string(args) != "a" {
		t.Fatalf("ran again with %q", args)
	}
	job.release <- nil
	storageTestReceive(t, job.ended)
}

func TestStorageTasksEndARunAtItsMaxTime(t *testing.T) {
	tasks, clock := newStorageTestTasks(t, nil)
	job := newStorageTasksJob()
	tasks.Register("job", job.function)
	if err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: "job", OnceKey: "k", MaxTime: 10 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	storageTestReceive(t, job.started)
	if err := clock.AwaitTimers(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	clock.Advance(10 * time.Minute)
	if err := storageTestReceive(t, job.ended); !errors.Is(err, context.Canceled) {
		t.Fatalf("the run ended with %v at its MaxTime", err)
	}
}

func TestStorageTasksWaitForTheirJobsFunction(t *testing.T) {
	tasks, _ := newStorageTestTasks(t, nil)
	if err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: "job", OnceKey: "k"}); err != nil {
		t.Fatal(err)
	}
	if running := tasks.Running(); len(running) != 0 {
		t.Fatalf("running %v with no function", running)
	}
	job := newStorageTasksJob()
	tasks.Register("job", job.function)
	storageTestReceive(t, job.started)
	job.release <- nil
	storageTestReceive(t, job.ended)
}

func TestStorageTasksCloseEndsTheirRuns(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	tasks := sidecar.NewStorageTasks(context.Background(), clock, nil)
	job := newStorageTasksJob()
	tasks.Register("job", job.function)
	if err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: "job", OnceKey: "k"}); err != nil {
		t.Fatal(err)
	}
	storageTestReceive(t, job.started)
	tasks.CloseAndWait()
	if err := storageTestReceive(t, job.ended); !errors.Is(err, context.Canceled) {
		t.Fatalf("the run ended with %v", err)
	}
	if err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: "job", OnceKey: "k"}); !errors.Is(err, sidecar.ErrStorageTasksClosed) {
		t.Fatalf("a request after the close: %v", err)
	}
}

// A store that closes ends its context before its tasks: the run that was cut off is no failure, and says nothing.
func TestStorageTasksLogNoRunTheirContextEnded(t *testing.T) {
	log := &storageTestLogger{Logger: sidecar.NewNoopLogger()}
	settings := sidecar.DefaultStorageTasksSettings()
	settings.Log = log
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	tasks := sidecar.NewStorageTasks(ctx, sidecartest.NewFakeClock(sidecartest.DefaultClockStart()), settings)
	job := newStorageTasksJob()
	tasks.Register("job", job.function)
	if err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: "job", OnceKey: "k"}); err != nil {
		t.Fatal(err)
	}
	storageTestReceive(t, job.started)
	cancel()
	if err := storageTestReceive(t, job.ended); !errors.Is(err, context.Canceled) {
		t.Fatalf("the run ended with %v", err)
	}
	tasks.CloseAndWait()
	if lines := log.errorLines(); len(lines) != 0 {
		t.Fatalf("a closing store's run logged %q", lines)
	}
}

func TestStorageTasksRefuseRequestsPastTheirBound(t *testing.T) {
	settings := sidecar.DefaultStorageTasksSettings()
	settings.RequestOverheadByteCount = 100
	// room for two requests of 4 bytes of names and 10 of args
	settings.PendingMaxByteCount = 2 * (100 + 4 + 10)
	tasks, _ := newStorageTestTasks(t, settings)
	job := newStorageTasksJob()
	tasks.Register("job", job.function)
	tasks.SetInUse(false)
	request := func(onceKey string) *sidecar.TaskRequest {
		return &sidecar.TaskRequest{Name: "job", OnceKey: onceKey, Args: make([]byte, 10)}
	}
	for _, onceKey := range []string{"a", "b"} {
		if err := tasks.Schedule(context.Background(), request(onceKey)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tasks.Schedule(context.Background(), request("c")); err == nil {
		t.Fatal("a request past the bound was taken")
	}
	// one of a key already pending coalesces, past the bound or not
	if err := tasks.Schedule(context.Background(), request("a")); err != nil {
		t.Fatal(err)
	}
	for _, request := range []*sidecar.TaskRequest{nil, {Name: "job"}, {OnceKey: "k"}, {Name: "job", OnceKey: "d", MaxTime: -time.Second}} {
		if err := tasks.Schedule(context.Background(), request); err == nil {
			t.Fatalf("took %+v", request)
		}
	}
	// a run takes its request's room with it, and gives the room back once it ends
	tasks.SetInUse(true)
	for ended := uint64(1); ended <= 2; ended += 1 {
		storageTestReceive(t, job.started)
		job.release <- nil
		storageTasksAwaitEnded(t, tasks, ended)
	}
	tasks.SetInUse(false)
	for _, onceKey := range []string{"c", "d"} {
		if err := tasks.Schedule(context.Background(), request(onceKey)); err != nil {
			t.Fatalf("a request once the runs ended: %v", err)
		}
	}
	if err := tasks.Schedule(context.Background(), request("e")); err == nil {
		t.Fatal("a request past the bound again was taken")
	}
}

// The OS's clocks as a device has them: a wall clock a test sets back, or moves on as a sleep does, and timers that run
// on time awake alone, which neither moves. It is no ClockAt, as the real clock is none.
type storageTestDeviceClock struct {
	awake *sidecartest.FakeClock

	stateLock  sync.Mutex
	wallOffset time.Duration
}

func (self *storageTestDeviceClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.awake.Now().Add(self.wallOffset)
}

func (self *storageTestDeviceClock) After(timeout time.Duration) <-chan time.Time {
	return self.awake.After(timeout)
}

func (self *storageTestDeviceClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	return self.awake.AfterFunc(timeout, function)
}

// Moves the wall clock alone.
func (self *storageTestDeviceClock) moveWall(step time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.wallOffset += step
}

// Tasks on a device's clocks, closed and waited for at the test's end, with one job registered.
func newStorageTestDeviceTasks(t *testing.T, settings *sidecar.StorageTasksSettings) (*sidecar.StorageTasks, *storageTestDeviceClock, *storageTasksJob) {
	clock := &storageTestDeviceClock{awake: sidecartest.NewFakeClock(sidecartest.DefaultClockStart())}
	tasks := sidecar.NewStorageTasks(context.Background(), clock, settings)
	t.Cleanup(tasks.CloseAndWait)
	job := newStorageTasksJob()
	tasks.Register("job", job.function)
	return tasks, clock, job
}

// A wake that fires before its RunAt, the clock having been set back since it was set, is set again: the job runs at
// its RunAt by the clock as it now is.
func TestStorageTasksWaitOutAClockSetBack(t *testing.T) {
	for _, wakeMaxInterval := range []time.Duration{0, time.Minute} {
		settings := sidecar.DefaultStorageTasksSettings()
		settings.WakeMaxInterval = wakeMaxInterval
		tasks, clock, job := newStorageTestDeviceTasks(t, settings)
		if err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: "job", OnceKey: "k", RunAt: clock.Now().Add(5 * time.Minute)}); err != nil {
			t.Fatal(err)
		}
		clock.moveWall(-3 * time.Minute)
		clock.awake.Advance(8*time.Minute - time.Millisecond)
		if running := tasks.Running(); len(running) != 0 {
			t.Fatalf("wake at most %v: running %v before its RunAt by the clock set back", wakeMaxInterval, running)
		}
		clock.awake.Advance(time.Millisecond)
		if running := tasks.Running(); !slices.Equal(running, []string{"job"}) {
			t.Fatalf("wake at most %v: running %v at its RunAt by the clock set back", wakeMaxInterval, running)
		}
		storageTestReceive(t, job.started)
		job.release <- nil
		storageTestReceive(t, job.ended)
	}
}

// A device asleep through a RunAt runs the job within WakeMaxInterval of waking, though its timers did not run while
// it slept; one that wakes to a call starts it at that call.
func TestStorageTasksRunAfterASleepPastTheirRunAt(t *testing.T) {
	tasks, clock, job := newStorageTestDeviceTasks(t, nil)
	if err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: "job", OnceKey: "k", RunAt: clock.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	clock.awake.Advance(30 * time.Second)
	clock.moveWall(8 * time.Hour)
	clock.awake.Advance(sidecar.DefaultStorageTasksSettings().WakeMaxInterval)
	if running := tasks.Running(); !slices.Equal(running, []string{"job"}) {
		t.Fatalf("running %v a wake's interval after a sleep past its RunAt", running)
	}
	storageTestReceive(t, job.started)
	job.release <- nil
	storageTestReceive(t, job.ended)
	storageTasksAwaitEnded(t, tasks, 1)
	// asleep again, and the person opens the app
	if err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: "job", OnceKey: "k", RunAt: clock.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	tasks.SetInUse(false)
	clock.moveWall(8 * time.Hour)
	tasks.SetInUse(true)
	if running := tasks.Running(); !slices.Equal(running, []string{"job"}) {
		t.Fatalf("running %v as the app came into use past its RunAt", running)
	}
	storageTestReceive(t, job.started)
	job.release <- nil
	storageTestReceive(t, job.ended)
}

// A RunAt is a time of day: the monotonic reading a caller's time carries, which a sleep does not move, is dropped.
func TestStorageTasksKeepNoMonotonicReading(t *testing.T) {
	tasks := sidecar.NewStorageTasks(context.Background(), nil, nil)
	t.Cleanup(tasks.CloseAndWait)
	tasks.SetInUse(false)
	runAt := time.Now().Add(time.Hour)
	if !strings.Contains(runAt.String(), "m=") {
		t.Fatal("the real clock's reading carries no monotonic one")
	}
	for _, request := range []*sidecar.TaskRequest{
		{Name: "job", OnceKey: "k", RunAt: runAt.Add(time.Hour)},
		// coalesced to the sooner
		{Name: "job", OnceKey: "k", RunAt: runAt},
	} {
		if err := tasks.Schedule(context.Background(), request); err != nil {
			t.Fatal(err)
		}
		pending := tasks.PendingRequests()
		if len(pending) != 1 || !pending[0].RunAt.Equal(request.RunAt.Round(0)) || strings.Contains(pending[0].RunAt.String(), "m=") {
			t.Fatalf("pending at %v, want %v with no monotonic reading", pending[0].RunAt, request.RunAt.Round(0))
		}
	}
}

// A Logger that keeps its error lines.
type storageTestLogger struct {
	sidecar.Logger

	stateLock sync.Mutex
	lines     []string
}

func (self *storageTestLogger) Errorf(format string, args ...any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lines = append(self.lines, fmt.Sprintf(format, args...))
}

func (self *storageTestLogger) errorLines() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.lines)
}

// A job's panic is its run's failure, logged and run again after the backoff, and ends nothing else.
func TestStorageTasksTakeAPanicForAFailedRun(t *testing.T) {
	log := &storageTestLogger{Logger: sidecar.NewNoopLogger()}
	settings := sidecar.DefaultStorageTasksSettings()
	settings.Log = log
	tasks, clock := newStorageTestTasks(t, settings)
	runs := make(chan int, 16)
	runCount := 0
	tasks.Register("job", func(ctx context.Context, args []byte) error {
		runCount += 1
		runs <- runCount
		if runCount == 1 {
			panic("a bug of the job's")
		}
		return nil
	})
	if err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: "job", OnceKey: "k"}); err != nil {
		t.Fatal(err)
	}
	storageTestReceive(t, runs)
	storageTasksAwaitEnded(t, tasks, 1)
	if pending := tasks.PendingRequests(); len(pending) != 1 || !pending[0].RunAt.Equal(clock.Now().Add(settings.RetryMinTimeout)) {
		t.Fatalf("pending %v after a panic, want its rerun after the backoff", pending)
	}
	if lines := log.errorLines(); len(lines) != 1 || !strings.Contains(lines[0], "job") || !strings.Contains(lines[0], "a bug of the job's") {
		t.Fatalf("logged %q", lines)
	}
	clock.Advance(settings.RetryMinTimeout)
	if run := storageTestReceive(t, runs); run != 2 {
		t.Fatalf("run %d", run)
	}
	storageTasksAwaitEnded(t, tasks, 2)
	if lines := log.errorLines(); len(lines) != 1 {
		t.Fatalf("a run that passed was logged: %q", lines)
	}
}

// A run a pause ended is no failure, and logs nothing.
func TestStorageTasksLogNoRunAPauseEnded(t *testing.T) {
	log := &storageTestLogger{Logger: sidecar.NewNoopLogger()}
	settings := sidecar.DefaultStorageTasksSettings()
	settings.Log = log
	tasks, _ := newStorageTestTasks(t, settings)
	job := newStorageTasksJob()
	tasks.Register("job", job.function)
	if err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: "job", OnceKey: "k"}); err != nil {
		t.Fatal(err)
	}
	storageTestReceive(t, job.started)
	tasks.SetInUse(false)
	storageTestReceive(t, job.ended)
	storageTasksAwaitEnded(t, tasks, 1)
	if lines := log.errorLines(); len(lines) != 0 {
		t.Fatalf("logged %q", lines)
	}
}

// The P0 jobs the defaults name are evs's, by the names evsservice registers them under.
func TestStorageTasksP0NamesAreEvsJobs(t *testing.T) {
	want := []string{evsservice.EvsShredTaskName, evsservice.EvsErasureFinishTaskName, evsservice.EvsReconcileTaskName}
	if got := sidecar.DefaultStorageTasksSettings().P0TaskNames; !slices.Equal(got, want) {
		t.Fatalf("P0 jobs %v, want %v", got, want)
	}
	// the P2 jobs are none of them
	for _, name := range []string{evsservice.EvsEvacuateTaskName, evsservice.EvsNightlyTaskName, evsservice.EvsCollectTaskName, evsservice.EvsEpochCopyTaskName, evsservice.EvsDropTaskName} {
		if slices.Contains(want, name) {
			t.Fatalf("%s is P0", name)
		}
	}
}
