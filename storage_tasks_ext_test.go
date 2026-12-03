//go:build !sidecar_http && !sidecar_page && !ios_extension

// StorageTasks (§11.13.1's work row): a held store's jobs in memory on the injected clock, coalesced by once key with
// a successor for a request during a run, rerun after a doubling backoff, P0 ahead of P2, ended and held while an app
// is not in use, cut off at MaxTime, and ended by the close. Every run is started by the call that made it due, so a
// test reads Running and PendingRequests right after that call; a job's own channels say when its function runs.

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

// How long a test waits for what must arrive before it fails: a broken test's bound, never a proof.
const storageTestGuard = 30 * time.Second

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

func TestStorageTasksRefuseRequestsPastTheirBound(t *testing.T) {
	settings := sidecar.DefaultStorageTasksSettings()
	settings.PendingMaxCount = 2
	tasks, _ := newStorageTestTasks(t, settings)
	tasks.SetInUse(false)
	for _, onceKey := range []string{"a", "b"} {
		if err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: "job", OnceKey: onceKey}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: "job", OnceKey: "c"}); err == nil {
		t.Fatal("a request past the bound was taken")
	}
	// one of a key already pending coalesces, past the bound or not
	if err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: "job", OnceKey: "a"}); err != nil {
		t.Fatal(err)
	}
	for _, request := range []*sidecar.TaskRequest{nil, {Name: "job"}, {OnceKey: "k"}, {Name: "job", OnceKey: "d", MaxTime: -time.Second}} {
		if err := tasks.Schedule(context.Background(), request); err == nil {
			t.Fatalf("took %+v", request)
		}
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
