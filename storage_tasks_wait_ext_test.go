//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// StorageTasks' wake on a clock another goroutine moves just as the wake is set (clock_at.go, QD-1425), with
// clock_wait_at_sweep_test.go's racing clock: the wake stands at its RunAt, reached, so the job runs, where a wake set
// by a timeout from an earlier reading would stand a whole move past it. The race came one run in fifty of
// TestStorageTasksRetryAFailedRunAfterADoublingBackoff before the wake was set so.

package sidecar_test

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

func TestStorageTasksRunForAMoveBetweenTheReadingAndTheWake(t *testing.T) {
	clock := newClockWaitAtRacingClock()
	tasks := sidecar.NewStorageTasks(context.Background(), clock, nil)
	t.Cleanup(tasks.CloseAndWait)
	job := newStorageTasksJob()
	tasks.Register("job", job.function)
	runAt := clock.Now().Add(30 * time.Second)
	clock.raceNextWaitFor(runAt)
	if err := tasks.Schedule(context.Background(), &sidecar.TaskRequest{Name: "job", OnceKey: "k", RunAt: runAt}); err != nil {
		t.Fatal(err)
	}
	storageTestReceive(t, job.started)
	job.release <- nil
	storageTestReceive(t, job.ended)
}
