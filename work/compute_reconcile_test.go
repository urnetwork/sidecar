package work

import (
	"context"
	"errors"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/sidecartest"
)

// The process's Env as compute_reconcile reads it: its clock alone.
type reconcileJobEnv struct {
	operator.Env
	clock operator.Clock
}

func (self *reconcileJobEnv) Clock() (operator.Clock, error) {
	return self.clock, nil
}

// The registered job reports the day before its run and every step beside it, and a run that failed keeps that day when
// it continues past the next midnight.
func TestComputeReconcileJobKeepsItsDay(t *testing.T) {
	job := RegisteredJob(ComputeJobReconcile)
	if job == nil {
		t.Fatal("compute_reconcile is not registered")
	}
	clock := sidecartest.NewFakeClock(time.Date(2026, time.November, 25, 4, 0, 0, 0, time.UTC))
	previousEnv := operator.GlobalEnv()
	operator.SetGlobalEnv(&reconcileJobEnv{clock: clock})
	defer operator.SetGlobalEnv(previousEnv)

	removeEmpty := InstallComputeJobDeps(&ComputeJobDeps{})
	defer removeEmpty()
	if next, err := job.Run(t.Context(), nil); next != nil || !errors.Is(err, ErrComputeJobDepsNotInstalled) {
		t.Fatalf("a worker with no report: %q, %v", next, err)
	}

	unreadable := errors.New("synthetic ledger outage")
	var reportErr error
	var reported, balanced []time.Time
	remove := InstallComputeJobDeps(&ComputeJobDeps{
		ReconcileRun: func(ctx context.Context, day time.Time) error {
			reported = append(reported, day)
			return reportErr
		},
		ReconcileSteps: []ComputeReconcileStep{func(ctx context.Context, day time.Time) error {
			balanced = append(balanced, day)
			return nil
		}},
	})
	defer remove()
	day := time.Date(2026, time.November, 24, 0, 0, 0, 0, time.UTC)
	reportErr = unreadable
	next, err := job.Run(t.Context(), nil)
	if string(next) != "2026-11-24" || !errors.Is(err, unreadable) {
		t.Fatalf("a failed report continues at %q, %v", next, err)
	}
	clock.AdvanceTo(time.Date(2026, time.November, 26, 0, 30, 0, 0, time.UTC))
	reportErr = nil
	if next, err := job.Run(t.Context(), next); next != nil || err != nil {
		t.Fatalf("the continued report: %q, %v", next, err)
	}
	for _, days := range [][]time.Time{reported, balanced} {
		if len(days) != 2 || !days[0].Equal(day) || !days[1].Equal(day) {
			t.Fatalf("the report and its step ran for %v, want %v twice", days, day)
		}
	}
	// a day still open, and words that are no day
	for _, args := range []string{"2026-11-26", "yesterday"} {
		if next, err := job.Run(t.Context(), []byte(args)); next != nil || !errors.Is(err, ErrComputeJobArgs) {
			t.Fatalf("args %q: %q, %v", args, next, err)
		}
	}
	if len(reported) != 2 {
		t.Fatalf("a refused run reported %v", reported)
	}
}
