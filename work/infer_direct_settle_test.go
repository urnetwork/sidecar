package work

// compute_direct_settle's install (INFER-M12-05): a process that installed no run fails each run and waits, one that
// installed one runs it, and removing it leaves a later install in place.

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestComputeDirectSettleRunsWhatIsInstalled(t *testing.T) {
	job := RegisteredJob(ComputeJobDirectSettle)
	if job == nil {
		t.Fatal("compute_direct_settle is not registered")
	}
	if _, err := job.Run(context.Background(), nil); !errors.Is(err, ErrComputeJobDepsNotInstalled) {
		t.Fatalf("a run with nothing installed: %v", err)
	}
	runs := 0
	failing := errors.New("a provider's Redis did not answer")
	remove := InstallComputeDirectSettle(func(ctx context.Context) error {
		runs += 1
		return failing
	})
	if _, err := job.Run(context.Background(), nil); !errors.Is(err, failing) || runs != 1 {
		t.Fatalf("the installed run: %v, %d runs", err, runs)
	}
	later := 0
	removeLater := InstallComputeDirectSettle(func(ctx context.Context) error {
		later += 1
		return nil
	})
	remove()
	if _, err := job.Run(context.Background(), nil); err != nil || later != 1 || runs != 1 {
		t.Fatalf("an earlier install's removal took the later one: %v, %d, %d", err, later, runs)
	}
	removeLater()
	if _, err := job.Run(context.Background(), nil); !errors.Is(err, ErrComputeJobDepsNotInstalled) {
		t.Fatalf("a run after the last removal: %v", err)
	}
}

// Direct calls are settled every minute from a process that installed the run, and one that installed none has no
// schedule for it, so it fails nothing while no provider is called directly.
func TestComputeDirectSettleIsScheduledWhereItIsInstalled(t *testing.T) {
	scheduled := func() *ComputeJob {
		for _, job := range ComputeJobDesign(nil) {
			if job.Name == ComputeJobDirectSettle {
				return job
			}
		}
		t.Fatal("compute_direct_settle is no job of the design")
		return nil
	}
	if job := scheduled(); job.Cadence != ComputeJobCadenceQueued {
		t.Fatalf("with nothing installed it has cadence %d", job.Cadence)
	}
	remove := InstallComputeDirectSettle(func(ctx context.Context) error { return nil })
	if job := scheduled(); job.Cadence != ComputeJobCadenceEvery || job.Interval != time.Minute {
		t.Fatalf("installed it has cadence %d every %v", job.Cadence, job.Interval)
	}
	remove()
	if job := scheduled(); job.Cadence != ComputeJobCadenceQueued {
		t.Fatalf("removed it has cadence %d", job.Cadence)
	}
}
