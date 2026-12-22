// Check registration, host authority and idempotent withdrawal independently
// of the broker's database and provider fixtures.
package work

import (
	"context"
	"errors"
	"testing"
)

// A queued job cannot supply or replace the installed meter.
func TestComputeEnclaveMeterNeedsInstallation(t *testing.T) {
	job := RegisteredJob(ComputeJobEnclaveMeter)
	if job == nil {
		t.Fatal("no enclave meter job")
	}
	run := func(ctx context.Context, args []byte, want error) {
		t.Helper()
		next, err := job.Run(ctx, args)
		if next != nil || !errors.Is(err, want) {
			t.Fatalf("unexpected continuation %q or error %v, want %v", next, err, want)
		}
	}
	ctx := t.Context()
	run(ctx, nil, ErrComputeJobDepsNotInstalled)
	calls := 0
	remove := InstallComputeEnclaveMeter(func(ctx context.Context) error {
		calls++
		return ctx.Err()
	})
	defer remove()
	run(ctx, []byte("untrusted"), ErrComputeJobArgs)
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	run(stopped, nil, context.Canceled)
	if calls != 0 {
		t.Fatalf("invalid requests reached the meter %d times", calls)
	}
	run(ctx, nil, nil)
	pending := errors.New("storage pending")
	withdraw := InstallComputeEnclaveMeter(func(context.Context) error { return pending })
	defer withdraw()
	remove()
	run(ctx, nil, pending)
	withdraw()
	run(ctx, nil, ErrComputeJobDepsNotInstalled)
	if calls != 1 {
		t.Fatalf("dispatched %d passes to the original installation", calls)
	}
}
