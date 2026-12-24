//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Deliveries that wait for a rotation under way are made again by the run itself, which ends once none waits, at a
// pause, at its own end, at a failure, and with its time over, after which a later run goes on.
func TestStorageMigrateRunRetriesTheKeysThatWait(t *testing.T) {
	newRun := func(interval, total time.Duration) *storageMigrationRun {
		return &storageMigrationRun{
			engine: &StorageMigrationEngine{
				args:     &StorageMigrationEngineArgs{Clock: RealClock{}.Now},
				settings: &SidecarStorageMigrateSettings{KeysRetryInterval: interval, KeysRetryTime: total}, pausing: map[Id]bool{},
			},
			migration: &SidecarMigration{MigrationId: NewId()},
		}
	}
	const interval = time.Millisecond
	tries := 0
	waitsUntil := func(last int) func() (bool, error) {
		tries = 0
		return func() (bool, error) {
			tries += 1
			return tries < last, nil
		}
	}

	if err := newRun(interval, time.Minute).retryKeys(t.Context(), waitsUntil(3)); err != nil || tries != 3 {
		t.Fatalf("deliveries that landed at the third try: %d tries, %v", tries, err)
	}
	// a run whose clock stands still asks its count of times alone
	still := newRun(interval, 4*interval)
	still.engine.args.Clock = func() time.Time { return time.Time{} }
	if err := still.retryKeys(t.Context(), waitsUntil(100)); err != nil || tries != 4 {
		t.Fatalf("deliveries that never land: %d tries, %v", tries, err)
	}
	if err := newRun(0, time.Minute).retryKeys(t.Context(), waitsUntil(100)); err != nil || tries != 0 {
		t.Fatalf("with no interval: %d tries, %v", tries, err)
	}

	// tries that take long, as over many repos, are not asked for beyond the run's time
	now := time.Date(2026, time.December, 24, 9, 0, 0, 0, time.UTC)
	slow := newRun(interval, time.Minute)
	slow.engine.args.Clock = func() time.Time { return now }
	deliverSlowly := waitsUntil(100)
	if err := slow.retryKeys(t.Context(), func() (bool, error) {
		now = now.Add(25 * time.Second)
		return deliverSlowly()
	}); err != nil || tries != 3 {
		t.Fatalf("tries of 25 s in a minute: %d tries, %v", tries, err)
	}

	refused := errors.New("gkm refused")
	if err := newRun(interval, time.Minute).retryKeys(t.Context(), func() (bool, error) { return true, refused }); !errors.Is(err, refused) {
		t.Fatalf("a delivery that failed: %v", err)
	}
	paused := newRun(interval, time.Minute)
	deliver := waitsUntil(100)
	if err := paused.retryKeys(t.Context(), func() (bool, error) {
		paused.engine.stateLock.Lock()
		defer paused.engine.stateLock.Unlock()
		paused.engine.pausing[paused.migration.MigrationId] = true
		return deliver()
	}); !errors.Is(err, errStorageMigratePaused) || tries != 1 {
		t.Fatalf("a pause: %d tries, %v", tries, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := newRun(time.Hour, 2*time.Hour).retryKeys(ctx, waitsUntil(100)); !errors.Is(err, context.Canceled) || tries != 0 {
		t.Fatalf("the run's end: %d tries, %v", tries, err)
	}
}
