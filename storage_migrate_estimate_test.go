//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"testing"
	"time"
)

// A move's time left starts at the set rate and goes on at the one its copies measured, over the repos still to copy
// alone (HOME-4, DESIGN 18.4's EstimateMillis).
func TestStorageMigrateTimeLeftFollowsTheMeasuredRate(t *testing.T) {
	const mib = int64(1024 * 1024)
	first := &SidecarMigrationRepo{RepoId: NewId(), ByteCount: 80 * mib, Step: SidecarMigrationStepInventoried}
	second := &SidecarMigrationRepo{RepoId: NewId(), ByteCount: 40 * mib, Step: SidecarMigrationStepInventoried}
	left := &SidecarMigrationRepo{RepoId: NewId(), ByteCount: 1000 * mib, Step: SidecarMigrationStepSkipped}
	run := &storageMigrationRun{
		engine:    &StorageMigrationEngine{settings: &SidecarStorageMigrateSettings{EstimateByteRate: 4 * mib, EstimateSetTime: 10 * time.Second}},
		migration: &SidecarMigration{MigrationId: NewId(), Repos: []*SidecarMigrationRepo{first, second, left}},
	}
	wants := func(when string, want time.Duration) {
		t.Helper()
		if got := run.timeLeft(); got != want {
			t.Fatalf("%s: %s left, want %s", when, got, want)
		}
	}
	wants("the inventory", 31*time.Second)
	// 80 MiB in 70 s, with 40 MiB in 10 s beside it: 1.5 MiB/s
	first.Step = SidecarMigrationStepFinal
	run.pace.copied(first.ByteCount, 70*time.Second)
	wants("after a slow copy", 27*time.Second)
	for _, step := range []SidecarMigrationStep{SidecarMigrationStepVerified, SidecarMigrationStepActivated, SidecarMigrationStepFreeing,
		SidecarMigrationStepDelivering, SidecarMigrationStepFreed, SidecarMigrationStepMerged} {
		first.Step = step
		wants("the copied repo at "+string(step), 27*time.Second)
	}
	second.Step = SidecarMigrationStepFreed
	wants("the end", 0)
}

// Small repos take a call's time and not their bytes', so a few of them leave a large one's estimate near the set rate,
// and a clock that stood still or went back measures nothing.
func TestStorageMigratePaceKeepsTheSetRateBesideSmallCopies(t *testing.T) {
	const setRate = int64(4 * 1024 * 1024)
	pace := &storageMigratePace{}
	if rate := pace.byteRate(setRate, 0); rate != float64(setRate) {
		t.Fatalf("nothing measured reads %f", rate)
	}
	for range 5 {
		pace.copied(2048, 200*time.Millisecond)
	}
	if rate := pace.byteRate(setRate, 10*time.Second); rate < float64(setRate)*0.9 || float64(setRate) < rate {
		t.Fatalf("five small copies made the rate %f", rate)
	}
	if rate := (&storageMigratePace{took: time.Second}).byteRate(setRate, 0); rate != float64(setRate) {
		t.Fatalf("empty repos alone made the rate %f", rate)
	}
	back := &storageMigratePace{}
	back.copied(setRate, -time.Hour)
	if back.took != 0 || back.byteRate(setRate, 0) != float64(setRate) {
		t.Fatalf("a clock that went back measured %+v", back)
	}
}
