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

// A copy is measured from the first byte it reads, which a whole move reads before the cut, and only where it is the
// repo's first: one that a restart interrupted goes on from what is there, and would show many times the store's rate.
func TestStorageMigrateMeasuresAWholeCopyAlone(t *testing.T) {
	test := newStorageClashTest(t)
	at := time.Unix(1_800_000_000, 0)
	for _, c := range []struct {
		whole *StorageMigrationWholeAccess
		first SidecarMigrationStep
		steps []SidecarMigrationStep
	}{
		{first: SidecarMigrationStepPlaced, steps: []SidecarMigrationStep{SidecarMigrationStepInventoried, SidecarMigrationStepRenamed,
			SidecarMigrationStepCopied, SidecarMigrationStepCut, SidecarMigrationStepFinal}},
		{whole: &StorageMigrationWholeAccess{}, first: SidecarMigrationStepInventoried, steps: []SidecarMigrationStep{SidecarMigrationStepCut,
			SidecarMigrationStepPlaced, SidecarMigrationStepFinal}},
	} {
		engine := test.engine()
		engine.args.Clock = func() time.Time { return at }
		if _, err := engine.List(); err != nil {
			t.Fatal(err)
		}
		repo := &SidecarMigrationRepo{RepoId: NewId(), Admin: true, Step: c.first}
		run := &storageMigrationRun{engine: engine, whole: c.whole, migration: &SidecarMigration{
			MigrationId: NewId(), Whole: c.whole != nil, State: SidecarMigrationRunning, Repos: []*SidecarMigrationRepo{repo},
		}}
		if !run.copiesNext(repo) {
			t.Errorf("whole %t: no copy begins at %s", c.whole != nil, c.first)
		}
		if began, err := run.beginCopy(repo); err != nil || !began.Equal(at) {
			t.Errorf("whole %t: the first copy began at %s, %v", c.whole != nil, began, err)
		}
		// the run ends in the middle of it, and a restarted device's goes on from the record
		restarted := test.engine()
		held, err := restarted.Get(run.migration.MigrationId)
		if err != nil {
			t.Fatal(err)
		}
		resumed := &storageMigrationRun{engine: restarted, whole: c.whole, migration: held}
		if began, err := resumed.beginCopy(held.Repos[0]); err != nil || !began.IsZero() {
			t.Errorf("whole %t: a copy that goes on is measured from %s, %v", c.whole != nil, began, err)
		}
		for _, step := range c.steps {
			if run.copiesNext(&SidecarMigrationRepo{Step: step}) {
				t.Errorf("whole %t: a copy begins at %s", c.whole != nil, step)
			}
		}
	}
}
