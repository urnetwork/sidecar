package gkmschedule

// KEYS-M6-03's Team-scale schedules on T2: FS-87's key legs and S4b's, S3b's key part, and §22.7's Team scale row at
// reduced scale in every run and at 5,000 admissions behind -fs-keys-team-full.

import (
	"flag"
	"testing"
)

var fsKeysTeamFull = flag.Bool("fs-keys-team-full", false, "run §22.7's Team scale row at 5,000 admissions")

func TestFsKeysTeamAMemberRevokeRotatesOnceToEveryRemainingHolder(t *testing.T) {
	FsKeysScheduleDirectoryMemberRemoval(t, FsKeysT2(t))
}

func TestFsKeysTeamAMemberAdmitsSignerWrapsToReadersAlone(t *testing.T) {
	FsKeysScheduleDirectoryMemberAdd(t, FsKeysT2(t))
}

func TestFsKeysTeamHoldersPastTheFirstThousandReadByTheirWraps(t *testing.T) {
	settings := ReducedFsKeysTeamSettings()
	if *fsKeysTeamFull {
		settings = DefaultFsKeysTeamSettings()
	}
	FsKeysScheduleTeamHolders(t, FsKeysT2(t), settings)
}
