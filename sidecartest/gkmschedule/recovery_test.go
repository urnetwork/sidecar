package gkmschedule

// T2 of the schedules in recovery.go, each on a fresh world on the fake host (FsKeysT2).

import (
	"testing"
)

func TestFsKeysRecoveryACodeOnlyDeviceOpensEveryGenerationAndRotatesPastTheLostDevices(t *testing.T) {
	FsKeysScheduleCodeOnlyRecovery(t, FsKeysT2(t))
}

func TestFsKeysRecoveryACodeOnlyDeviceRotatesNothingUntilTheLostDevicesAreRevoked(t *testing.T) {
	FsKeysScheduleCodeOnlyRecoveryBeforeTheRevocations(t, FsKeysT2(t))
}

func TestFsKeysRecoveryKf1KilledAtEachStepResumesOrStaysKeying(t *testing.T) {
	FsKeysScheduleKf1Kills(t, FsKeysT2(t))
}

func TestFsKeysRecoveryACompromiseRebindLeavesTheOldCodeNothing(t *testing.T) {
	FsKeysScheduleCompromiseRebind(t, FsKeysT2(t))
}

func TestFsKeysRecoveryARoutineRebindOnlyRotates(t *testing.T) {
	FsKeysScheduleRoutineRebind(t, FsKeysT2(t))
}
