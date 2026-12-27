package gkmschedule

// T2 of the schedules in claims.go, each on a fresh world on the fake host (FsKeysT2); server/gkm's T3 runs the
// same builders on the local stack.

import (
	"testing"
)

func TestFsKeysClaimsAnAgentRemovesWithEveryMemberDeviceOfflineAndEachReturnsByItsReaderWrap(t *testing.T) {
	FsKeysScheduleRemovalWithEveryDeviceOffline(t, FsKeysT2(t))
}

func TestFsKeysClaimsTwoRotationsRaceForOneGeneration(t *testing.T) {
	FsKeysScheduleRotationRace(t, FsKeysT2(t))
}

func TestFsKeysClaimsALostAnswerAndAKilledClaimEachEndInOneGeneration(t *testing.T) {
	FsKeysScheduleLostAndKilledClaims(t, FsKeysT2(t))
}

func TestFsKeysClaimsADeliveryToANonHolderMakesMembersAlarmAndRotate(t *testing.T) {
	FsKeysScheduleDeliveryToANonHolder(t, FsKeysT2(t))
}

func TestFsKeysClaimsAClaimAtAStaleTipIsRefused(t *testing.T) {
	FsKeysScheduleStaleTipClaimRefused(t, FsKeysT2(t))
}

func TestFsKeysClaimsAKillAroundTheWrapAndGenWritesResumesFromTheDraft(t *testing.T) {
	FsKeysScheduleKillsBetweenWrites(t, FsKeysT2(t))
}

func TestFsKeysClaimsARemovalOutrunByARotationTakesIt(t *testing.T) {
	FsKeysScheduleRemovalOutrunByARotation(t, FsKeysT2(t))
}
