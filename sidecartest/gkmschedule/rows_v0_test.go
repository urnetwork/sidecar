package gkmschedule

// FS-15, FS-20, FS-24 and FS-104 on v0's deliveries on T2 (QD-1086; rows_v0.go), each on fresh worlds on the fake host
// with the MLS wire off. sidecartest/fault runs the same builders on its Net under every rule §22.8 gives each row.

import (
	"testing"
)

func TestFsKeysV0AnAgentRemovesWithEveryMemberDeviceOfflineAndEachReturnsByItsReaderWrap(t *testing.T) {
	FsKeysScheduleV0RemovalWithEveryDeviceOffline(t, FsKeysV0(FsKeysT2(t)))
}

func TestFsKeysV0TwoWrappedRotationsRaceForOneGeneration(t *testing.T) {
	FsKeysScheduleV0RotationRace(t, FsKeysV0(FsKeysT2(t)))
}

func TestFsKeysV0ALostAnswerAndAKilledClaimEachEndInOneGeneration(t *testing.T) {
	FsKeysScheduleV0LostAndKilledClaims(t, FsKeysV0(FsKeysT2(t)))
}

func TestFsKeysV0AClaimAtAStaleTipIsRefused(t *testing.T) {
	FsKeysScheduleV0StaleTipClaimRefused(t, FsKeysV0(FsKeysT2(t)))
}

func TestFsKeysV0AKillAroundTheWrapAndGenWritesResumesFromTheDraft(t *testing.T) {
	FsKeysScheduleV0KillsBetweenWrites(t, FsKeysV0(FsKeysT2(t)))
}

func TestFsKeysV0CodeOnlyRecoveryOpensEveryGenerationAndRotatesPastTheLostDevices(t *testing.T) {
	FsKeysScheduleV0CodeOnlyRecovery(t, FsKeysV0(FsKeysT2(t)))
}

func TestFsKeysV0Kf1KilledAtEachStepResumesOrStaysKeying(t *testing.T) {
	FsKeysScheduleV0Kf1Kills(t, FsKeysV0(FsKeysT2(t)))
}

func TestFsKeysV0AnIdleWriterIsToldPendingAtAnUnchangedGeneration(t *testing.T) {
	FsKeysScheduleV0IdleWriterHint(t, FsKeysV0(FsKeysT2(t)))
}

func TestFsKeysV0ARotationRaisesTheGroupTopicAtItsGeneration(t *testing.T) {
	FsKeysScheduleV0RotationGroupHint(t, FsKeysV0(FsKeysT2(t)))
}

func TestFsKeysV0DeliveryAuthorityIsJudgedAlikeByEveryMemberAndTheOracle(t *testing.T) {
	FsKeysScheduleV0DeliveryAuthority(t, FsKeysV0(FsKeysT2(t)))
}

func TestFsKeysV0HonestLateDeliveriesAreValidAndRotateNothing(t *testing.T) {
	FsKeysScheduleV0HonestLateDeliveries(t, FsKeysV0(FsKeysT2(t)))
}

func TestFsKeysV0DeliveryByAClockFiftySecondsBehindTheClaimIsValid(t *testing.T) {
	FsKeysScheduleDeliveryByATrailingClock(t, FsKeysV0(FsKeysT2(t)))
}

func TestFsKeysV0TheOracleSeesMutantsOfTheMembersCheck(t *testing.T) {
	FsKeysScheduleOracleSeesCheckMutants(t, FsKeysV0(FsKeysT2(t)))
}
