//go:build !ios_extension && !sidecar_http && !js

// What §6.4's stops and revoker rows have a person know: why content this device had to seal waits, for as long as it
// does, and the removals no other device holds yet, both from the installed state that judges each seal.

package sidecar

import (
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The causes of the stops the host names, in order.
func testSealStopCauses(running *Sidecar) []HeadStopCause {
	stops, _ := running.HeadCheckHolds()
	causes := []HeadStopCause{}
	for _, stop := range stops {
		causes = append(causes, stop.Cause)
	}
	return causes
}

// A stop is named once it held something back and until it ends, and never to a device it refused nothing: one alone on
// its network is witnessed by no one, and nothing of its person's waits.
func TestSidecarNamesWhyContentWaitsWhileItDoes(t *testing.T) {
	fixture := newTestHeadStop(t)
	settings := DefaultSidecarSettings()
	settings.Log = NewNoopLogger()
	running := newSidecarBase(&testSidecarHost{}, settings)
	if stops, revocations := running.HeadCheckHolds(); len(stops) != 0 || len(revocations) != 0 {
		t.Fatalf("no state is installed, and %v and %v wait", stops, revocations)
	}
	witness := newPageWitness(t.Context(), running, &pageWitnessSources{}, DefaultPageWitnessSettings())
	defer witness.close()
	witness.stop = fixture.stop
	defer running.InstallHeadCheckStatus(witness)()
	check := func(what string, want ...HeadStopCause) {
		t.Helper()
		if causes := testSealStopCauses(running); !slices.Equal(causes, want) {
			t.Errorf("%s: %v wait, want %v", what, causes, want)
		}
	}
	fixture.advance(WitnessBoundDefaultHours*time.Hour, true)
	fixture.cause(testHeadOwnGroup)
	check("past the bound, only the person's own content sealed")
	fixture.cause(testHeadSharedGroup)
	check("shared content refused", HeadStopUnwitnessed)
	if stops, _ := running.HeadCheckHolds(); len(stops) == 1 && !stops[0].Since.Equal(testHeadStart) {
		t.Errorf("it waits since %s, want %s", stops[0].Since, testHeadStart)
	}
	fixture.stop.ReportFork(HeadFork{Kind: HeadForkGen, GroupId: testHeadOwnGroup,
		Local: headCheckEvidence(&bridge.AuthPin{Version: 7, Chain: testHeadDigest("main", 7)}), Remote: headCheckEvidence(&bridge.AuthPin{Version: 7, Chain: testHeadDigest("other", 7)})})
	fixture.cause(testHeadOwnGroup)
	check("a fork beside it", HeadStopFork, HeadStopUnwitnessed)
	if fixture.exchange(testHeadPeer, fixture.device.message(testMainChain.pin(10))) == nil {
		t.Fatal("no witness")
	}
	check("a peer confirmed what this device holds", HeadStopFork)

}

// A device's and a member's removal, each once it lands, is shown until another device holds it, with a round asked for
// at once, and by the Sidecar's own state: nothing need be installed beside it. A position told twice is one.
func TestARemovalThisDeviceSignedIsTrackedUntilAnotherHoldsIt(t *testing.T) {
	fixture := newTestHeadStop(t)
	settings := DefaultSidecarSettings()
	settings.Log = NewNoopLogger()
	running := newSidecarBase(&testSidecarHost{}, settings)
	witness := newPageWitness(t.Context(), running, &pageWitnessSources{}, DefaultPageWitnessSettings())
	defer witness.close()
	witness.stop = fixture.stop
	defer running.InstallHeadCheckStatus(witness)()

	running.runRevokeEffects(t.Context(), NewId(), &bridge.AuthPin{Version: 8})
	running.runMemberRevokeEffects(t.Context(), NewId(), &bridge.AuthPin{Version: 9})
	running.runRevokeEffects(t.Context(), NewId(), &bridge.AuthPin{Version: 9})
	if _, revocations := running.HeadCheckHolds(); !slices.Equal(revocations, []uint64{8, 9}) {
		t.Errorf("the removals no other device holds are %v, want 8 and 9", revocations)
	}
	if count := len(fixture.rounds); count != 2 {
		t.Errorf("%d rounds asked for, want one for each removal", count)
	}
	fixture.exchange(testHeadPeer, fixture.device.message(testMainChain.pin(8)))
	if _, revocations := running.HeadCheckHolds(); !slices.Equal(revocations, []uint64{9}) {
		t.Errorf("a device holds position 8, and %v wait", revocations)
	}
	fixture.exchange(testHeadPeer, fixture.device.message(testMainChain.pin(10)))
	if _, revocations := running.HeadCheckHolds(); len(revocations) != 0 {
		t.Errorf("a device holds position 10, and %v wait", revocations)
	}
}
