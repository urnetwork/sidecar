//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"testing"
)

// ur.io's page runs its larger program from the first record of a move until nothing is left for it. A move that isn't done
// needs it whatever it waits for, also once the network is with the hosted store; and before the mode is known the page
// may not go back to the smaller one.
func TestAPageNeedsItsMoverUntilTheMoveIsDone(t *testing.T) {
	moves, _, _ := newTestStorageMoves(t, t.Context())
	require := func(about string, needs bool, done bool) {
		t.Helper()
		if moves.NeedsMover() != needs || moves.MoverDone() != done {
			t.Fatalf("%s: needs %t, done %t", about, moves.NeedsMover(), moves.MoverDone())
		}
	}
	mode := func(hosted bool, open bool) {
		moves.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierPro, StorageHosted: &hosted, StorageMoveOpen: open})
	}
	if !moves.sidecar.StorageStatus().ModeUnknown {
		t.Fatal("the mode is known before our servers said it")
	}
	require("before the mode is known", false, false)
	mode(true, true)
	require("before the device's storage is up, which may hold a store of its own", false, false)
	running := moves.sidecar
	running.leg = &sidecarConnectLeg{sidecar: running, components: []SidecarComponent{newTestStorageComponent(t, running, false)}}
	mode(false, true)
	require("a network that stays at home, on a device that holds nothing of it", false, false)
	mode(true, true)
	require("a network with the hosted store", false, true)

	engine := moves.sidecar.StorageMigrations()
	move := testStorageMove(StorageMoveStageLog)
	save := func(state SidecarMigrationState, stage StorageMoveStage) {
		t.Helper()
		move.State, move.Stage = state, stage
		if err := engine.save(move.clone()); err != nil {
			t.Fatal(err)
		}
	}
	for _, stage := range []StorageMoveStage{
		StorageMoveStageLog, StorageMoveStagePay, StorageMoveStageAsk, StorageMoveStageWait, StorageMoveStageFiles, StorageMoveStageCleaning,
	} {
		for _, state := range []SidecarMigrationState{SidecarMigrationRunning, SidecarMigrationPaused, SidecarMigrationFailed} {
			save(state, stage)
			// our servers closed the switch since: what began goes on
			for _, open := range []bool{true, false} {
				mode(true, open)
				require(string(state)+" at "+string(stage), true, false)
			}
			if own := moves.Unfinished(); own == nil || own.MigrationId != move.MigrationId {
				t.Fatalf("%s at %s: the unfinished move is %+v", state, stage, own)
			}
		}
	}
	save(SidecarMigrationDone, StorageMoveStageCleaning)
	require("the move is done", false, true)
	if own := moves.Unfinished(); own != nil {
		t.Fatalf("a done move is unfinished: %+v", own)
	}
}
