//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page && !windows

// When ur daemon asks the person to unlock this computer for a move to our servers, and what it does where the computer
// can't ask (daemon_storage_move.go): a move that lets no other device in begins without it, everything else is refused.

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
)

func TestDaemonAsksForTheUnlockOfAMove(t *testing.T) {
	refuses := func(reason PersonUnlockReason) func(ctx context.Context) error {
		return func(ctx context.Context) error { return &PersonUnlockRefusal{Reason: reason} }
	}
	tablet := StorageTeamDevice{ClientId: NewId(), Name: "sam-tablet", PairedMillis: 1_800_000_000_000}
	for _, test := range []struct {
		name   string
		letIn  []StorageTeamDevice
		method string
		answer func(ctx context.Context) error
		// what the mover was asked for, "" for nothing
		act  string
		code string
	}{
		{name: "a move", method: DaemonMethodStorageMigrate, act: "agree"},
		{name: "a move that lets a device in", letIn: []StorageTeamDevice{tablet}, method: DaemonMethodStorageMigrate, act: "agree"},
		{name: "a move, declined", method: DaemonMethodStorageMigrate, answer: refuses(PersonUnlockDeclined), code: StorageRefusalNotUnlocked},
		{name: "a move where nothing can ask", method: DaemonMethodStorageMigrate, answer: refuses(PersonUnlockNoDisplay), act: "agree"},
		{name: "a move that lets a device in where nothing can ask", letIn: []StorageTeamDevice{tablet}, method: DaemonMethodStorageMigrate, answer: refuses(PersonUnlockNoDisplay), code: StorageRefusalNoUnlock},
		{name: "the second device", method: DaemonMethodStorageApproveSecond, act: "approve_second"},
		{name: "the second device, declined", method: DaemonMethodStorageApproveSecond, answer: refuses(PersonUnlockTimedOut), code: StorageRefusalNotUnlocked},
		{name: "the second device where nothing can ask", method: DaemonMethodStorageApproveSecond, answer: refuses(PersonUnlockNotSetUp), code: StorageRefusalNoUnlock},
		{name: "going on without", method: DaemonMethodStorageGoOnWithout, act: "go_on_without"},
		{name: "going on without where nothing can ask", method: DaemonMethodStorageGoOnWithout, answer: refuses(PersonUnlockNoAgent), code: StorageRefusalNoUnlock},
	} {
		t.Log(test.name)
		moves, mover, _ := newTestStorageMoves(t, nil)
		daemon := newDispatchTestDaemon(t)
		unlock := &testRecoveryUnlock{}
		unlock.setAnswer(test.answer)
		daemon.SetPersonUnlock(unlock)
		methods := daemonStorageMigrateMethodsByName(daemon)

		migrationId, purpose := NewId(), PersonUnlockStorageMove
		var params any = &DaemonStorageMigrationParams{}
		switch test.method {
		case DaemonMethodStorageMigrate:
			mover.look = &StorageTeamLook{LetIn: test.letIn}
			look, err := moves.Look(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			params = &DaemonStorageMigrateParams{Migration: look.MigrationId.String(), Destination: DaemonStorageDestinationHosted}
		case DaemonMethodStorageApproveSecond:
			part := testStorageMove(StorageMoveStageAsk)
			if err := mover.engine.save(part); err != nil {
				t.Fatal(err)
			}
			params = &DaemonStorageApproveSecondParams{Migration: part.MigrationId.String()}
		case DaemonMethodStorageGoOnWithout:
			params, purpose = &DaemonStorageMigrationParams{Migration: migrationId.String()}, PersonUnlockStorageMoveWithout
		}
		raw, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		result, err := methods[test.method].Handler(t.Context(), &DaemonCall{
			daemon: daemon, Hello: &DaemonHello{Mode: DaemonModeControl}, Params: raw, Sidecar: moves.sidecar, NetworkId: testNetworkId, Confirmed: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		code, acts := "", []string{}
		if refusal := result.(*DaemonStorageMigrateReply).Refusal; refusal != nil {
			code = refusal.Code
		}
		if test.act != "" {
			acts = append(acts, test.act)
		}
		if taken := mover.actsTaken(); code != test.code || !slices.Equal(taken, acts) {
			t.Errorf("acts %v, refused as %q", taken, code)
		}
		if prompts := unlock.shown(); len(prompts) != 1 || prompts[0].Purpose != purpose {
			t.Errorf("the prompts %+v", prompts)
		}
	}
}

// A yes to a page that didn't name who can read the folders yet isn't one: nothing is unlocked for it, and the answer is the
// migration, which names them and still asks.
func TestDaemonAsksAgainForTheNamesOfTheSecondDevice(t *testing.T) {
	moves, mover, _ := newTestStorageMoves(t, nil)
	part := testStorageMove(StorageMoveStageAsk)
	part.ReaderNames, part.DepositingNames = []string{"backup agent"}, []string{"scanner"}
	if err := mover.engine.save(part); err != nil {
		t.Fatal(err)
	}
	daemon := newDispatchTestDaemon(t)
	unlock := &testRecoveryUnlock{}
	unlock.setAnswer(nil)
	daemon.SetPersonUnlock(unlock)
	params := &DaemonStorageApproveSecondParams{Migration: part.MigrationId.String(), DepositingNames: part.DepositingNames}
	for _, taken := range []bool{false, true} {
		raw, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		result, err := daemonStorageMigrateMethodsByName(daemon)[DaemonMethodStorageApproveSecond].Handler(t.Context(), &DaemonCall{
			daemon: daemon, Hello: &DaemonHello{Mode: DaemonModeControl}, Params: raw, Sidecar: moves.sidecar, NetworkId: testNetworkId, Confirmed: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		reply := result.(*DaemonStorageMigrateReply)
		if reply.Refusal != nil || reply.Migration == nil {
			t.Fatalf("%+v", reply)
		}
		if asks := reply.Migration.Stage == string(StorageMoveStageAsk); asks == taken || (len(unlock.shown()) == 1) != taken || (len(mover.actsTaken()) == 1) != taken {
			t.Errorf("the yes to %v: stage %q, %d prompts, acts %v", params.ReaderNames, reply.Migration.Stage, len(unlock.shown()), mover.actsTaken())
		}
		params.ReaderNames = reply.Migration.ReaderNames
	}
}

// Going on without a device that brought what can't be kept is refused with each of it by its id, and the next call, which
// names them, goes on.
func TestDaemonNamesWhatGoingOnWithoutADeviceGivesUp(t *testing.T) {
	moves, mover, _ := newTestStorageMoves(t, nil)
	closed, keyless := NewId(), NewId()
	mover.left = &StorageMoveLeftError{RepoIds: []Id{closed}, KeylessIds: []Id{keyless}}
	daemon := newDispatchTestDaemon(t)
	unlock := &testRecoveryUnlock{}
	unlock.setAnswer(nil)
	daemon.SetPersonUnlock(unlock)
	params := &DaemonStorageGoOnWithoutParams{Migration: NewId().String()}
	for _, goesOn := range []bool{false, true} {
		raw, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		result, err := daemonStorageMigrateMethodsByName(daemon)[DaemonMethodStorageGoOnWithout].Handler(t.Context(), &DaemonCall{
			daemon: daemon, Hello: &DaemonHello{Mode: DaemonModeControl}, Params: raw, Sidecar: moves.sidecar, NetworkId: testNetworkId, Confirmed: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		reply := result.(*DaemonStorageMigrateReply)
		prompts := unlock.shown()
		if goesOn {
			if reply.Refusal != nil || len(reply.Left) != 0 {
				t.Fatalf("the second yes: %+v", reply.Refusal)
			}
			// without a log to read, both count as this person's
			if asked := prompts[len(prompts)-1]; len(prompts) != 2 || asked.Purpose != PersonUnlockStorageMoveLeave || asked.FolderCount != 2 || asked.ClosedCount != 0 || !strings.Contains(asked.Words(), "put 2 folders in the trash") {
				t.Fatalf("the second yes was asked as %+v", asked)
			}
			continue
		}
		if len(prompts) != 1 || prompts[0].Purpose != PersonUnlockStorageMoveWithout {
			t.Fatalf("the first yes was asked as %+v", prompts)
		}
		if reply.Refusal == nil || len(reply.Left) != 2 || *reply.Left[0] != (DaemonStorageLeft{RepoId: closed}) || *reply.Left[1] != (DaemonStorageLeft{RepoId: keyless, Keyless: true}) {
			t.Fatalf("the first yes: %+v, left %+v", reply.Refusal, reply.Left)
		}
		for _, left := range reply.Left {
			params.Leave = append(params.Leave, left.RepoId)
		}
	}
}

// Where another computer may have the keys, the refusal names the computers that have to be on, and no folder to give up.
func TestDaemonNamesTheComputersToTurnOnFirst(t *testing.T) {
	moves, mover, _ := newTestStorageMoves(t, nil)
	nasId, phoneId := NewId(), NewId()
	mover.holders = &StorageMoveHoldersError{RepoIds: []Id{NewId()}, Devices: []*StorageServedDevice{
		{SidecarId: nasId, DeviceName: "nas", HeardAtMs: 7}, {SidecarId: phoneId, DeviceName: "phone", Phone: true},
	}}
	daemon := newDispatchTestDaemon(t)
	unlock := &testRecoveryUnlock{}
	unlock.setAnswer(nil)
	daemon.SetPersonUnlock(unlock)
	raw, err := json.Marshal(&DaemonStorageGoOnWithoutParams{Migration: NewId().String()})
	if err != nil {
		t.Fatal(err)
	}
	result, err := daemonStorageMigrateMethodsByName(daemon)[DaemonMethodStorageGoOnWithout].Handler(t.Context(), &DaemonCall{
		daemon: daemon, Hello: &DaemonHello{Mode: DaemonModeControl}, Params: raw, Sidecar: moves.sidecar, NetworkId: testNetworkId, Confirmed: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	reply := result.(*DaemonStorageMigrateReply)
	if reply.Refusal == nil || reply.Refusal.Code != StorageRefusalRefused || len(reply.Left) != 0 || len(reply.TurnOn) != 2 ||
		*reply.TurnOn[0] != (DaemonStorageTurnOn{SidecarId: nasId, Name: "nas", HeardAtMs: 7}) || *reply.TurnOn[1] != (DaemonStorageTurnOn{SidecarId: phoneId, Name: "phone", Phone: true}) {
		t.Fatalf("%+v, %+v", reply.Refusal, reply.TurnOn)
	}
}

// A move has ended for its person once every repo is with our servers. What this device kept of them goes minutes or days
// later, and the run stands until then: a move that still showed one would have `ur storage migrate` wait for all of it.
func TestDaemonShowsAMoveThatOnlyCleansAsEnded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		moves, mover, _ := newTestStorageMoves(t, ctx)
		arrives := make(chan struct{})
		mover.goOn = func(ctx context.Context, migrationId Id) error {
			if migration, err := mover.engine.Get(migrationId); err != nil || migration.Stage == StorageMoveStageCleaning {
				// something is still here
				return err
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-arrives:
			}
			return mover.step(migrationId, StorageMoveStageCleaning)
		}
		move := testStorageMove(StorageMoveStageFiles)
		if err := mover.engine.save(move); err != nil {
			t.Fatal(err)
		}
		methods := daemonStorageMigrateMethodsByName(newDispatchTestDaemon(t))
		shows := func(state SidecarMigrationState, running bool) {
			t.Helper()
			synctest.Wait()
			if !moves.View(move.MigrationId).Active {
				t.Fatalf("no run stands at %s", state)
			}
			listed, err := callDaemonStorageMigrate(t, methods[DaemonMethodStorageMigrations], moves.sidecar, &DaemonStorageMigrationsParams{}, false)
			if err != nil {
				t.Fatal(err)
			}
			migrations := listed.(*DaemonStorageMigrationsReply).Migrations
			if len(migrations) != 1 || migrations[0].State != string(state) || migrations[0].Running != running {
				t.Fatalf("listed as %+v, not %s with running %t", migrations, state, running)
			}
			answer := callDaemonStorageMigrateReply(t, methods[DaemonMethodStorageResume], moves.sidecar, &DaemonStorageMigrationParams{Migration: move.MigrationId.String()})
			if answer.Refusal != nil || answer.Migration == nil || answer.Migration.State != string(state) || answer.Migration.Running != running {
				t.Fatalf("answered as %+v, not %s with running %t", answer, state, running)
			}
		}
		moves.goOn()
		shows(SidecarMigrationRunning, true)
		close(arrives)
		shows(SidecarMigrationDone, false)
		requireStorageMoveStage(t, moves, move.MigrationId, SidecarMigrationRunning, StorageMoveStageCleaning)
		status := &SidecarStorageState{}
		moves.sidecar.StorageMigrations().FillStorageStatus(status)
		if status.Migration != string(SidecarMigrationDone) || status.Migrations != 0 || status.MigrationBytes != 0 {
			t.Fatalf("ur storage status shows %d migrations of %d bytes, the newest %q", status.Migrations, status.MigrationBytes, status.Migration)
		}
	})
}
