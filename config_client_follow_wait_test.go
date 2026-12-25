//go:build !sidecar_http && !js && !ios_extension

// What an app asks of the authorization log while another follow has it, as the follower's own of a store that hangs does
// for up to FollowTimeout (60 s): a call that has a limit of its own, as an app's 30 s, ends within it, and one that reads
// only what this device kept waits for nothing.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Runs call, which must answer while the test holds the log's follow.
func testConfigFollowHeld(t *testing.T, what string, call func() error) error {
	t.Helper()
	answered := make(chan error, 1)
	go func() {
		answered <- call()
	}()
	select {
	case err := <-answered:
		return err
	case <-time.After(testScaled(10 * time.Second)):
		t.Errorf("%s waits for another's follow", what)
		return nil
	}
}

// Every call that reads the log first ends with its own limit, and one that read nothing leaves no word of the log
// behind: no failed follow that a status shows and a wait for the log's first read counts.
func TestConfigFollowsEndWithTheirCallsWhileAnotherHasTheLog(t *testing.T) {
	world := newTestConfigClientWorld(t)
	owner, client := testServiceSettingsSidecar(t, world, "owner laptop", world.net.ownerMemberId)
	if err := client.CatchUp(t.Context()); err != nil {
		t.Fatal(err)
	}
	ended, end := context.WithCancel(t.Context())
	end()
	func() {
		client.followLock.Lock()
		defer client.followLock.Unlock()
		for _, call := range []struct {
			what string
			run  func() error
			want error
		}{
			{what: "another device's approval", run: func() error {
				_, err := owner.PreviewDeviceAdmission(ended, Id{})
				return err
			}, want: ErrDeviceAdmissionTarget},
			{what: "a member's removal", run: func() error {
				_, err := owner.PlanMemberRemoval(ended, testConfigId("nobody"))
				return err
			}, want: ErrMemberPlanBehind},
			{what: "a follow", run: func() error { return client.CatchUp(ended) }, want: context.Canceled},
			{what: "a follow for a peer's position", run: func() error {
				return client.FetchAuth(ended, &bridge.AuthPin{Version: world.net.n})
			}, want: context.Canceled},
		} {
			if err := testConfigFollowHeld(t, call.what, call.run); !errors.Is(err, call.want) {
				t.Errorf("%s: %v, want %v", call.what, err, call.want)
			}
		}
	}()
	if err := client.FollowError(); err != nil {
		t.Errorf("calls that read nothing left word of the log: %v", err)
	}
	if err := client.CatchUp(t.Context()); err != nil {
		t.Errorf("a follow after them: %v", err)
	}
}

// The list of devices, with the times they were admitted, and the plan of a stolen one's revocation read what this device
// kept, and so does the proof of the log that another device of the team asks for: they are needed most while the log's
// holder is away.
func TestDevicesShowAndAreRevokedWhileAFollowHasTheLog(t *testing.T) {
	world := newTestConfigClientWorld(t)
	stolen := world.net.device("owner phone", world.net.ownerMemberId)
	world.net.admitDevice(world.net.owner, stolen, 0)
	admittedAt := world.net.timeMs
	owner, client := testServiceSettingsSidecar(t, world, "owner laptop", world.net.ownerMemberId)
	owner.clock = &identityTestClock{current: time.UnixMilli(world.net.timeMs).UTC()}
	client.followLock.Lock()
	defer client.followLock.Unlock()

	if err := testConfigFollowHeld(t, "the list of devices", func() error {
		devices, err := owner.Devices()
		for _, device := range devices {
			if device.SidecarId == stolen.sidecarId && device.AdmittedAt.UnixMilli() == admittedAt {
				return err
			}
		}
		return errors.Join(err, errors.New("the phone or its time is not in it"))
	}); err != nil {
		t.Errorf("the list of devices: %v", err)
	}
	if err := testConfigFollowHeld(t, "the proof for a peer", func() error {
		proof, err := client.AuthProof(1)
		if err == nil && uint64(len(proof)) != client.Pin().GetVersion()-1 {
			err = errors.New("the proof does not reach this device's pin")
		}
		return err
	}); err != nil {
		t.Errorf("the proof for a peer: %v", err)
	}
	if err := testConfigFollowHeld(t, "a stolen device's plan", func() error {
		plan, err := owner.PreviewDeviceRevoke(t.Context(), stolen.sidecarId, DeviceRevokeCompromise, time.UnixMilli(admittedAt), 0)
		if err == nil && (plan.SinceN == 0 || plan.SinceTime.UnixMilli() < admittedAt) {
			err = errors.New("the plan does not start at the loss")
		}
		return err
	}); err != nil {
		t.Errorf("a stolen device's plan: %v", err)
	}
}

// The bridges' state is compiled and judged from the kept entries and a base's kept rows, which wait for no follow either.
func TestBridgesReadTheKeptLogWhileAFollowHasIt(t *testing.T) {
	client := newTestConfigOldLoss(t).client
	client.followLock.Lock()
	defer client.followLock.Unlock()
	log := client.Log()
	keptFrom, n := log.keptFrom, log.Pin().GetVersion()
	if err := testConfigFollowHeld(t, "the bridges' read of the entries", func() error {
		reads := client.BridgeEntries(1, n+1)
		if uint64(len(reads)) != n-keptFrom+1 || reads[0].N != keptFrom || reads[len(reads)-1].N != n {
			return fmt.Errorf("%d entries, want those from %d through %d", len(reads), keptFrom, n)
		}
		if last := client.BridgeEntries(n, n); len(last) != 1 || last[0].N != n {
			return fmt.Errorf("the entry at %d reads as %d entries", n, len(last))
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
	if err := testConfigFollowHeld(t, "the read of the newest base's rows", func() error {
		if rows, kept := client.keptBaseRows([32]byte(log.State().Base().GetRowsSha256())); !kept || len(rows) == 0 {
			return errors.New("the newest base's rows are not kept")
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
}

// A device that starts while a follow of a store that hangs has the log, for up to FollowTimeout, serves from what it
// kept: its bridges hold the denials there and open, and a stolen device is refused as soon.
func TestTheGateOpensWhileAFollowHasTheLog(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	restoredAt := world.net.n
	n := world.post(world.host, bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.net.revocation(world.peer, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	pin := &bridge.AuthPin{Version: restoredAt, Chain: make([]byte, 32)}
	world.sink.decision = BridgeSinkDecision{State: BridgeSinkEnforcing, Pin: pin, StatePin: pin}
	world.client.followLock.Lock()
	defer world.client.followLock.Unlock()
	component := world.component()
	if err := testConfigFollowHeld(t, "the device role", func() error { return component.SetDeviceRole(world.sink) }); err != nil {
		t.Fatal(err)
	}
	env, end := world.generation()
	defer end()
	if err := testConfigFollowHeld(t, "the gate", func() error { return component.Attach(env) }); err != nil {
		t.Fatal(err)
	}
	world.events.waitFor(t, "the provider", func(event string) bool { return event == "provider" })
	revoke := fmt.Sprintf("revoke %s %x at %d", bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.peer.sidecarId.Bytes(), n)
	if world.events.index(func(event string) bool { return event == revoke }) == -1 {
		t.Errorf("the revocation in the kept log is not held: %v", world.events.list())
	}
}
