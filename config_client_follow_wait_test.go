//go:build !sidecar_http && !js && !ios_extension

// What an app asks of the authorization log while another follow has it, as the follower's own of a store that hangs does
// for up to FollowTimeout (60 s): a call that has a limit of its own, as an app's 30 s, ends within it, and one that reads
// only what this device kept waits for nothing.

package sidecar

import (
	"context"
	"errors"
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
