//go:build !sidecar_http && !js && !ios_extension

// What an app asks of the authorization log while another follow has it, as the follower's own of a store that hangs does
// for up to FollowTimeout (60 s): a call that has a limit of its own, as an app's 30 s, ends within it.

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
			{"another device's approval", func() error {
				_, err := owner.PreviewDeviceAdmission(ended, Id{})
				return err
			}, ErrDeviceAdmissionTarget},
			{"a member's removal", func() error {
				_, err := owner.PlanMemberRemoval(ended, testConfigId("nobody"))
				return err
			}, ErrMemberPlanBehind},
			{"a follow", func() error { return client.CatchUp(ended) }, context.Canceled},
			{"a follow for a peer's position", func() error {
				return client.FetchAuth(ended, &bridge.AuthPin{Version: world.net.n})
			}, context.Canceled},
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
