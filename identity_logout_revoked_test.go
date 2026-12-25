//go:build !sidecar_http && !js && !ios_extension

package sidecar

// A sign-out beside the log's own removal of the device.

import (
	"bytes"
	"errors"
	"net/http"
	"testing"
)

// A device's own sign-out is a SidecarRevoke, which the device can read in the log while its logout still runs or by a
// check that ends after it. Either way it is Unenrolled with no reason once the logout is over, never Revoked for good
// (LIFE-7's phone that signs itself out).
func TestLogoutEndsUnenrolledWhateverItReadOfItsRevocation(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	identity := world.sidecar.currentIdentity()
	world.installAuthority(t, testAdmissionRow(identity.SidecarId, 12))
	world.sidecar.enterRevoked(1, identity.SidecarId)
	if status := world.sidecar.Status(); status.State != SidecarStateRevoked || status.Reason != SidecarReasonSigned {
		t.Fatalf("the revocation left the device %s %s", status.State, status.Reason)
	}
	if err := world.sidecar.Logout(t.Context()); err != nil {
		t.Fatal(err)
	}
	if status := world.sidecar.Status(); status.State != SidecarStateUnenrolled || status.Reason != "" {
		t.Errorf("the logout left the device %s %s", status.State, status.Reason)
	}
	world.sidecar.enterRevoked(1, identity.SidecarId)
	if status := world.sidecar.Status(); status.State != SidecarStateUnenrolled || status.Reason != "" {
		t.Errorf("a check that ended after the logout left the device %s %s", status.State, status.Reason)
	}
}

// api ends a removed device's client on the log's entry and refuses its token from then on. A device that another device
// removed, or whose own sign-out landed while its answer was lost, is wiped by its logout all the same: the refusal
// says the client is gone, and a kept sign-out has nothing left to say. A device the log never removed keeps everything.
func TestLogoutWipesADeviceTheLogHoldsRemoved(t *testing.T) {
	for _, c := range []struct {
		name string
		// a logout whose sign-out's answer was lost came first
		lost    bool
		removed bool
	}{
		{name: "another device removed it", removed: true},
		{name: "its own sign-out landed unheard", lost: true, removed: true},
		{name: "never admitted"},
	} {
		world := newTestEnrollWorld(t)
		if err := world.enroll(t.Context()); err != nil {
			t.Fatal(err)
		}
		awaitTestRunningGeneration(world.sidecar, 1)
		<-world.sidecar.runningGeneration().pendingDone
		identity := world.sidecar.currentIdentity()
		byJwt, err := loadSidecarByJwt(world.sidecar.currentCoreSecrets())
		if err != nil {
			t.Fatal(err)
		}
		if c.lost {
			world.installAuthority(t, testAdmissionRow(identity.SidecarId, 0))
			world.api.setDeltaAnswers("lost")
			if err := world.sidecar.Logout(t.Context()); !errors.Is(err, ErrSidecarLogoutPending) {
				t.Fatalf("%s: the first logout: %v", c.name, err)
			}
		}
		func() {
			world.api.stateLock.Lock()
			defer world.api.stateLock.Unlock()
			world.api.goneBearers = map[string]bool{byJwt: true}
		}()
		if !c.removed {
			world.installAuthority(t, nil)
			if err := world.sidecar.Logout(t.Context()); err == nil || world.sidecar.currentIdentity() == nil {
				t.Errorf("%s: a device whose token alone api refuses signed out: %v", c.name, err)
			}
			continue
		}
		world.installAuthority(t, testAdmissionRow(identity.SidecarId, 12))
		world.sidecar.enterRevoked(1, identity.SidecarId)
		awaitTestRunningGeneration(world.sidecar, 0)
		if err := world.sidecar.Logout(t.Context()); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if files := networkFiles(t, world.backend, identity.NetworkId); len(files) != 0 || world.sidecar.currentIdentity() != nil {
			t.Errorf("%s: the logout left %d network files", c.name, len(files))
		}
	}
}

// On Community api reads no log, so an entry that removes a device ends no client there: only the signed removal does. A
// 401 for the device's token says that this one landed where api refuses the token's refresh as well. A token that
// stands, refused by one host of api's alone, keeps everything, and the next logout's signed removal ends the client.
func TestLogoutOnCommunityWipesOnlyAClientApiEnded(t *testing.T) {
	for _, landed := range []bool{true, false} {
		world := newTestEnrollWorld(t)
		if err := world.enroll(t.Context()); err != nil {
			t.Fatal(err)
		}
		awaitTestRunningGeneration(world.sidecar, 1)
		<-world.sidecar.runningGeneration().pendingDone
		identity := world.sidecar.currentIdentity()
		world.installAuthority(t, testAdmissionRow(identity.SidecarId, 0))
		islandPairTestIslandMode(t, world.sidecar)
		func() {
			world.api.stateLock.Lock()
			defer world.api.stateLock.Unlock()
			world.api.refreshes = true
			if landed {
				world.api.signedRemovalLost = true
			} else {
				world.api.removeRefusal = &testApiRefusal{status: http.StatusUnauthorized, code: "unauthorized"}
			}
		}()
		err := world.sidecar.Logout(t.Context())
		if !landed {
			if !sidecarBearerRefused(err) || world.sidecar.currentIdentity() == nil || len(networkFiles(t, world.backend, identity.NetworkId)) == 0 {
				t.Fatalf("a device whose client api never ended signed out: %v", err)
			}
			if removes, err := world.sidecar.pendingRemoves(); err != nil || len(removes) != 1 {
				t.Fatalf("%d signed removals kept: %v", len(removes), err)
			}
			world.installAuthority(t, testAdmissionRow(identity.SidecarId, 12))
			func() {
				world.api.stateLock.Lock()
				defer world.api.stateLock.Unlock()
				world.api.removeRefusal = nil
			}()
			err = world.sidecar.Logout(t.Context())
		}
		if err != nil {
			t.Fatalf("landed %t: %v", landed, err)
		}
		if files := networkFiles(t, world.backend, identity.NetworkId); len(files) != 0 || world.sidecar.currentIdentity() != nil {
			t.Errorf("landed %t: the logout left %d network files", landed, len(files))
		}
		func() {
			world.api.stateLock.Lock()
			defer world.api.stateLock.Unlock()
			if len(world.api.signedRemovals) != 1 || len(world.api.removed) != 0 ||
				!bytes.Equal(removeTestRevoke(t, world.api.signedRemovals[0]).GetSidecarId(), identity.SidecarId.Bytes()) {
				t.Errorf("landed %t: %d signed removals, removed by id %v", landed, len(world.api.signedRemovals), world.api.removed)
			}
		}()
	}
}

// api refuses the refresh of a client it holds no more in a 200 as well, as in a 401. Both say that the signed removal
// landed. One that asks for a restore first ends no client, so it keeps everything.
func TestLogoutOnCommunityReadsARefusedRefreshInItsAnswer(t *testing.T) {
	for _, c := range []struct {
		refusal map[string]string
		ended   bool
	}{
		{refusal: map[string]string{"message": "Client does not exist."}, ended: true},
		{refusal: map[string]string{"message": "Synthetic text.", "code": SidecarApiCodeRestoreRequired}},
	} {
		world := newTestEnrollWorld(t)
		if err := world.enroll(t.Context()); err != nil {
			t.Fatal(err)
		}
		awaitTestRunningGeneration(world.sidecar, 1)
		<-world.sidecar.runningGeneration().pendingDone
		identity := world.sidecar.currentIdentity()
		world.installAuthority(t, testAdmissionRow(identity.SidecarId, 0))
		islandPairTestIslandMode(t, world.sidecar)
		func() {
			world.api.stateLock.Lock()
			defer world.api.stateLock.Unlock()
			world.api.refreshError = c.refusal
			world.api.removeRefusal = &testApiRefusal{status: http.StatusUnauthorized, code: "unauthorized"}
		}()
		err := world.sidecar.Logout(t.Context())
		wiped := world.sidecar.currentIdentity() == nil && len(networkFiles(t, world.backend, identity.NetworkId)) == 0
		if wiped != c.ended || (err == nil) != c.ended {
			t.Errorf("%v: wiped %t, %v", c.refusal, wiped, err)
		}
	}
}

// api answers the removal of a client it holds no more in a 200 as well, where it still took the client's token. With the
// device removed in the log that ends the logout on hosted, and on Community only where api refuses the token's refresh
// too. A device that the log never removed keeps everything, whatever api answers.
func TestLogoutReadsARefusedRemovalInItsAnswer(t *testing.T) {
	for _, c := range []struct {
		name      string
		removed   bool
		community bool
		// api still answers the token's refresh
		refreshes bool
		ended     bool
	}{
		{name: "hosted", removed: true, refreshes: true, ended: true},
		{name: "hosted, never removed", refreshes: true},
		{name: "Community", removed: true, community: true, ended: true},
		{name: "Community, its client standing", removed: true, community: true, refreshes: true},
	} {
		world := newTestEnrollWorld(t)
		if err := world.enroll(t.Context()); err != nil {
			t.Fatal(err)
		}
		awaitTestRunningGeneration(world.sidecar, 1)
		<-world.sidecar.runningGeneration().pendingDone
		identity := world.sidecar.currentIdentity()
		if c.community {
			world.installAuthority(t, testAdmissionRow(identity.SidecarId, 0))
			islandPairTestIslandMode(t, world.sidecar)
		} else if c.removed {
			world.installAuthority(t, testAdmissionRow(identity.SidecarId, 12))
		} else {
			world.installAuthority(t, nil)
		}
		gone := map[string]string{"message": "Client does not exist."}
		func() {
			world.api.stateLock.Lock()
			defer world.api.stateLock.Unlock()
			world.api.removeError, world.api.refreshes = gone, c.refreshes
			if !c.refreshes {
				world.api.refreshError = gone
			}
		}()
		err := world.sidecar.Logout(t.Context())
		wiped := world.sidecar.currentIdentity() == nil && len(networkFiles(t, world.backend, identity.NetworkId)) == 0
		if wiped != c.ended || (err == nil) != c.ended {
			t.Errorf("%s: wiped %t, %v", c.name, wiped, err)
		}
	}
}
