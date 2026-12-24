//go:build !sidecar_http && !js && !ios_extension

package sidecar

import "testing"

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
