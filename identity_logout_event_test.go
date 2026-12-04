//go:build !sidecar_http && !js && !ios_extension

package sidecar

import "testing"

func TestCompletedLogoutRetainsItsDaemonEventOrigin(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	world.installAuthority(t, nil)
	identity := world.sidecar.Identity()
	settings := DefaultSidecarSettings().LocalSettings
	events := newDaemonEvents(settings, newTokenTestClock())
	detach := events.Attach(world.sidecar)
	defer detach()
	cursor := events.cursorOf(0)
	if err := world.sidecar.Logout(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Logout queues its event after wiping state. An active dispatcher can deliver it after Logout returns.
	for {
		reply, err := events.next(t.Context(), nil, cursor, settings.EventWaitTimeout.Milliseconds())
		if err != nil {
			t.Fatal(err)
		}
		if reply.Gap {
			t.Fatal("the daemon event ring lost the completed logout")
		}
		for _, event := range reply.Events {
			if !event.LoggedOut {
				continue
			}
			if event.NetworkId == nil || *event.NetworkId != identity.NetworkId ||
				event.OriginSidecarId == nil || *event.OriginSidecarId != identity.SidecarId ||
				event.State != string(SidecarStateUnenrolled) || event.Generation != identity.Generation {
				t.Fatalf("completed logout lost its original identity: %+v", event)
			}
			return
		}
		cursor = reply.Cursor
	}
}
