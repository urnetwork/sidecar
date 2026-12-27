//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Our servers' refusal to sign the device's app out is told with the removal, and one that leaves nothing signed in isn't.
func TestRemoveAtApiTellsThatTheAppIsStillSignedIn(t *testing.T) {
	for answer, still := range map[string]bool{"ok": false, "auth_key": true, "refused": true, "no_subject": false, "lost": false} {
		world, removeApi := newRemoveTestWorld(t, true)
		removeApi.answers = []string{answer}
		plan, err := world.sidecar.PreviewDeviceRevoke(context.Background(), world.otherId, DeviceRevokeLost, time.Time{}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if plan.SignOut != DeviceSignOutUnless {
			t.Errorf("%s: with no log at hand the plan of a person's device says %q", answer, plan.SignOut)
		}
		revocation, err := world.sidecar.RevokeDevicePlan(context.Background(), plan.PlanId, nil, SidecarActConfirmed, nil)
		if !errors.Is(err, ErrSidecarActPending) || revocation == nil || revocation.StillSignedIn != still {
			t.Errorf("%s: %+v, %v", answer, revocation, err)
		}
		if reply, err := NewDaemonDevicesRevokeReply(revocation, err); err != nil || reply.StillSignedIn != still {
			t.Errorf("%s: the reply %+v, %v", answer, reply, err)
		}
	}
}
