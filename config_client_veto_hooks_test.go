//go:build sidecar_testhooks

package sidecar

// A person's veto that crosses the activation it is of: the recovery stands, and the person is told so.

import (
	"testing"
)

// A veto the person signs while the log applies the activation it is of, past the look for held vetoes: the recovery is
// applied, and the person hears that it took effect against their veto.
func TestAVetoHeldWhileItsActivationAppliesAlarms(t *testing.T) {
	world := newTestConfigVetoWorld(t)
	client := world.phoneClient(true)
	world.caughtUp(client)
	held := false
	var holdErr error
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		// the phone's own apply, which the sequencer's of the same entry went before; under the client's followLock
		if name == "config.apply" && key == world.net.networkId.String() && client.Pin().GetVersion() < world.net.log.Pin().GetVersion() && !held {
			held = true
			holdErr = client.HoldOwnVeto(world.veto, false)
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	a := world.takesEffect()
	testConfigRollbackFollow(t, client, nil)
	if !held || holdErr != nil {
		t.Fatalf("the veto was held %t: %v", held, holdErr)
	}
	if client.Fork() != nil || client.Pin().GetVersion() != a || len(client.Vetoes()) != 0 {
		t.Fatalf("at %d of %d, fork %v, %d vetoes", client.Pin().GetVersion(), a, client.Fork(), len(client.Vetoes()))
	}
	if len(world.alarms) != 1 || world.alarms[0].Refused || world.alarms[0].Position != a || *world.alarms[0].SidecarId != world.thief.sidecarId {
		t.Errorf("the person heard %+v", world.alarms)
	}
}
