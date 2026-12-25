package sidecar

// Which devices are out of their network, and which are only away.

import "testing"

// A device is out once it is removed or refused by the platform, never while it is only away or its sign-in ran out
// (START-4; owner decision 816).
func TestSidecarOutTellsARemovedDeviceFromOneThatIsAway(t *testing.T) {
	for _, step := range []struct {
		lifecycle sidecarLifecycle
		out       bool
	}{
		{lifecycle: sidecarLifecycle{state: SidecarStateOnline}, out: false},
		{lifecycle: sidecarLifecycle{state: SidecarStateOffline}, out: false},
		{lifecycle: sidecarLifecycle{state: SidecarStateLocked}, out: false},
		{lifecycle: sidecarLifecycle{state: SidecarStateUnenrolled, reason: SidecarReasonExpired}, out: false},
		{lifecycle: sidecarLifecycle{state: SidecarStateUnenrolled, reason: SidecarReasonParentLost}, out: true},
		{lifecycle: sidecarLifecycle{state: SidecarStateUnenrolled, reason: SidecarReasonSessionEnded}, out: true},
		{lifecycle: sidecarLifecycle{state: SidecarStateUnenrolled, reason: SidecarReasonRefused}, out: true},
		{lifecycle: sidecarLifecycle{state: SidecarStateRevoked, reason: SidecarReasonSigned}, out: true},
	} {
		if out := (&Sidecar{lifecycle: step.lifecycle}).out(); out != step.out {
			t.Errorf("%+v: out %t", step.lifecycle, out)
		}
	}
}
