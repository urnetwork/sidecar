package sidecar

import "testing"

// A device is out once it is removed or refused by the platform, never while it is only away or its sign-in ran out
// (START-4; owner decision 816).
func TestSidecarOutTellsARemovedDeviceFromOneThatIsAway(t *testing.T) {
	for _, step := range []struct {
		lifecycle sidecarLifecycle
		out       bool
	}{
		{sidecarLifecycle{state: SidecarStateOnline}, false},
		{sidecarLifecycle{state: SidecarStateOffline}, false},
		{sidecarLifecycle{state: SidecarStateLocked}, false},
		{sidecarLifecycle{state: SidecarStateUnenrolled, reason: SidecarReasonExpired}, false},
		{sidecarLifecycle{state: SidecarStateUnenrolled, reason: SidecarReasonParentLost}, true},
		{sidecarLifecycle{state: SidecarStateUnenrolled, reason: SidecarReasonSessionEnded}, true},
		{sidecarLifecycle{state: SidecarStateUnenrolled, reason: SidecarReasonRefused}, true},
		{sidecarLifecycle{state: SidecarStateRevoked, reason: SidecarReasonSigned}, true},
	} {
		if out := (&Sidecar{lifecycle: step.lifecycle}).out(); out != step.out {
			t.Errorf("%+v: out %t", step.lifecycle, out)
		}
	}
}
