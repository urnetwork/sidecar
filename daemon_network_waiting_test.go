//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !windows

// network.waiting over a real control socket (daemon_network_waiting.go): an app reads there what the core says of a
// device that waits, for its own person alone, and hears of a log that couldn't be read.

package sidecar

import (
	"reflect"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestDaemonSaysWhereADeviceStands(t *testing.T) {
	world := newRecoverTestWorld(t, true)
	started := startTestRecoveryDaemon(t, world.sidecar, nil)
	if err := started.daemon.RegisterMethod(started.daemon.NetworkWaitingMethod()); err != nil {
		t.Fatal(err)
	}
	client := dialTestDaemon(t, started, DaemonModeControl)
	ask := func(params *DaemonNetworkWaitingParams) (*DaemonNetworkWaitingReply, error) {
		reply := &DaemonNetworkWaitingReply{}
		return reply, client.Call(t.Context(), DaemonMethodNetworkWaiting, params, false, reply)
	}
	mine := DaemonRecoveryScope{ExpectedMemberId: world.sidecar.Enrollment().MemberId}

	// a statement that lands has the log followed to its entry (Sidecar.noteLanded)
	tip := &ConfigClient{position: NewMonitorValue[uint64](0)}
	world.sidecar.configFollower.Store(&SidecarConfigFollower{client: tip, state: NewMonitorValue(SidecarConfigFollowerCatchingUp)})
	reply, err := ask(&DaemonNetworkWaitingParams{DaemonRecoveryScope: mine})
	if err != nil || reply.State != string(SidecarWaitUnknown) || reply.SidecarId != "" || reply.SafetyNumber != "" {
		t.Fatalf("before the log was read: %+v, %v", reply, err)
	}
	tip.unconfirmedTip.Store(world.net.log.State())
	world.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierTeam})
	for _, recovers := range []bool{false, true} {
		if recovers {
			world.mustRecover(SidecarRecoveryPending)
			tip.unconfirmedTip.Store(world.net.log.State())
		}
		reply, err := ask(&DaemonNetworkWaitingParams{DaemonRecoveryScope: mine})
		if err != nil || reply.State != string(SidecarWaitWaiting) || reply.SidecarId != world.selfId.String() || (reply.Recovery != nil) != recovers {
			t.Fatalf("recovers %t: %+v, %v", recovers, reply, err)
		}
		if said, core := reply.Waiting(), world.sidecar.Waiting(); !reflect.DeepEqual(said.Admission, core.Admission) || said.State != core.State ||
			said.Activator != core.Activator || said.RequestEnds.UnixMilli() != core.RequestEnds.UnixMilli() {
			t.Fatalf("recovers %t: the app reads %+v, the core says %+v", recovers, said, core)
		}
	}

	if _, err := ask(&DaemonNetworkWaitingParams{DaemonRecoveryScope: DaemonRecoveryScope{ExpectedMemberId: NewId().String()}}); err == nil {
		t.Error("another member's app was told")
	}
	world.sidecar.configFollower.Store((*SidecarConfigFollower)(nil))
	if _, err := ask(&DaemonNetworkWaitingParams{DaemonRecoveryScope: mine, Read: true}); err == nil {
		t.Error("a log that wasn't read was answered for")
	}
}

// Each of a core's answers comes out of the wire as it went in.
func TestDaemonsWaitingAnswerIsTheCores(t *testing.T) {
	at := time.UnixMilli(1_700_000_000_000)
	for _, waiting := range []SidecarWaiting{
		{},
		{State: SidecarWaitNoFirstDevice},
		{State: SidecarWaitWaiting, Admission: &SidecarStartOverAdmission{By: SidecarAdmitterAdmin, CodeNeeded: true}},
		{State: SidecarWaitAdmitted, Recovery: &SidecarRecovery{Phase: SidecarRecoveryAdmitted}},
		{State: SidecarWaitRevoked, Recovery: &SidecarRecovery{Phase: SidecarRecoveryPending, Ended: SidecarRecoveryRemoved}},
		{State: SidecarWaitWaiting, Recovery: &SidecarRecovery{Phase: SidecarRecoveryPending, Proposal: true, ActivatesAfter: at, Alone: true}},
		{State: SidecarWaitWaiting, Recovery: &SidecarRecovery{Phase: SidecarRecoveryPending, Proposal: true, ActivatesAfter: at, NeedsSignature: true}},
		{
			State: SidecarWaitWaiting, Admission: &SidecarStartOverAdmission{By: SidecarAdmitterDevice, Code: true, CodeWait: 72 * time.Hour},
			Recovery: &SidecarRecovery{
				Phase: SidecarRecoveryPending, Proposal: true, ProposalKind: bridge.ProposalKind_PROPOSAL_KIND_RECOVERY_SCOPED, ActivatesAfter: at,
			},
			Activator: SidecarWaitActivatorHolder, RequestEnds: at.Add(time.Hour),
		},
	} {
		if said := newDaemonNetworkWaitingReply(waiting).Waiting(); !reflect.DeepEqual(said, waiting) {
			t.Errorf("%+v came out as %+v", waiting, said)
		}
	}
}
