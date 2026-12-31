// ur login on a network whose keys this device lost (§5.9's single-network recovery, QD-1764): the terminal's half of
// what an app's start-over screen does (sdk/sidecar_start_over.go). ur says what is lost before it signs anyone in, asks
// once on /dev/tty, and has the daemon start the network over as a new device just before the enrollment that needs it.
// The old device stays admitted until the person revokes it. The daemon refuses the call without that confirmation, as it
// does every Confirm method's, and from a harness (caller_harness.go).

package cli

import (
	"cmp"
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
)

// The control method a confirmed ur login calls.
const urMethodStartOver = "identity.start_over"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urStartOverMethods)
}

// What identity.start_over acts on: a daemon target that runs Sidecars.
type urStartOverTarget interface {
	// pid is the caller's, as the daemon read it.
	startOver(ctx context.Context, network string, pid int) (*sidecar.SidecarStartOverResult, error)
}

// identity.start_over's reply: the device to revoke.
type urStartOverReply struct {
	OldSidecarId sidecar.Id `json:"old_sidecar_id"`
}

// Starts a hosted network over, the person having confirmed it outside any harness. The core refuses one whose keys are
// there.
func (self *urDaemonNetwork) startOver(ctx context.Context, network string, pid int) (*sidecar.SidecarStartOverResult, error) {
	self.enrollLock.Lock()
	defer self.enrollLock.Unlock()
	if self.daemon == nil {
		return nil, errors.New("no sidecar runs: " + self.noSidecar)
	}
	networkId, err := self.daemon.ResolveNetwork(&sidecar.DaemonHello{Mode: sidecar.DaemonModeControl}, network)
	if err != nil {
		return nil, err
	}
	running, ok := self.daemon.SidecarForNetwork(networkId)
	if !ok {
		return nil, errors.New("no sidecar runs for network " + networkId.String())
	}
	under := self.callerUnderHarness(ctx, pid)
	// as in ur keychain start-over, the person at the terminal is the one whose device this was. Whoever signs in next
	// has to be that member too, which the enrollment checks
	memberId, _ := sidecar.ParseId(running.Enrollment().MemberId)
	result, err := running.StartOverAsNewDevice(ctx, sidecar.SidecarSignIn{MemberId: memberId}, sidecar.SidecarActConfirmed, under)
	switch {
	case under && errors.Is(err, sidecar.ErrSidecarActMode):
		return nil, errUrCallerUnderHarness
	case memberId == (sidecar.Id{}) && errors.Is(err, sidecar.ErrSidecarOtherMember):
		return nil, errUrKeysNoMember
	}
	return result, err
}

// The method over target, when it runs Sidecars.
func urStartOverMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	starting, ok := target.(urStartOverTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name:    urMethodStartOver,
		Confirm: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urNetworkParams{}
			if err := decodeUrParams(call, params); err != nil || params.Network == "" {
				return nil, errors.New("a start over names its network")
			}
			result, err := starting.startOver(ctx, params.Network, urCallPid(call))
			if err != nil {
				return nil, err
			}
			return &urStartOverReply{OldSidecarId: result.OldSidecarId}, nil
		},
	}}
}

// The network this login is for, where its keys are lost: the one named, or the only one here.
func urLostNetwork(networks []urNetworkStatus, named string) *urNetworkStatus {
	for i := range networks {
		network := &networks[i]
		if named == "" && len(networks) == 1 || named != "" && (named == network.Name || sidecar.ToolIdNames(named, network.NetworkId)) {
			if network.Reason == string(sidecar.SidecarReasonKeystoreLost) {
				return network
			}
		}
	}
	return nil
}

// Says what a login into a lost network costs and asks, before anyone signs in. Nil where nothing is lost.
func confirmUrStartOver(ctx context.Context, cli *urCli, named string) (*urNetworkStatus, error) {
	if !urSetupHasState(cli) {
		return nil, nil
	}
	status := &urStatusReply{}
	if err := cli.callDaemon(ctx, urMethodStatus, &urStatusParams{}, false, status); err != nil {
		return nil, err
	}
	lost := urLostNetwork(status.Networks, named)
	if lost == nil {
		return nil, nil
	}
	name := sidecar.HarnessSanitizeLine(cmp.Or(lost.Name, lost.NetworkId.String()))
	cli.printf("This device lost its keys for network %s. Signing in starts it over as a new device.\n"+
		"What only this device held of the network is lost. The old device stays listed until you revoke it.\n", name)
	confirmed, err := confirmOnTty(cli, "start over as a new device?")
	if err != nil {
		return nil, err
	}
	if !confirmed {
		return nil, errors.New("nothing changed: this device is still without its keys for network " + name)
	}
	return lost, nil
}

// Starts the confirmed network over and names the device it was.
func startUrOver(ctx context.Context, cli *urCli, lost *urNetworkStatus) error {
	reply := &urStartOverReply{}
	if err := cli.callDaemon(ctx, urMethodStartOver, &urNetworkParams{Network: lost.NetworkId.String()}, true, reply); err != nil {
		return err
	}
	cli.printf("To remove the old device, run this on another of yours: ur devices revoke %s\n", reply.OldSidecarId)
	return nil
}
