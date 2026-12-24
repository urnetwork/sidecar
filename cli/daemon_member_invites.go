// The daemon's methods for a remote-mode app that invites people and lets them in (DESIGN-UI TM2, TM3): the root's
// members.invite and members.joins methods (daemon_member_invites.go).

package main

import (
	"github.com/urnetwork/sidecar"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMembersMethods)
}

// The root's methods, over a target that hosts Sidecars.
func urMembersMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok || network.devicesDaemon() == nil {
		return nil
	}
	return sidecar.DaemonMembersMethods(network.devicesDaemon().Sidecars)
}
