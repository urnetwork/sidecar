// The daemon's methods for a remote-mode app's Team pages (DESIGN-UI TM5 to TM7): the root's team.access methods
// (daemon_team_access.go), those of a person's role and of a waiting change (daemon_team_roles.go), and those of the
// sessions that people share with their team (daemon_team_agents.go).

package cli

import (
	"github.com/urnetwork/sidecar"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urTeamAccessMethods)
}

// The root's methods, over a target that hosts Sidecars.
func urTeamAccessMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok || network.devicesDaemon() == nil {
		return nil
	}
	methods := sidecar.DaemonTeamAccessMethods(network.devicesDaemon().Sidecars)
	methods = append(methods, sidecar.DaemonTeamRulesMethods(network.devicesDaemon().Sidecars)...)
	methods = append(methods, sidecar.DaemonTeamRoleMethods(network.devicesDaemon())...)
	methods = append(methods, sidecar.DaemonTeamRightsMethods(network.devicesDaemon())...)
	methods = append(methods, sidecar.DaemonTeamDirectoryMethods(network.devicesDaemon())...)
	return append(methods, sidecar.DaemonTeamAgentsMethods(network.devicesDaemon().Sidecars)...)
}
