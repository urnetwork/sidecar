//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Register the native SDK's Team reads on the daemon's local control socket (AN-12, AN-86).

package main

import "github.com/urnetwork/sidecar"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, func(target urDaemonTarget) []*sidecar.DaemonMethod {
		return []*sidecar.DaemonMethod{
			sidecar.DaemonTeamReadScopeMethod(), sidecar.DaemonTeamReadRolesMethod(), sidecar.DaemonTeamReadWaitMethod(),
		}
	})
}
