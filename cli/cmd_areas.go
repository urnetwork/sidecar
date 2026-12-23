//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Register the apps' areas on the daemon's local control socket, for an app that has no core of its own.

package main

import "github.com/urnetwork/sidecar"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, func(target urDaemonTarget) []*sidecar.DaemonMethod {
		return []*sidecar.DaemonMethod{sidecar.DaemonAreasMethod()}
	})
}
