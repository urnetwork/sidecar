//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// Desktop apps report their lifecycle and read the role's admission state over control (AN-3).

package main

import "github.com/urnetwork/sidecar"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, func(target urDaemonTarget) []*sidecar.DaemonMethod {
		return sidecar.DaemonSidecarForegroundMethods()
	})
}
