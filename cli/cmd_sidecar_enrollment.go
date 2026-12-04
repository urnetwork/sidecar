// The desktop SDK reads enrollment through the daemon that owns the state (AN-29).

package main

import "github.com/urnetwork/sidecar"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, func(target urDaemonTarget) []*sidecar.DaemonMethod {
		return []*sidecar.DaemonMethod{sidecar.DaemonSidecarEnrollmentMethod()}
	})
}
