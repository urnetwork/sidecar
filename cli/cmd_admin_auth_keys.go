// The daemon's methods over the names of a team's auth keys (the root's daemon_auth_key_names.go), which the Team page of
// an app that follows this daemon calls.

package main

import "github.com/urnetwork/sidecar"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urAdminAuthKeyMethods)
}

// The auth key name methods over target's daemon, each finding its network's Sidecar per call.
func urAdminAuthKeyMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	devices, ok := target.(urDevicesTarget)
	if !ok || devices.devicesDaemon() == nil {
		return nil
	}
	return sidecar.DaemonAuthKeyNameMethods()
}
