//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Register a member's reviews on the daemon's local control socket, for an app that has no core of its own.

package main

import "github.com/urnetwork/sidecar"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, func(target urDaemonTarget) []*sidecar.DaemonMethod {
		if running, ok := target.(*urDaemonNetwork); ok && running.daemon != nil {
			return running.daemon.MemberReviewMethods()
		}
		return sidecar.MemberReviewDaemonMethods(nil)
	})
}
