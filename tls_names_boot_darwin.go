//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

package sidecar

import "golang.org/x/sys/unix"

// Which start of the computer this is, empty where the kernel doesn't say.
func tlsNamesBootId() string {
	id, err := unix.Sysctl("kern.bootsessionuuid")
	if err != nil {
		return ""
	}
	return id
}
