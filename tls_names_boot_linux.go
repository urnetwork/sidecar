//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

package sidecar

import (
	"os"
	"strings"
)

// Which start of the computer this is, empty where the kernel doesn't say.
func tlsNamesBootId() string {
	id, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(id))
}
