//go:build !linux && !darwin && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

package sidecar

// Not known here.
func tlsNamesBootId() string {
	return ""
}
