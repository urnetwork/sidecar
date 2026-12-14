//go:build ios_extension || sidecar_http

package sidecar

// The forwarding leg and the page Worker's build no compute component, so none of their settings walk (the stand-ins of
// sidecar_compute_leg.go).
var testComputeZeroSettingNames = []string{}
