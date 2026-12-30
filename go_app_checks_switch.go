//go:build !sidecar_testhooks && !ios_extension && !sidecar_http

// The switch of the bridge's own checks in every build but sidecar_testhooks (go_app_checks_testhooks.go): they are never
// off.

package sidecar

// Never: only the sidecar_testhooks build switches the checks off.
func goAppChecksSwitchedOff() bool {
	return false
}
