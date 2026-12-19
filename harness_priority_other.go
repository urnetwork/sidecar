//go:build !ios_extension && !sidecar_http && (!linux || android) && (!darwin || ios) && !windows

package sidecar

// Phones and browsers retain the application's own foreground policy.
func harnessInstallPriority(priority harnessWorkPriority) {}
