//go:build !ios_extension && !sidecar_http && (!linux || android) && (!darwin || ios) && !windows

package sidecar

// Phones and browsers retain the application's own foreground policy.
func harnessInstallPriority(priority harnessWorkPriority) {}

// No thread is lowered here, so none is lifted.
func harnessCurrentThread() uintptr           { return 0 }
func harnessLiftThread(thread uintptr) func() { return nil }

// No thread is lowered here, the first one neither.
func harnessMainThread() bool { return false }
