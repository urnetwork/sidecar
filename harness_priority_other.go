//go:build !ios_extension && !sidecar_http && (!linux || android) && (!darwin || ios) && !windows

package sidecar

// Phones and browsers retain the application's own foreground policy.
func harnessInstallPriority(priority harnessWorkPriority) {}

// No thread is named here, since none is lowered.
func harnessCurrentThread() uintptr { return 0 }

// Lifts nothing: no thread is lowered here.
func harnessLiftThread(thread uintptr) func() { return nil }

// No thread is lowered here, the first one neither.
func harnessMainThread() bool { return false }

// Raises nothing: no thread is lowered here.
func harnessRaiseThread() {}
