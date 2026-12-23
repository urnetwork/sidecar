//go:build (!linux || android) && !sidecar_http && !ios_extension

package sidecar

// Other hosts use their own native priority classes.
func harnessEngineGroup(pid int) func() { return func() {} }
