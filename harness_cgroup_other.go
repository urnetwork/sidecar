//go:build (!linux || android) && !sidecar_http && !ios_extension

package sidecar

import "os/exec"

// Other hosts use their own native priority classes.
func harnessEngineGroup(command *exec.Cmd) func() { return func() {} }
