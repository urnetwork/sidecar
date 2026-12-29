//go:build darwin && !ios && !ios_extension && !sidecar_http

package sidecar

import (
	"golang.org/x/sys/unix"
)

// kern.memorystatus_vm_pressure_level where a Mac is about to end programs for their memory: 1 is normal, and 2 comes for a
// moment whenever it compresses much.
const inferEngineMemoryPressureCritical = 4

// Whether the Mac says that it is short of memory. It fills what is free with files and compresses what isn't used, so
// the bytes left say little, and only whether 0 < minFreeFraction counts. Not short where it doesn't say.
func inferEngineMemoryShort(minFreeFraction float64) bool {
	level, err := unix.SysctlUint32("kern.memorystatus_vm_pressure_level")
	return err == nil && 0 < minFreeFraction && inferEngineMemoryPressureCritical <= level
}
