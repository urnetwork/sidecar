//go:build ios && !ios_extension && !sidecar_http

// What iOS still lets the app take (infer_engine_bundled.go): os_proc_available_memory, which iOS has had since 13. It counts
// what the app's entitlement for more memory adds.

package sidecar

import (
	"sync"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/unix"
)

// Reads how many bytes the app may still take before iOS ends it, 0 where that can't be read.
func newInferAppFreeMemory() func() int64 {
	address, err := purego.Dlsym(purego.RTLD_DEFAULT, "os_proc_available_memory")
	if err != nil {
		return func() int64 { return 0 }
	}
	var available func() uintptr
	purego.RegisterFunc(&available, address)
	return func() int64 { return int64(available()) }
}

// What the app may still take, read again at each call.
var inferEngineAppFreeMemory = sync.OnceValue(newInferAppFreeMemory)

// Whether iOS leaves the app less than minFreeFraction of the device's memory. Not short where it doesn't say.
func inferEngineMemoryShort(minFreeFraction float64) bool {
	total, err := unix.SysctlUint64("hw.memsize")
	available := inferEngineAppFreeMemory()()
	return err == nil && 0 < available && float64(available) < minFreeFraction*float64(total)
}
