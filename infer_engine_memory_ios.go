//go:build ios && !ios_extension && !sidecar_http

// What iOS still lets the app take (infer_engine_bundled.go): os_proc_available_memory, which iOS has had since 13. It counts
// what the app's entitlement for more memory adds.

package sidecar

import (
	"github.com/ebitengine/purego"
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
