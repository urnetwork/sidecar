//go:build linux && !android && !ios_extension && !sidecar_http

// What a Linux desktop or server can run a local model on (DESIGN-COMPUTE §6.5): its memory from /proc/meminfo's
// MemTotal, and a GPU where the kernel offers a render node, /dev/dri/renderD*, which the engine's WebGPU backend
// reaches through Vulkan. Its memory is never unified to §6.5's largest default, which asks for Apple's. An enclave's
// Debian runs here too, on its CPU (§6.5).

package sidecar

import (
	"path/filepath"
	"runtime"

	"golang.org/x/sys/cpu"
)

// This device's capabilities, as its OS reports them.
func inferEngineDeviceCapabilities() (*InferDeviceCapabilities, error) {
	memory, err := inferEngineMeminfo("MemTotal")
	if err != nil {
		return nil, err
	}
	capabilities := &InferDeviceCapabilities{
		Platform:        runtime.GOOS + "/" + runtime.GOARCH,
		Class:           InferDeviceClassDesktop,
		MemoryByteCount: memory,
		Accelerators:    []InferAccelerator{InferAcceleratorCpu},
		LacksAvx:        runtime.GOARCH == "amd64" && !cpu.X86.HasAVX,
	}
	if nodes, _ := filepath.Glob("/dev/dri/renderD*"); 0 < len(nodes) {
		capabilities.Accelerators = append(capabilities.Accelerators, InferAcceleratorGpu)
	}
	return capabilities, nil
}
