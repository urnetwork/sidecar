//go:build !ios_extension && !sidecar_http

// The kernel's own account of a command's memory, from the cgroup leaf the
// command ran in. It says whether memory, and not the command, ended it.
package sidecar

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// A process whose system can tell a kill for memory. Read it after Wait.
type EnclaveContainerMemoryKill interface {
	// Whether the kernel killed any of it for memory, and the most bytes it
	// held together, zero where the kernel does not say.
	MemoryKill() (peak int64, killed bool)
}

// Read a leaf before it is removed. A leaf without the memory controller
// has neither file, and reads as no kill.
func enclaveContainerMemoryKill(leaf string) (int64, bool) {
	events, err := os.ReadFile(filepath.Join(leaf, "memory.events"))
	if err != nil {
		return 0, false
	}
	killed := false
	for _, line := range strings.Split(string(events), "\n") {
		if count, ok := strings.CutPrefix(line, "oom_kill "); ok {
			n, err := strconv.ParseUint(strings.TrimSpace(count), 10, 64)
			killed = err == nil && n > 0
		}
	}
	if !killed {
		return 0, false
	}
	data, err := os.ReadFile(filepath.Join(leaf, "memory.peak"))
	if err != nil {
		return 0, true
	}
	peak, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, true
	}
	return max(0, peak), true
}
