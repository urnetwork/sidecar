//go:build !ios_extension && !sidecar_http

// How much memory Go's runtime may hold in an enclave (DESIGN-COMPUTE §48.14; R-TIER-13; TIER-12). An indexer keeps its
// mailboxes' indexes in ur's own memory, and without a limit Go lets its heap grow to twice what is in use before it
// collects, which on cpu-1's 2 GiB could end ur for memory. `ur enclave boot` therefore sets Go's soft limit once,
// before anything runs, to a share of the machine's memory:
//
//	machine   MemTotal, or the memory ceiling of the container ur runs in where that is less: a room shares its VM with
//	          other networks' rooms (Cathedral as offered, §2.8), and MemTotal there is the whole VM's
//	share     68%, so cpu-1's 2 GiB give 1,392 MiB: 12% of the machine below §48.14's 1.6 GiB (80%), for ur's program and
//	          what isn't Go's, and the rest for the kernel, files in memory and child programs
//	kept      a GOMEMLIMIT of the environment, off included; and no limit at all where the machine's memory can't be read
//
// The limit is soft: Go collects more often as it comes near and never fails for it. Where what is in use alone passes
// it, Go spends at most half of its CPU on collecting and lets the heap grow past the limit, so ur runs at down to half
// its speed until the kernel ends it, which it would have reached sooner without a limit; it never stands still. The
// share is no reservation: beside an agents' container, which may take 75% of the VM, ur's own memory is far from its
// share, and under pressure the kernel takes the agents' processes first (OomScoreAdjust). On a large machine Go's usual
// rule collects long before the limit. Above half of the limit a new stream starts with the smaller window
// (streamMemoryPressure).

package sidecar

import (
	"runtime/debug"
	"strings"
)

// Where an enclave's cgroup shows its own ceiling, which only a container's has, and the runtime's variable.
const (
	enclaveCgroupRootPath     = "/sys/fs/cgroup"
	enclaveGoMemoryLimitNamed = "GOMEMLIMIT="
)

// Go's memory in an enclave.
type EnclaveMemorySettings struct {
	// The share of the machine's memory Go may hold, in percent: 68. Zero sets no limit.
	GoLimitPercent int `settings:"zero"`
	// The least the limit is, for a machine smaller than any shape, on which a share would leave Go collecting all the
	// time: 512 MiB.
	GoLimitMinByteCount int64
}

// The defaults, the only place one is set.
func DefaultEnclaveMemorySettings() *EnclaveMemorySettings {
	return &EnclaveMemorySettings{
		GoLimitPercent:      68,
		GoLimitMinByteCount: 512 * 1024 * 1024,
	}
}

// Go's limit on a machine of machineByteCount, in bytes; 0 for none.
func (self *EnclaveMemorySettings) GoLimitByteCount(machineByteCount int64) int64 {
	if self.GoLimitPercent <= 0 || machineByteCount <= 0 {
		return 0
	}
	// the hundreds and the rest apart, since the memory times 100 may pass an int64
	percent := int64(self.GoLimitPercent)
	return max(machineByteCount/100*percent+machineByteCount%100*percent/100, self.GoLimitMinByteCount)
}

// Sets Go's soft memory limit for this process from what machine answers, and says in one line what it did. A limit
// that environ, the process's environment, names stays. nil settings take the defaults, a nil machine
// EnclaveMachineMemory.
func SetEnclaveGoMemoryLimit(settings *EnclaveMemorySettings, environ []string, machine func() (int64, error), log Logger) {
	if settings == nil {
		settings = DefaultEnclaveMemorySettings()
	}
	if machine == nil {
		machine = EnclaveMachineMemory
	}
	log = loggerOrDefault(log)
	for _, variable := range environ {
		if value, named := strings.CutPrefix(variable, enclaveGoMemoryLimitNamed); named && value != "" {
			log.Infof("[enclave]Go's memory limit is the environment's")
			return
		}
	}
	machineByteCount, err := machine()
	if err != nil {
		log.Warningf("[enclave]no limit for Go's memory: the machine's memory does not read: %v", err)
		return
	}
	limit := settings.GoLimitByteCount(machineByteCount)
	if limit <= 0 {
		log.Infof("[enclave]no limit for Go's memory: the settings have none")
		return
	}
	debug.SetMemoryLimit(limit)
	log.Infof("[enclave]Go's memory limit is %d bytes of the machine's %d", limit, machineByteCount)
}

// The memory this enclave has: the machine's, or the ceiling of the container it runs in where that is less.
func EnclaveMachineMemory() (int64, error) {
	return enclaveMachineMemoryOf(enclaveVmMemory, enclaveCgroupRootPath)
}

// See EnclaveMachineMemory. A machine's own cgroup has no ceiling's file, and one that doesn't read bounds nothing.
func enclaveMachineMemoryOf(vmMemory func() (int64, error), cgroupPath string) (int64, error) {
	machineByteCount, err := vmMemory()
	if err != nil {
		return 0, err
	}
	if ceiling, limited, err := readEnclaveCgroupMemoryMax(cgroupPath); err == nil && limited && 0 < ceiling {
		machineByteCount = min(machineByteCount, ceiling)
	}
	return machineByteCount, nil
}
