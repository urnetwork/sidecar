//go:build darwin && !ios && !ios_extension && !sidecar_http

// Darwin's Mach counters are read in process through libSystem. Keep one
// host port for the lifetime of the daemon, independent of run count.
package sidecar

import (
	"errors"
	"github.com/ebitengine/purego"
	"golang.org/x/sys/unix"
	"os"
	"sync"
)

// The host_statistics ABI uses integer_t words. HOST_VM_INFO and
// HOST_CPU_LOAD_INFO are stable Mach flavor identifiers.
type harnessMachMeter struct {
	host       uint32
	statistics func(uint32, int32, *uint32, *uint32) int32
}

// Resolve only the two named, read-only system entry points.
func harnessLoadMachMeter() (meter *harnessMachMeter, err error) {
	defer func() {
		if recover() != nil {
			meter, err = nil, errors.New("missing host statistics")
		}
	}()
	handle, err := purego.Dlopen(listenersLibSystemPath, purego.RTLD_LAZY|purego.RTLD_LOCAL)
	if err != nil {
		return nil, err
	}
	var host func() uint32
	purego.RegisterLibFunc(&host, handle, "mach_host_self")
	meter = &harnessMachMeter{host: host()}
	purego.RegisterLibFunc(&meter.statistics, handle, "host_statistics")
	return meter, nil
}

// All desktop Harnesses in the process use the same read-only host port.
var harnessSystemMeter = sync.OnceValues(harnessLoadMachMeter)

// CPU ticks run in user, system, idle and nice order. Reclaimable
// inactive pages and free pages together approximate available RAM.
func (self *harnessNativeMeter) read(sample *HarnessHostSample, parent string) error {
	meter, err := harnessSystemMeter()
	if err != nil {
		return err
	}
	var pages [15]uint32
	var ticks [4]uint32
	np, nt := uint32(len(pages)), uint32(len(ticks))
	if meter.statistics(meter.host, 2, &pages[0], &np) != 0 || np < 3 || meter.statistics(meter.host, 3, &ticks[0], &nt) != 0 || nt != uint32(len(ticks)) {
		return errors.New("host counters unavailable")
	}
	total, err := unix.SysctlUint64("hw.memsize")
	if err != nil {
		return err
	}
	physical, err := unix.SysctlUint32("hw.physicalcpu")
	if err != nil {
		return err
	}
	logical, err := unix.SysctlUint32("hw.logicalcpu")
	if err != nil {
		return err
	}
	sample.Total = int64(total)
	sample.Available = min(sample.Total, (int64(pages[0])+int64(pages[2]))*int64(os.Getpagesize()))
	sample.Physical, sample.Logical = int(physical), int(logical)
	sample.Load = self.load(uint64(ticks[2]), uint64(ticks[0])+uint64(ticks[1])+uint64(ticks[2])+uint64(ticks[3]))
	if name, err := unix.Sysctl("machdep.cpu.brand_string"); err == nil && name != "" {
		sample.Model = name
	}
	if pressure, err := unix.SysctlUint32("kern.memorystatus_vm_pressure_level"); err == nil {
		sample.Pressure = pressure > 1
	}
	harnessDarwinReadings().sample(sample)
	capabilities, err := inferEngineDeviceCapabilities()
	if err == nil && capabilities.UnifiedMemory {
		sample.Accelerators = []HarnessHostAccelerator{{Kind: "gpu", Model: sample.Model, Memory: sample.Total}}
	}
	volume, err := harnessVolume(parent)
	if err != nil {
		return err
	}
	sample.Volumes = []HarnessHostVolume{volume}
	return nil
}
