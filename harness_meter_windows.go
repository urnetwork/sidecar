//go:build windows && !ios_extension && !sidecar_http

// Counters come from kernel32 without a process or console.
package sidecar

import (
	"golang.org/x/sys/windows"
	"runtime"
	"unsafe"
)

// SYSTEM_POWER_STATUS. A 255 charge is unknown.
type harnessWindowsPower struct {
	line, flags, charge, saving byte
	lifetime, full              uint32
}

// Windows includes idle in kernel time. Battery and power state remain
// unknown on machines without a battery.
func (self *harnessNativeMeter) read(sample *HarnessHostSample, parent string) error {
	kernel := windows.NewLazySystemDLL("kernel32.dll")
	memory := &inferEngineMemoryStatus{}
	memory.length = uint32(unsafe.Sizeof(*memory))
	if ok, _, err := kernel.NewProc("GlobalMemoryStatusEx").Call(uintptr(unsafe.Pointer(memory))); ok == 0 {
		return err
	}
	sample.Pressure = harnessWindowsPressure()
	sample.Total, sample.Available = int64(memory.totalPhys), int64(memory.availPhys)
	var idle, system, user uint64
	if ok, _, err := kernel.NewProc("GetSystemTimes").Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&system)), uintptr(unsafe.Pointer(&user))); ok == 0 {
		return err
	}
	sample.Load = self.load(idle, system+user)
	sample.Logical = runtime.NumCPU()
	sample.Physical = sample.Logical
	var power harnessWindowsPower
	if ok, _, _ := kernel.NewProc("GetSystemPowerStatus").Call(uintptr(unsafe.Pointer(&power))); ok != 0 {
		sample.OnBattery = power.line == 0
		if power.charge <= 100 {
			sample.Battery = float64(power.charge) / 100
		}
	}
	path, err := windows.UTF16PtrFromString(parent)
	if err != nil {
		return err
	}
	var free, total, unused uint64
	if err := windows.GetDiskFreeSpaceEx(path, &free, &total, &unused); err != nil {
		return err
	}
	sample.Volumes = []HarnessHostVolume{{Name: "workspace", Total: int64(total), Free: int64(free)}}
	return nil
}
