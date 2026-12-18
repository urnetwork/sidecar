//go:build darwin && !ios && !ios_extension && !sidecar_http

// Optional read-only counters exposed by the system frameworks. No
// application helper process, input device or workspace is opened.
package sidecar

import (
	"github.com/ebitengine/purego"
	"runtime"
	"sync"
	"time"
)

// A missing framework leaves only its own figures unknown.
func harnessDarwinFunctions(path string, symbols map[string]any) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	handle, err := purego.Dlopen(path, purego.RTLD_LAZY|purego.RTLD_LOCAL)
	if err != nil {
		return false
	}
	for name, destination := range symbols {
		purego.RegisterLibFunc(destination, handle, name)
	}
	return true
}

// Framework entry points are process-wide and immutable after resolution.
// Samples and their retained references belong to one observation only.
type harnessDarwinPower struct {
	battery, heat, display bool
	info                   func() uintptr
	mainDisplay            func() uint32
	all                    func(uintptr) uintptr
	get                    func(uintptr, uintptr) uintptr
	length                 func(uintptr) int
	at                     func(uintptr, int) uintptr
	key                    func(uintptr, string, uint32) uintptr
	lookup                 func(uintptr, uintptr) uintptr
	equal                  func(uintptr, uintptr) bool
	number                 func(uintptr, int, *int64) bool
	release                func(uintptr)
	class, sel             func(string) uintptr
	send                   func(uintptr, uintptr) uintptr
	asleep                 func(uint32) int32
	idle                   func(int32, uint32) float64
}

// Link system images by absolute path. No search path comes from an agent.
func harnessLoadDarwinPower() *harnessDarwinPower {
	m := &harnessDarwinPower{}
	m.battery = harnessDarwinFunctions("/System/Library/Frameworks/IOKit.framework/IOKit", map[string]any{
		"IOPSCopyPowerSourcesInfo":      &m.info,
		"IOPSCopyPowerSourcesList":      &m.all,
		"IOPSGetPowerSourceDescription": &m.get,
	}) && harnessDarwinFunctions("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", map[string]any{
		"CFArrayGetCount":           &m.length,
		"CFArrayGetValueAtIndex":    &m.at,
		"CFStringCreateWithCString": &m.key,
		"CFDictionaryGetValue":      &m.lookup,
		"CFEqual":                   &m.equal,
		"CFNumberGetValue":          &m.number,
		"CFRelease":                 &m.release,
	})
	m.heat = harnessDarwinFunctions("/System/Library/Frameworks/Foundation.framework/Foundation", nil) &&
		harnessDarwinFunctions("/usr/lib/libobjc.A.dylib", map[string]any{
			"objc_getClass": &m.class, "sel_registerName": &m.sel, "objc_msgSend": &m.send,
		})
	m.display = harnessDarwinFunctions("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", map[string]any{
		"CGMainDisplayID": &m.mainDisplay, "CGDisplayIsAsleep": &m.asleep, "CGEventSourceSecondsSinceLastEventType": &m.idle,
	})
	return m
}

// Resolve once without retaining the observed power state.
var harnessDarwinReadings = sync.OnceValue(harnessLoadDarwinPower)

// Inspect only the internal battery. A disconnected external UPS cannot
// masquerade as a low laptop battery.
func (self *harnessDarwinPower) batteryLevel(sample *HarnessHostSample) {
	data := self.info()
	if data == 0 {
		return
	}
	defer self.release(data)
	list := self.all(data)
	if list == 0 {
		return
	}
	defer self.release(list)
	var keys [6]uintptr
	for i, name := range []string{"Type", "InternalBattery", "Power Source State", "Battery Power", "Current Capacity", "Max Capacity"} {
		// kCFStringEncodingUTF8
		keys[i] = self.key(0, name, 0x08000100)
		if keys[i] == 0 {
			return
		}
		defer self.release(keys[i])
	}
	for i := 0; i < self.length(list); i++ {
		entry := self.get(data, self.at(list, i))
		if entry == 0 {
			continue
		}
		kind := self.lookup(entry, keys[0])
		line := self.lookup(entry, keys[2])
		if kind == 0 || line == 0 || !self.equal(kind, keys[1]) {
			continue
		}
		sample.OnBattery = self.equal(line, keys[3])
		current := self.lookup(entry, keys[4])
		maximum := self.lookup(entry, keys[5])
		var charge, capacity int64
		// kCFNumberSInt64Type
		if current != 0 && maximum != 0 && self.number(current, 4, &charge) && self.number(maximum, 4, &capacity) &&
			capacity > 0 && charge >= 0 && charge <= capacity {
			sample.Battery = float64(charge) / float64(capacity)
		}
		return
	}
}

// Read only elapsed input time and display state, never an event's data.
// NSProcessInfo supplies the OS's thermal levels without guessed thresholds.
func (self *harnessDarwinPower) sample(sample *HarnessHostSample) {
	if self.battery {
		self.batteryLevel(sample)
	}
	if self.heat {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if cls := self.class("NSProcessInfo"); cls != 0 {
			if process := self.send(cls, self.sel("processInfo")); process != 0 {
				states := []string{"nominal", "fair", "serious", "critical"}
				if level := self.send(process, self.sel("thermalState")); level < uintptr(len(states)) {
					sample.Thermal = states[level]
				}
			}
		}
	}
	if self.display {
		display := self.mainDisplay()
		sample.Screen = display != 0 && self.asleep(display) == 0
		// kCGEventSourceStateCombinedSessionState, kCGAnyInputEventType
		if seconds := self.idle(0, ^uint32(0)); seconds >= 0 && seconds < float64(sample.At.Unix()) {
			sample.LastInput = sample.At.Add(-time.Duration(seconds * float64(time.Second)))
		}
	}
}
