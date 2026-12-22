//go:build darwin && !ios && !ios_extension && !sidecar_http

package sidecar

import (
	"runtime"
	"testing"
)

// DUE-22: on a Mac the first pass runs at utility and later work at
// background, and the caller's own thread keeps its class.
func TestHarnessPriorityDarwinQos(t *testing.T) {
	var class func() uint32
	if !harnessDarwinFunctions(listenersLibSystemPath, map[string]any{"qos_class_self": &class}) {
		t.Fatal("the system has no qos_class_self")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	own := class()
	for _, check := range []struct {
		priority harnessWorkPriority
		want     uint32
	}{
		{priority: harnessFullSpeed, want: own},
		{priority: harnessUtility, want: 0x11},
		{priority: harnessBackground, want: 0x09},
	} {
		var got uint32
		harnessPriorityWorker(check.priority, func() { got = class() })
		if got != check.want {
			t.Fatalf("priority %d ran at class %#x, want %#x", check.priority, got, check.want)
		}
		if after := class(); after != own {
			t.Fatalf("priority %d left its caller at class %#x, want %#x", check.priority, after, own)
		}
	}
}
