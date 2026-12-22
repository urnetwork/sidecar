//go:build darwin && !ios && !ios_extension && !sidecar_http

// Darwin's utility and background classes include the I/O policy.
package sidecar

import "sync"

// Resolve the in-process QoS API only on desktop execution.
var harnessDarwinQos = sync.OnceValue(func() func(uint32, int32) int32 {
	var set func(uint32, int32) int32
	if !harnessDarwinFunctions(listenersLibSystemPath, map[string]any{"pthread_set_qos_class_self_np": &set}) {
		return nil
	}
	return set
})

// Nil where the system doesn't say which thread is the process's first.
var harnessDarwinMain = sync.OnceValue(func() func() int32 {
	var main func() int32
	if !harnessDarwinFunctions(listenersLibSystemPath, map[string]any{"pthread_main_np": &main}) {
		return nil
	}
	return main
})

// Whether the calling thread is the process's first.
func harnessMainThread() bool {
	main := harnessDarwinMain()
	return main != nil && main() != 0
}

// QOS_CLASS_UTILITY and QOS_CLASS_BACKGROUND from the system QoS ABI.
func harnessInstallPriority(priority harnessWorkPriority) {
	if set := harnessDarwinQos(); set != nil {
		if priority == harnessBackground {
			set(0x09, 0)
		} else {
			set(0x11, 0)
		}
	}
}
