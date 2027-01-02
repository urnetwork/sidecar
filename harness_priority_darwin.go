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

// What names a thread and lifts it from another one.
type harnessDarwinOverride struct {
	thread func() uintptr
	start  func(uintptr, uint32, int32) uintptr
	end    func(uintptr) int32
}

// Nil where the system lacks any of them.
var harnessDarwinLift = sync.OnceValue(func() *harnessDarwinOverride {
	found := &harnessDarwinOverride{}
	if !harnessDarwinFunctions(listenersLibSystemPath, map[string]any{
		"pthread_self":                        &found.thread,
		"pthread_override_qos_class_start_np": &found.start,
		"pthread_override_qos_class_end_np":   &found.end,
	}) {
		return nil
	}
	return found
})

// The calling thread, as another one names it. It also resolves the means to
// lift it, so nothing is loaded at a lowered class.
func harnessCurrentThread() uintptr {
	if found := harnessDarwinLift(); found != nil {
		return found.thread()
	}
	return 0
}

// Lifts a lowered thread for whoever waits for it. QOS_CLASS_DEFAULT is the
// class of the Harness's other threads. The override raises the I/O tier with
// it, also of a read under way, and leaves the class the thread asked for.
func harnessLiftThread(thread uintptr) func() {
	found := harnessDarwinLift()
	override := found.start(thread, 0x15, 0)
	if override == 0 {
		return func() {}
	}
	// It must end before its thread does, or the thread's port stays behind,
	// and the thread takes its class first, so it stays lifted to its exit.
	return func() {
		if set := harnessDarwinQos(); set != nil {
			set(0x15, 0)
		}
		found.end(override)
	}
}

// Takes the calling thread back to QOS_CLASS_DEFAULT.
func harnessRaiseThread() {
	if set := harnessDarwinQos(); set != nil {
		set(0x15, 0)
	}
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
