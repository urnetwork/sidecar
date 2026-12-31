//go:build linux && !android && !ios_extension && !sidecar_http

// Lower only this locked thread. Neither the terminal nor the wait
// helper shares its I/O class. No policy attempts to raise privileges.
package sidecar

import "golang.org/x/sys/unix"

// Whether the calling thread is the process's first, whose id is the process's.
func harnessMainThread() bool { return unix.Gettid() == unix.Getpid() }

// The calling thread, as another one names it.
func harnessCurrentThread() uintptr { return uintptr(unix.Gettid()) }

// Lifts a lowered thread for whoever waits for it. Any process may raise its
// own I/O class from idle. To leave SCHED_IDLE takes CAP_SYS_NICE or a raised
// RLIMIT_NICE: without them the thread keeps its small share of the CPU,
// which the rest of a read hardly uses.
func harnessLiftThread(thread uintptr) func() {
	// IOPRIO_CLASS_BE at its default level: with no class the kernel would
	// derive the idle one from SCHED_IDLE again.
	_, _, _ = unix.Syscall(unix.SYS_IOPRIO_SET, 1, thread, 2<<13|4)
	_ = unix.SchedSetAttr(int(thread), &unix.SchedAttr{Policy: unix.SCHED_NORMAL}, 0)
	return func() {}
}

// Raises the calling thread as far as harnessLiftThread can.
func harnessRaiseThread() { harnessLiftThread(uintptr(unix.Gettid())) }

// pid zero means the calling thread for IOPRIO_WHO_PROCESS and sched_setattr.
func harnessInstallPriority(priority harnessWorkPriority) {
	// IOPRIO_CLASS_IDLE occupies the top three bits.
	_, _, _ = unix.Syscall(unix.SYS_IOPRIO_SET, 1, 0, 3<<13)
	if priority == harnessBackground {
		_ = unix.SchedSetAttr(0, &unix.SchedAttr{Policy: unix.SCHED_IDLE}, 0)
	} else {
		_ = unix.SchedSetAttr(0, &unix.SchedAttr{Policy: unix.SCHED_BATCH}, 0)
		_ = unix.Setpriority(unix.PRIO_PROCESS, 0, 1)
	}
}
