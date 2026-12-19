//go:build linux && !ios_extension && !sidecar_http

// Linux PSI edge notifications. Restricted kernels may allow reading a
// sample while denying installation of a trigger. Preserve those samples.
package sidecar

import "golang.org/x/sys/unix"

// Use the minimum positive stall in the two-second unprivileged PSI
// window. Only this descriptor owns the trigger. Closing it removes it.
func openHarnessPressure(notify func()) *harnessPressureWatch {
	fd, err := unix.Open("/proc/pressure/memory", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	trigger := []byte("some 1 2000000")
	if count, err := unix.Write(fd, trigger); err != nil || count != len(trigger) {
		unix.Close(fd)
		return nil
	}
	var ends [2]int
	if err := unix.Pipe2(ends[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		unix.Close(fd)
		return nil
	}
	return newHarnessPressureWatch(func() {
		fds := []unix.PollFd{
			{Fd: int32(ends[0]), Events: unix.POLLIN},
			{Fd: int32(fd), Events: unix.POLLPRI},
		}
		for {
			_, err := unix.Poll(fds, -1)
			if err == unix.EINTR {
				continue
			}
			if err != nil || fds[0].Revents != 0 || fds[1].Revents&unix.POLLPRI == 0 {
				return
			}
			notify()
		}
	}, func() {
		// HUP on the private cancellation pipe also wakes a blocked poll.
		unix.Close(ends[1])
	}, func() {
		unix.Close(ends[0])
		unix.Close(fd)
	})
}
