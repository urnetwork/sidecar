//go:build darwin && !ios && !ios_extension && !sidecar_http

// Subscribe to virtual memory warnings through Darwin's kqueue. Never
// request a termination hint or register a process as disposable.
package sidecar

import "golang.org/x/sys/unix"

// Register the private exit event in the same queue as the warning.
// The kernel owns both subscriptions until the worker has exited.
func openHarnessPressure(notify func()) *harnessPressureWatch {
	fd, err := unix.Kqueue()
	if err != nil {
		return nil
	}
	unix.CloseOnExec(fd)
	var warning, stop unix.Kevent_t
	unix.SetKevent(&warning, 0, unix.EVFILT_VM, unix.EV_ADD|unix.EV_CLEAR)
	warning.Fflags = unix.NOTE_VM_PRESSURE
	unix.SetKevent(&stop, 1, unix.EVFILT_USER, unix.EV_ADD|unix.EV_CLEAR)
	if _, err := unix.Kevent(fd, []unix.Kevent_t{warning, stop}, nil, nil); err != nil {
		unix.Close(fd)
		return nil
	}
	return newHarnessPressureWatch(func() {
		var events [2]unix.Kevent_t
		for {
			n, err := unix.Kevent(fd, nil, events[:], nil)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				return
			}
			for _, event := range events[:n] {
				if event.Filter == unix.EVFILT_USER || event.Flags&unix.EV_ERROR != 0 {
					return
				}
				if event.Filter == unix.EVFILT_VM && event.Fflags&unix.NOTE_VM_PRESSURE != 0 {
					notify()
				}
			}
		}
	}, func() {
		stop.Flags = 0
		stop.Fflags = unix.NOTE_TRIGGER
		for {
			if _, err := unix.Kevent(fd, []unix.Kevent_t{stop}, nil, nil); err != unix.EINTR {
				return
			}
		}
	}, func() { unix.Close(fd) })
}
