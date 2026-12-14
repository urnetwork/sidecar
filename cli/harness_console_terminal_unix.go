//go:build darwin || linux

// Adapts an owned Unix terminal to the Harness Console guard.
package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/signal"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type urHarnessConsoleUnixSettings struct {
	// Bounds one frame write when the terminal's output queue stops draining. Non-positive refuses active writes.
	writeTimeout time.Duration
	// Bounds one native input read and its owned delivery. Must be positive.
	readByteCount int
}

func defaultUrHarnessConsoleUnixSettings() urHarnessConsoleUnixSettings {
	return urHarnessConsoleUnixSettings{writeTimeout: time.Second, readByteCount: 4096}
}

// Runs the guard on a terminal device already selected by the caller. The caller also owns the
// display baseline. The input stream delivers raw bytes until the guard's session ends.
func withUrHarnessConsoleUnixTerminal(
	ctx context.Context,
	path string,
	ownsDisplayBaseline bool,
	run func(context.Context, *urHarnessConsoleTerminal, urHarnessConsoleSize, <-chan []byte) error,
) (bool, error) {
	return withUrHarnessConsoleUnixDevice(ctx, path, ownsDisplayBaseline, nil, run)
}

// Opens the physical device and admits its actual handles before changing any terminal modes.
func withUrHarnessConsoleUnixDevice(
	ctx context.Context,
	path string,
	ownsDisplayBaseline bool,
	admit func(input, output *os.File) bool,
	run func(context.Context, *urHarnessConsoleTerminal, urHarnessConsoleSize, <-chan []byte) error,
) (handled bool, err error) {
	if err := ctx.Err(); err != nil || !ownsDisplayBaseline {
		return err != nil, err
	}
	display, err := os.OpenFile(path, os.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		return true, err
	}
	defer func() {
		err = errors.Join(err, display.Close())
		if !handled && err == nil {
			err = ctx.Err()
		}
		handled = handled || err != nil
	}()

	resizes := make(chan struct{}, 1)
	terminal := urHarnessConsoleFileTerminal(display, ownsDisplayBaseline, resizes)
	if terminal == nil {
		return false, nil
	}

	// Each open has its own file status and never changes either standard stream.
	input, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		return true, err
	}
	defer func() { err = errors.Join(err, input.Close()) }()
	displayInfo, err := display.Stat()
	if err != nil {
		return true, err
	}
	inputInfo, err := input.Stat()
	if err != nil {
		return true, err
	}
	displayFD := int(display.Fd())
	foreground, err := unix.IoctlGetInt(displayFD, unix.TIOCGPGRP)
	if err != nil || foreground != unix.Getpgrp() || !os.SameFile(displayInfo, inputInfo) {
		return false, nil
	}
	if admit != nil && !admit(input, display) {
		return false, nil
	}
	if err := unix.SetNonblock(displayFD, true); err != nil {
		return true, err
	}

	wakeRead, wakeWrite, err := os.Pipe()
	if err != nil {
		return true, err
	}
	defer wakeRead.Close()
	var closeWake sync.Once
	wake := func() {
		closeWake.Do(func() { wakeWrite.Close() })
	}
	stopWake := context.AfterFunc(ctx, wake)
	defer func() {
		stopWake()
		wake()
	}()

	wakeFD := int(wakeRead.Fd())
	settings := defaultUrHarnessConsoleUnixSettings()
	output := &urHarnessConsoleUnixDisplay{settings: settings, ctx: ctx, fd: displayFD, wake: wakeFD}
	terminal.output = output

	// Subscribe before the guard measures its initial size, so a resize during setup is kept.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, unix.SIGWINCH)
	chunks := make(chan []byte)
	var workers sync.WaitGroup
	var inputErr error
	terminal.stop = func() error {
		output.restoring = true
		wake()
		signal.Stop(signals)
		workers.Wait()
		return inputErr
	}
	return terminal.withSession(ctx, func(ctx context.Context, size urHarnessConsoleSize) error {
		workers.Go(func() {
			defer close(chunks)
			inputErr = readUrHarnessConsoleUnixInput(ctx, int(input.Fd()), wakeFD, settings.readByteCount, chunks)
		})
		workers.Go(func() {
			defer close(resizes)
			for ctx.Err() == nil {
				select {
				case <-ctx.Done():
					return
				case <-signals:
					select {
					case resizes <- struct{}{}:
					default:
					}
				}
			}
		})
		return run(ctx, terminal, size, chunks)
	})
}

// The guard has a single display writer and switches it to best-effort writes before its inverses.
type urHarnessConsoleUnixDisplay struct {
	settings  urHarnessConsoleUnixSettings
	ctx       context.Context
	fd        int
	wake      int
	restoring bool
}

// Sends display bytes through the native readiness wait.
func (self *urHarnessConsoleUnixDisplay) Write(data []byte) (int, error) {
	return self.write(data, unix.Poll)
}

// Advances partial writes within one deadline and tries each inverse once during cleanup.
func (self *urHarnessConsoleUnixDisplay) write(data []byte, poll func([]unix.PollFd, int) (int, error)) (int, error) {
	if self.restoring {
		n, err := unix.Write(self.fd, data)
		return max(0, n), err
	}

	deadline := time.Now().Add(self.settings.writeTimeout)
	descriptors := []unix.PollFd{
		{Fd: int32(self.fd), Events: unix.POLLOUT},
		{Fd: int32(self.wake), Events: unix.POLLIN},
	}
	written := 0
	for written < len(data) {
		if err := self.ctx.Err(); err != nil {
			return written, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return written, os.ErrDeadlineExceeded
		}
		n, err := unix.Write(self.fd, data[written:])
		if n > 0 {
			written += n
		}
		switch {
		case err == nil:
			if n == 0 {
				return written, io.ErrShortWrite
			}
			continue
		case errors.Is(err, unix.EINTR):
			continue
		case !errors.Is(err, unix.EAGAIN):
			return written, err
		}

		milliseconds := (remaining + time.Millisecond - 1) / time.Millisecond
		ready, err := poll(descriptors, int(milliseconds))
		if errors.Is(err, unix.EINTR) || (err == nil && ready == 0) {
			continue
		}
		if err != nil {
			return written, err
		}
		if err := self.ctx.Err(); err != nil {
			return written, err
		}
		if descriptors[1].Revents != 0 || descriptors[0].Revents&unix.POLLOUT == 0 {
			return written, io.ErrClosedPipe
		}
	}
	return written, nil
}

// Poll wakes on cancellation even if the terminal is idle. The caller keeps the input open until
// this worker returns, and each delivered chunk owns its bytes.
func readUrHarnessConsoleUnixInput(ctx context.Context, input, wake, readByteCount int, chunks chan<- []byte) error {
	descriptors := []unix.PollFd{
		{Fd: int32(input), Events: unix.POLLIN},
		{Fd: int32(wake), Events: unix.POLLIN},
	}
	buf := make([]byte, readByteCount)
	for ctx.Err() == nil {
		if _, err := unix.Poll(descriptors, -1); err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return err
		}
		if descriptors[1].Revents != 0 || ctx.Err() != nil {
			return nil
		}
		events := descriptors[0].Revents
		if events == 0 {
			continue
		}
		n, err := unix.Read(input, buf)
		if errors.Is(err, unix.EINTR) || (errors.Is(err, unix.EAGAIN) && events&(unix.POLLERR|unix.POLLHUP) == 0) {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.EOF
		}
		select {
		case <-ctx.Done():
			return nil
		case chunks <- bytes.Clone(buf[:n]):
		}
	}
	return nil
}
