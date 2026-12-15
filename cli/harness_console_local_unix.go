//go:build darwin || linux

// Admits the command's foreground controlling terminal to the Harness Console transport.
package main

import (
	"context"
	"io"
	"os"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

const urHarnessConsoleControllingPath = "/dev/tty"

// Attests that the acquired pair owns an ANSI display with its main screen, paste off, visible cursor and default style.
type urHarnessConsoleDisplayOwner func(ctx context.Context, input, output *os.File) bool

// Consumes the guard's input and size within the lifetime of the attached surface.
type urHarnessConsoleLocalRun func(context.Context, *urHarnessConsoleTerminal, urHarnessConsoleSize, urHarnessConsoleArgs, <-chan []byte) error

// Binds the normal command entry to a display owner and an attached runner.
func newUrHarnessConsoleLocal(ownsDisplay urHarnessConsoleDisplayOwner, run urHarnessConsoleLocalRun) *urHarnessConsole {
	if ownsDisplay == nil || run == nil {
		return nil
	}
	return &urHarnessConsole{
		local: func(ctx context.Context, input io.Reader, output io.Writer, args urHarnessConsoleArgs) (bool, error) {
			inputFile, inputOk := input.(*os.File)
			outputFile, outputOk := output.(*os.File)
			if !inputOk || !outputOk {
				return false, nil
			}
			device, err := urHarnessConsoleControllingDevice()
			if err != nil {
				return false, nil
			}
			inputStat, inputOk := urHarnessConsoleLocalStream(inputFile, device, unix.O_RDONLY)
			outputStat, outputOk := urHarnessConsoleLocalStream(outputFile, device, unix.O_WRONLY)
			if !inputOk || !outputOk || !urHarnessConsoleSameDevice(inputStat, outputStat) {
				return false, nil
			}
			path := urHarnessConsoleLocalPath(inputFile, inputStat)
			if path == "" {
				return false, nil
			}

			// Keep the physical slave open across the display check and all terminal modes.
			// Check both acquired handles again after the display owner returns.
			admit := func(input, output *os.File) bool {
				matches := func() bool {
					currentDevice, err := urHarnessConsoleControllingDevice()
					if err != nil || device != currentDevice {
						return false
					}
					readStat, readOk := urHarnessConsoleLocalStream(input, device, unix.O_RDONLY)
					writeStat, writeOk := urHarnessConsoleLocalStream(output, device, unix.O_WRONLY)
					return readOk && writeOk &&
						urHarnessConsoleSameDevice(readStat, inputStat) && urHarnessConsoleSameDevice(writeStat, inputStat)
				}
				return matches() && ctx.Err() == nil && ownsDisplay(ctx, input, output) && matches()
			}
			return withUrHarnessConsoleUnixDevice(ctx, path, true, admit,
				func(ctx context.Context, terminal *urHarnessConsoleTerminal, size urHarnessConsoleSize, input <-chan []byte) error {
					return run(ctx, terminal, size, args, input)
				})
		},
	}
}

// Compares the device node, including its identity within the containing filesystem.
func urHarnessConsoleSameDevice(first, second unix.Stat_t) bool {
	return first.Dev == second.Dev && first.Ino == second.Ino && first.Rdev == second.Rdev
}

// Checks a real terminal descriptor and its access without changing the inherited file status.
func urHarnessConsoleLocalStream(file *os.File, device uint32, accessMode int) (unix.Stat_t, bool) {
	var stat unix.Stat_t
	if file == nil {
		return stat, false
	}
	connection, err := file.SyscallConn()
	if err != nil {
		return stat, false
	}
	owned := false
	err = connection.Control(func(fd uintptr) {
		terminalFd := int(fd)
		flags, err := unix.FcntlInt(fd, unix.F_GETFL, 0)
		access := flags & unix.O_ACCMODE
		if err != nil || (access != accessMode && access != unix.O_RDWR) ||
			unix.Fstat(terminalFd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFCHR ||
			uint32(stat.Rdev) != device || !term.IsTerminal(terminalFd) {
			return
		}
		groupId, err := unix.IoctlGetInt(terminalFd, unix.TIOCGPGRP)
		owned = err == nil && groupId == unix.Getpgrp()
	})
	return stat, err == nil && owned
}
