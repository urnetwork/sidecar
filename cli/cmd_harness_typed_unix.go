//go:build darwin || linux

// Whether a person typed this command (DESIGN-COMPUTE §7.10's origin, CO-257). A prompt given as an argument is read
// from no terminal, and a program can give one too: an installer, a build, an editor's task. A shell that a person types
// into starts each command as a job of its own. What a program or a script starts is in the job of that program.

package cli

import (
	"os"
	"slices"

	"golang.org/x/sys/unix"
)

// Whether a shell that a person types into started this process as a job of its own, with each of words among the
// arguments it was given, and whether the terminal is this process's now, so that it can ask there.
func urTypedHere(words ...string) (typed bool, foreground bool) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false, false
	}
	defer tty.Close()
	front, err := unix.IoctlGetInt(int(tty.Fd()), unix.TIOCGPGRP)
	if err != nil {
		return false, false
	}
	own := unix.Getpgrp()
	parent, err := unix.Getpgid(os.Getppid())
	if err != nil || parent == own || front != own && front != parent {
		return false, front == own
	}
	for _, word := range words {
		if !slices.Contains(os.Args[1:], word) {
			// of a script that this process runs itself, as ur bash does
			return false, front == own
		}
	}
	return true, front == own
}
