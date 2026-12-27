//go:build darwin

package cli

import (
	"golang.org/x/sys/unix"
)

// termios's ioctls on the BSDs.
const (
	ttyGetTermios = unix.TIOCGETA
	ttySetTermios = unix.TIOCSETA
)
