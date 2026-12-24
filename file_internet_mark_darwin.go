//go:build !ios_extension && !ios

package sidecar

import (
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

// Marks a file that came from outside, such as one out of a message, so macOS checks it and asks before it opens. A copy
// made by the system keeps the mark; one whose bytes are written anew does not. A disk that holds no such marks takes the
// file without one.
func MarkFileFromInternet(path string) {
	unix.Setxattr(path, "com.apple.quarantine", fmt.Appendf(nil, "0081;%08x;URnetwork;", time.Now().Unix()), 0)
}
