//go:build darwin && !ios && !sidecar_http && !ios_extension

package sidecar

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Marks the file at path as one that came from outside, as Mail and Safari mark theirs: Gatekeeper then checks a program or
// a disk image in it, and asks, before it first opens. The mark is macOS's, so its time is the machine's own.
func markMailAttachment(path string) error {
	return unix.Setxattr(path, "com.apple.quarantine", fmt.Appendf(nil, "0081;%08x;URnetwork;", RealClock{}.Now().Unix()), 0)
}
