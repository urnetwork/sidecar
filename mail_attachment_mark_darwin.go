//go:build darwin && !ios && !sidecar_http && !ios_extension

package sidecar

import (
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

// Marks the file at path as one that came from outside, as Mail and Safari mark theirs: Gatekeeper then checks a program or
// a disk image in it, and asks, before it first opens.
func markMailAttachment(path string) error {
	return unix.Setxattr(path, "com.apple.quarantine", fmt.Appendf(nil, "0081;%08x;URnetwork;", time.Now().Unix()), 0)
}
