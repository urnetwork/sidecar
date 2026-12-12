//go:build linux && !android

// Only the cloud VM's Linux daemon opens a serial device. No console descriptor survives the call.

package main

import (
	"context"

	"golang.org/x/sys/unix"
)

// The first-start caller has just enrolled the invite through the daemon. Resolve that single
// hosted Sidecar, without starting another one or reading metadata again.
func (self *urDaemonNetwork) reportCloudBoot(ctx context.Context, invite *cloudBootMetadataInvite, settings *cloudBootConsoleSettings) error {
	if self == nil || self.instance == nil {
		return errCloudBootConsoleIdentity
	}
	records := self.instance.Networks()
	hosted := self.hosted()
	if len(records) != 1 || len(hosted) != 1 || records[0].NetworkId != hosted[0].NetworkId || hosted[0].Sidecar == nil {
		return errCloudBootConsoleIdentity
	}
	return invite.writeCloudBootConsole(ctx, hosted[0].Sidecar, records[0], settings, writeCloudBootSerial)
}

// Open only an existing terminal, without acquiring it as a controlling terminal. A single
// nonblocking write leaves any short record unterminated, so the wizard ignores that fragment.
func writeCloudBootSerial(device string, line []byte) (int, error) {
	fd, err := unix.Open(device, unix.O_WRONLY|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return 0, err
	}
	if _, err := unix.IoctlGetTermios(fd, unix.TCGETS); err != nil {
		unix.Close(fd)
		return 0, err
	}
	count, writeErr := unix.Write(fd, line)
	closeErr := unix.Close(fd)
	if writeErr != nil {
		return count, writeErr
	}
	return count, closeErr
}
