//go:build unix

package bash

import (
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// Whether the reader of a pipe has closed its end, which a pipe tells without a write.
func isReaderGone(writer io.Writer) bool {
	file, ok := writer.(*os.File)
	if !ok {
		return false
	}
	connection, err := file.SyscallConn()
	if err != nil {
		return false
	}
	gone := false
	_ = connection.Control(func(descriptor uintptr) {
		asked := []unix.PollFd{{Fd: int32(descriptor), Events: unix.POLLOUT}}
		if count, err := unix.Poll(asked, 0); err == nil && 0 < count {
			gone = asked[0].Revents&(unix.POLLERR|unix.POLLHUP) != 0
		}
	})
	return gone
}
