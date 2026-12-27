//go:build !linux && !windows

package cli

import (
	"golang.org/x/sys/unix"
)

// Only Windows gives a watch a buffer.
const urWorktreeWatchBufferByteCount = 64 * 1024

// kqueue holds every file of a watched directory open, so a file counts as a directory does: a quarter of the files this
// process may have open, 1,024 where the system doesn't say, 16,384 at most.
func urWorktreeWatchRoom() (int, bool) {
	limit := unix.Rlimit{}
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		return 1024, true
	}
	return int(min(uint64(limit.Cur)/4, 16384)), true
}
