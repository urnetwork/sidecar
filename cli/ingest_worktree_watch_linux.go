package cli

import (
	"os"
	"strconv"
	"strings"
)

// Only Windows gives a watch a buffer.
const urWorktreeWatchBufferByteCount = 64 * 1024

// Where Linux says how many watches one person's programs may hold together.
const urWorktreeWatchLimitPath = "/proc/sys/fs/inotify/max_user_watches"

// A quarter of the watches the person's programs may hold together, 2,048 where the system doesn't say.
func urWorktreeWatchRoom() (int, bool) {
	text, err := os.ReadFile(urWorktreeWatchLimitPath)
	if err != nil {
		return 2048, false
	}
	limit, err := strconv.Atoi(strings.TrimSpace(string(text)))
	if err != nil || limit <= 0 {
		return 2048, false
	}
	return limit / 4, false
}
